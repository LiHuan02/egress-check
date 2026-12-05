#!/usr/bin/env python3
"""egress-check — single-node egress quality scorecard for a proxy.

Give it one proxy (``socks5://`` or ``http(s)://``) and it runs an egress
checkup, then prints one scorecard answering "is this node usable, and for
what?":

  * alive — can the proxy be reached and does it forward traffic;
  * exit IP / geo / ASN — where the traffic actually comes out
    (country, city, ISP, AS number, via ip-api.com);
  * anonymity grade — transparent / anonymous / elite, judged by which
    proxy-identifying headers (``X-Forwarded-For``, ``Via``, ...) the exit
    path leaks to a header-echo endpoint, and whether the exit IP equals
    the direct IP;
  * latency — median of N requests through the proxy;
  * DNS — whether names are resolved on the proxy side (the proxy is only
    ever handed a hostname, never a locally resolved address).

Standard library only — no third-party dependencies. The SOCKS5 handshake
(RFC 1928, with username/password auth per RFC 1929) is implemented by
hand, because the standard library has no SOCKS client.

Exit status: 0 when the proxy is alive, 1 when it is dead, 2 on usage
errors — so it composes with scripts (``egress-check.py URL || echo down``).

Credentials in the proxy URL are never printed: reports show only
``scheme://host:port``.

Usage:
    egress-check.py socks5://user:pass@host:1080
    egress-check.py http://host:8080 --json
    egress-check.py socks5://host:1080 --samples 3 --timeout 8
    egress-check.py socks5://host:1080 --verdicts
    egress-check.py socks5://host:1080 --streaming
    egress-check.py --subscription clash.yaml
    egress-check.py --subscription clash.yaml --verdicts --json
    egress-check.py --subscription clash.yaml \\
        --controller http://127.0.0.1:9090 --secret SECRET \\
        --controller-group PROXY --via socks5://127.0.0.1:7890
    egress-check.py socks5://host:1080 --verdicts \\
        --history history.jsonl --compare history.jsonl
    egress-check.py socks5://host:1080 --watch 3600 \\
        --history history.jsonl --compare history.jsonl
    egress-check.py --history history.jsonl
    egress-check.py --self-test

Subscription mode (stage 3) reads a Clash/Mihomo subscription YAML and
scores every node in it, ranked best-first, with a per-group best-node
summary. ``socks5`` and ``http`` nodes are spoken to directly; every
other type (ss, vmess, vless, trojan, ...) needs a real core, so those
nodes are reported as skipped unless ``--controller`` is given: then
each node is selected in a Mihomo proxy group through the
external-controller API and checked through the core's local proxy port
(``--via``), and the group's original selection is restored afterwards.
Subscription mode needs PyYAML (``pip install pyyaml``); everything
else stays standard-library only.

History (stage 4): ``--history FILE`` appends each run to a JSONL
history file (one JSON object per line: timestamp, tool version, run
kind, and the full result — credentials are never stored, results
only ever carry the credential-free ``scheme://host:port`` form).
``--compare FILE`` additionally compares the fresh run against the
most recent matching entry already in FILE (same proxy for
single-node runs, per node name for subscription runs) and reports
what changed: score and latency deltas, exit-IP / country moves,
anonymity and DNS changes, and per-service verdict flips. When both
flags point at the same file the comparison is read *before* the new
run is appended, so a scheduled re-check shows the change since last
time. Running with ``--history FILE`` and no proxy or subscription
prints a summary of the stored runs instead of probing anything.

Watch (stage 4, scheduled patrol): ``--watch SECONDS`` repeats the
check every SECONDS until interrupted with Ctrl-C (or until
``--watch-count N`` runs have completed). Each pass re-reads the
compare file and appends to the history file exactly like a one-off
run, so pointing both at the same file makes every pass after the
first compare against the pass before it. The exit status is the
last completed pass's status; a usage/config error (status 2) stops
the patrol immediately instead of retrying. With ``--json`` each
pass prints one compact JSON object per line (JSONL) instead of a
pretty-printed block.

Streaming (stage 4): ``--streaming`` probes one public page per
streaming service (Netflix, Disney+, Spotify, BBC iPlayer, Hulu)
through the same proxy and reports reachability plus region-block
signals — a page or redirect that says this region is not served.
It does not log in, so an ``ok`` verdict means the public page was
served without a region-block signal; it cannot guarantee that
playback after login will not still be geo-fenced.

This is stage 4 of the egress-check project, now complete
(single-node mode + AI-service verdicts + subscription scorecard +
history/compare + scheduled patrol + streaming probes).
"""

import argparse
import base64
import json
import os
import socket
import ssl
import statistics
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

VERSION = "0.6.0"
USER_AGENT = "egress-check/" + VERSION

IP_API_URL = ("http://ip-api.com/json/"
              "?fields=status,message,country,countryCode,city,isp,org,as,query")
HEADERS_URL = "http://httpbin.org/headers"
DNS_PROBE_URL = "http://example.com/"
DNS_PROBE_HOST = "example.com"

# Headers that leak the client's real IP when present with that IP inside.
LEAK_HEADERS = ("x-forwarded-for", "forwarded", "x-real-ip")
# Headers that identify the request as proxied (superset of LEAK_HEADERS).
PROXY_HEADERS = LEAK_HEADERS + ("via", "x-proxy-id", "proxy-connection",
                                "x-forwarded-host", "x-forwarded-port")

ANONYMITY_POINTS = {"elite": 30, "anonymous": 20, "transparent": 0,
                    "unknown": 10}


class ProxyError(Exception):
    """Anything that goes wrong talking to (or through) the proxy."""


class FetchResult:
    """One HTTP response fetched through a proxy."""

    def __init__(self, status, headers, body, elapsed_ms):
        self.status = status
        self.headers = headers
        self.body = body
        self.elapsed_ms = elapsed_ms


class ProxySpec:
    """A parsed proxy URL. Credentials are kept off every report."""

    def __init__(self, scheme, host, port, username=None, password=None):
        self.scheme = scheme
        self.host = host
        self.port = port
        self.username = username
        self.password = password

    @property
    def display(self):
        """Credential-free form, safe to print: scheme://host:port."""
        return f"{self.scheme}://{self.host}:{self.port}"


def parse_proxy_url(text):
    """Parse socks5:// or http(s)://[user:pass@]host[:port]."""
    try:
        u = urlparse(text)
    except ValueError as e:
        raise ProxyError(f"cannot parse proxy URL: {e}")
    scheme = (u.scheme or "").lower()
    if scheme == "socks5h":
        scheme = "socks5"
    if scheme not in ("socks5", "http", "https"):
        raise ProxyError(
            f"unsupported proxy scheme: {scheme!r} "
            "(want socks5:// or http(s)://)")
    if not u.hostname:
        raise ProxyError("proxy URL has no host")
    try:
        port = u.port
    except ValueError as e:
        raise ProxyError(f"bad port in proxy URL: {e}")
    if port is None:
        port = 1080 if scheme == "socks5" else 8080
    if not 1 <= port <= 65535:
        raise ProxyError(f"port out of range: {port}")
    return ProxySpec(scheme, u.hostname, port, u.username, u.password)


# --------------------------------------------------------------------------
# Socket plumbing
# --------------------------------------------------------------------------

def _recv_exact(sock, n):
    """Read exactly n bytes or raise ProxyError."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ProxyError("proxy closed the connection mid-reply")
        buf += chunk
    return buf


def _recv_until(sock, marker, limit=65536):
    """Read until marker appears (headers) or raise ProxyError."""
    buf = b""
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > limit:
            raise ProxyError("proxy sent an oversized response")
    return buf


SOCKS5_REP = {0: "ok", 1: "general failure", 2: "connection not allowed",
              3: "network unreachable", 4: "host unreachable",
              5: "connection refused", 6: "TTL expired",
              7: "command not supported", 8: "address type not supported"}


def socks5_connect(spec, host, port, timeout, _connect=None):
    """Open a SOCKS5 tunnel to host:port. Returns the connected socket.

    The target is sent as a domain name (ATYP 0x03), so the proxy — not
    this machine — resolves it. ``_connect`` exists only so --self-test
    can inject a fake socket.
    """
    connect = _connect or socket.create_connection
    try:
        sock = connect((spec.host, spec.port), timeout=timeout)
    except Exception as e:
        raise ProxyError(
            f"cannot TCP-connect to proxy {spec.display}: "
            f"{type(e).__name__}: {e}")
    sock.settimeout(timeout)
    try:
        methods = [0x02] if spec.username else [0x00]
        sock.sendall(bytes([0x05, len(methods), *methods]))
        ver, method = _recv_exact(sock, 2)
        if ver != 0x05:
            raise ProxyError(
                f"{spec.display} is not a SOCKS5 proxy "
                f"(greeting reply version {ver})")
        if method == 0xFF:
            raise ProxyError(
                f"{spec.display} rejected all auth methods")
        if method == 0x02:
            user = spec.username.encode("utf-8")
            pw = (spec.password or "").encode("utf-8")
            if len(user) > 255 or len(pw) > 255:
                raise ProxyError("SOCKS5 username/password too long")
            sock.sendall(bytes([0x01, len(user)]) + user +
                        bytes([len(pw)]) + pw)
            aver, status = _recv_exact(sock, 2)
            if aver != 0x01 or status != 0x00:
                raise ProxyError(
                    f"SOCKS5 auth failed on {spec.display} "
                    f"(status {status})")
        elif method != 0x00:
            raise ProxyError(
                f"{spec.display} asked for unsupported auth "
                f"method {method}")
        host_b = host.encode("idna")
        if len(host_b) > 255:
            raise ProxyError("target hostname too long for SOCKS5")
        sock.sendall(bytes([0x05, 0x01, 0x00, 0x03, len(host_b)]) +
                    host_b + port.to_bytes(2, "big"))
        ver, rep, _rsv, atyp = _recv_exact(sock, 4)
        if ver != 0x05:
            raise ProxyError(
                f"{spec.display} replied with bad version {ver}")
        if rep != 0x00:
            raise ProxyError(
                f"SOCKS5 CONNECT to {host}:{port} failed: "
                f"{SOCKS5_REP.get(rep, f'error {rep}')}")
        if atyp == 0x01:
            _recv_exact(sock, 4)
        elif atyp == 0x03:
            ln = _recv_exact(sock, 1)[0]
            _recv_exact(sock, ln)
        elif atyp == 0x04:
            _recv_exact(sock, 16)
        else:
            raise ProxyError(
                f"{spec.display} returned unknown address type {atyp}")
        _recv_exact(sock, 2)  # bound port
        return sock
    except ProxyError:
        try:
            sock.close()
        except Exception:
            pass
        raise


def http_proxy_connect(spec, host, port, timeout, _connect=None):
    """CONNECT through an HTTP(S) proxy. Returns the tunnel socket."""
    connect = _connect or socket.create_connection
    try:
        sock = connect((spec.host, spec.port), timeout=timeout)
    except Exception as e:
        raise ProxyError(
            f"cannot TCP-connect to proxy {spec.display}: "
            f"{type(e).__name__}: {e}")
    sock.settimeout(timeout)
    auth = ""
    if spec.username:
        token = base64.b64encode(
            f"{spec.username}:{spec.password or ''}".encode()).decode()
        auth = f"Proxy-Authorization: Basic {token}\r\n"
    sock.sendall(
        f"CONNECT {host}:{port} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n{auth}\r\n".encode())
    raw = _recv_until(sock, b"\r\n\r\n")
    line = raw.decode("iso-8859-1", "replace").split("\r\n")[0]
    parts = line.split()
    if len(parts) < 2 or not parts[1].startswith("2"):
        raise ProxyError(
            f"HTTP proxy {spec.display} refused CONNECT to "
            f"{host}:{port}: {line}")
    return sock


def _read_chunked(sock, buf):
    """Decode a chunked body; buf holds bytes already read after headers."""
    body = b""
    while True:
        while b"\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ProxyError("truncated chunked response")
            buf += chunk
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0].strip(), 16)
        except ValueError:
            raise ProxyError(f"bad chunk size: {line!r}")
        if size == 0:
            return body
        while len(buf) < size + 2:
            chunk = sock.recv(65536)
            if not chunk:
                raise ProxyError("truncated chunked response")
            buf += chunk
        body += buf[:size]
        buf = buf[size + 2:]


def read_http_response(sock, timeout):
    """Read one HTTP/1.x response off an open socket."""
    sock.settimeout(timeout)
    raw = _recv_until(sock, b"\r\n\r\n")
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        raise ProxyError(f"unparsable HTTP status line: {lines[0]!r}")
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    body = rest
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _read_chunked(sock, body)
    elif "content-length" in headers:
        try:
            total = int(headers["content-length"])
        except ValueError:
            raise ProxyError(
                f"bad Content-Length: {headers['content-length']!r}")
        while len(body) < total:
            chunk = sock.recv(min(65536, total - len(body)))
            if not chunk:
                break
            body += chunk
        body = body[:total]
    else:  # no length framing: read until close (we sent Connection: close)
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
    return status, headers, body


def _http_get_on_socket(sock, host, path, timeout):
    """Send a GET on an already-open tunnel; return (status, headers, body)."""
    sock.sendall(
        f"GET {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: {USER_AGENT}\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n".encode())
    return read_http_response(sock, timeout)


def _proxy_auth_header(spec):
    if not spec.username:
        return ""
    token = base64.b64encode(
        f"{spec.username}:{spec.password or ''}".encode()).decode()
    return f"Proxy-Authorization: Basic {token}\r\n"


def _tls_wrap(sock, host, timeout):
    """Wrap an open tunnel socket in TLS (for https:// targets)."""
    ctx = ssl.create_default_context()
    try:
        wrapped = ctx.wrap_socket(sock, server_hostname=host)
    except Exception as e:
        try:
            sock.close()
        except Exception:
            pass
        raise ProxyError(
            f"TLS handshake to {host} failed: {type(e).__name__}: {e}")
    wrapped.settimeout(timeout)
    return wrapped


def http_fetch_via_proxy(spec, url, timeout, _connect=None):
    """GET url through the proxy. Returns a FetchResult.

    Plain-HTTP targets go over a CONNECT tunnel for HTTP proxies; if the
    proxy refuses CONNECT on port 80, fall back to an absolute-URI GET
    (the classic HTTP-proxy request form). HTTPS targets always go over
    a tunnel (SOCKS5 CONNECT or HTTP CONNECT) wrapped in TLS — the
    proxy sees only the destination host, never the plaintext.
    """
    u = urlparse(url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    connect = _connect or socket.create_connection
    start = time.monotonic()
    sock = None
    try:
        if spec.scheme == "socks5":
            sock = socks5_connect(spec, host, port, timeout,
                                  _connect=connect)
            if u.scheme == "https":
                sock = _tls_wrap(sock, host, timeout)
            status, headers, body = _http_get_on_socket(
                sock, host, path, timeout)
        else:
            try:
                sock = http_proxy_connect(spec, host, port, timeout,
                                          _connect=connect)
                if u.scheme == "https":
                    sock = _tls_wrap(sock, host, timeout)
                status, headers, body = _http_get_on_socket(
                    sock, host, path, timeout)
            except ProxyError:
                if u.scheme != "http":
                    raise
                if sock is not None:
                    sock.close()
                try:
                    sock = connect((spec.host, spec.port), timeout=timeout)
                except Exception as e:
                    raise ProxyError(
                        f"cannot TCP-connect to proxy {spec.display}: "
                        f"{type(e).__name__}: {e}")
                sock.settimeout(timeout)
                sock.sendall(
                    f"GET {url} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"User-Agent: {USER_AGENT}\r\n"
                    f"Accept: */*\r\n"
                    f"{_proxy_auth_header(spec)}"
                    f"Connection: close\r\n\r\n".encode())
                status, headers, body = read_http_response(sock, timeout)
        ms = (time.monotonic() - start) * 1000
        return FetchResult(status, headers, body, ms)
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def http_get_direct(url, timeout):
    """GET url without any proxy (env proxies ignored). Returns parsed
    JSON dict, or None on any failure. Used only for the direct-IP
    baseline; a failure degrades the anonymity grade, it never aborts
    the check."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

def grade_anonymity(seen_headers, exit_ip, direct_ip):
    """Grade transparent / anonymous / elite from echoed request headers.

    seen_headers: the request headers a header-echo endpoint saw (any
    casing). transparent = the client's real (direct) IP is leaked, or
    the exit IP equals the direct IP; anonymous = the proxy identifies
    itself (Via, X-Forwarded-For, ...) but leaks no client IP; elite =
    no proxy-identifying header at all.
    """
    headers = {k.lower(): v for k, v in (seen_headers or {}).items()}
    if direct_ip and exit_ip and direct_ip == exit_ip:
        return ("transparent",
                ["exit IP equals direct IP — the proxy is not hiding "
                 "the client"])
    if direct_ip:
        for name in LEAK_HEADERS:
            if direct_ip in headers.get(name, ""):
                return ("transparent",
                        [f"{name} leaks the client IP"])
    present = [n for n in PROXY_HEADERS if n in headers]
    if present:
        return ("anonymous",
                ["proxy-identifying headers present: "
                 + ", ".join(present) + "; client IP not leaked"])
    return ("elite", ["no proxy-identifying headers seen"])


def dns_probe(spec, fetch, timeout):
    """Check whether names are resolved on the proxy side.

    The probe fetch hands the proxy only a hostname (SOCKS5 CONNECT with
    a domain name, or an absolute-URI GET for HTTP proxies), so the
    lookup happens on the proxy side by construction. As extra evidence,
    the local resolver is tried first: if it fails while the proxy fetch
    succeeds, remote resolution is proven, not just assumed.
    """
    try:
        socket.getaddrinfo(DNS_PROBE_HOST, 80, proto=socket.IPPROTO_TCP)
        local_ok = True
    except Exception:
        local_ok = False
    try:
        res = fetch(spec, DNS_PROBE_URL, timeout)
        proxy_ok = res.status < 400
    except Exception:
        proxy_ok = False
    if proxy_ok and not local_ok:
        return {"mode": "remote", "local_dns_works": False,
                "proxy_fetch_ok": True,
                "evidence": "local resolver failed for the probe host, "
                            "yet the proxy fetched it — the proxy "
                            "resolved the name"}
    if proxy_ok:
        return {"mode": "remote", "local_dns_works": True,
                "proxy_fetch_ok": True,
                "evidence": "proxy was given only the hostname, so the "
                            "lookup happened on the proxy side"}
    return {"mode": "unknown", "local_dns_works": local_ok,
            "proxy_fetch_ok": False,
            "evidence": "probe fetch through the proxy failed — DNS "
                        "path could not be verified"}


# --------------------------------------------------------------------------
# Service verdicts (stage 2)
# --------------------------------------------------------------------------
#
# One small GET per service, through the same proxy. No credentials and
# no accounts are involved: the verdicts only ask whether the exit can
# reach the service at all, and what stands in the way when it cannot.
# Redirects are deliberately NOT followed — a redirect target is itself
# evidence (Google sending the exit to google.com.hk is the "sent to
# China" signal).

# (key, display name, probe URL)
VERDICT_SERVICES = (
    ("gemini", "Gemini API",
     "https://generativelanguage.googleapis.com/v1beta/models"),
    ("claude", "Claude", "https://claude.ai/"),
    ("chatgpt", "ChatGPT", "https://chatgpt.com/"),
    ("youtube", "YouTube", "https://www.youtube.com/"),
    ("github", "GitHub", "https://api.github.com/"),
    ("google", "Google", "https://www.google.com/"),
)

# Verdicts: ok | region-blocked | captcha | sent-to-china | blocked | error
CLOUDFLARE_MARKERS = ("just a moment", "attention required",
                      "cf-challenge", "challenges.cloudflare.com")
REGION_MARKERS = ("not supported in your region",
                  "location is not supported",
                  "not available in your region",
                  "not available in your country",
                  "is not available in your country",
                  "unsupported country",
                  "not supported for the api use")


def _body_text(res):
    try:
        return res.body.decode("utf-8", "replace")
    except Exception:
        return ""


def _is_cloudflare_challenge(res):
    text = _body_text(res).lower()
    return any(m in text for m in CLOUDFLARE_MARKERS)


def _mentions_region_block(text):
    low = text.lower()
    return any(m in low for m in REGION_MARKERS)


def classify_verdict(service, res, exit_country_code=None):
    """Classify one probe response. Returns (verdict, evidence).

    res is a FetchResult. A missing/failed fetch is handled by the
    caller (run_verdicts) as "blocked"; this function only sees real
    HTTP responses.
    """
    status = res.status
    text = _body_text(res)
    if _is_cloudflare_challenge(res):
        return ("captcha",
                f"HTTP {status}, Cloudflare verification page served")
    if service == "google":
        loc = (res.headers.get("location") or "").lower()
        if "google.com.hk" in loc or "google.cn" in loc:
            return ("sent-to-china",
                    f"google.com redirects to {loc} while the exit is "
                    f"in {exit_country_code or 'unknown'} — Google "
                    f"georoutes this exit to China/HK")
        if status in (200, 301, 302, 303, 307, 308):
            return ("ok", f"HTTP {status}"
                    + (f", redirects to {loc}" if loc else ""))
        return ("blocked", f"HTTP {status}")
    if service == "gemini":
        # No API key is sent, so 400/401/403 auth errors are the
        # *expected* answer from a reachable Google — the egress works,
        # the key is just missing. Only an explicit region refusal
        # counts as region-blocked.
        if status == 200:
            return ("ok", "HTTP 200")
        if status in (400, 401, 403):
            if _mentions_region_block(text):
                return ("region-blocked",
                        f"HTTP {status}, Google refuses this region")
            return ("ok",
                    f"HTTP {status} (auth error expected without an "
                    f"API key — the API itself is reachable)")
        if status == 429:
            return ("blocked", "HTTP 429 rate-limited")
        if status >= 500:
            return ("error", f"HTTP {status} from Google")
        return ("blocked", f"HTTP {status}")
    # claude / chatgpt / youtube / github
    if status in (200, 301, 302, 303, 307, 308):
        return ("ok", f"HTTP {status}")
    if status == 403:
        if _mentions_region_block(text):
            return ("region-blocked",
                    f"HTTP {status}, service refuses this region")
        if "abuse" in text.lower():
            return ("blocked",
                    "HTTP 403 abuse / rate-limit detection")
        return ("blocked", f"HTTP {status} forbidden")
    if status == 429:
        return ("blocked", "HTTP 429 rate-limited")
    if status >= 500:
        return ("error", f"HTTP {status} from the service")
    return ("blocked", f"HTTP {status}")


def run_verdicts(spec, fetch, timeout, exit_country_code=None):
    """Probe every VERDICT_SERVICES URL through the proxy.

    Returns {key: {"service", "url", "verdict", "evidence", "status"}}.
    A fetch that raises (timeout, DNS, TLS, proxy refusal) is
    "blocked" — the exit could not reach the service at all.
    """
    out = {}
    for key, label, url in VERDICT_SERVICES:
        try:
            res = fetch(spec, url, timeout)
        except Exception as e:
            out[key] = {"service": label, "url": url,
                        "verdict": "blocked",
                        "evidence": f"{type(e).__name__}: {e}",
                        "status": None}
            continue
        verdict, evidence = classify_verdict(key, res, exit_country_code)
        out[key] = {"service": label, "url": url, "verdict": verdict,
                    "evidence": evidence, "status": res.status}
    return out


# Streaming probes (stage 4)
# --------------------------------------------------------------------------
#
# Same shape as the AI-service verdicts, aimed at streaming services:
# one small GET of a public page per service, through the same proxy,
# redirects not followed. No accounts or logins are involved, so this
# reports reachability and region-block *signals* only — an "ok" means
# the public page was served without saying this region is unserved;
# it cannot guarantee playback after login will not still be
# geo-fenced. Region-block pages are often served with HTTP 200, so
# the body (and redirect target) is checked for block wording, not
# just the status code.

# (key, display name, probe URL)
STREAMING_SERVICES = (
    ("netflix", "Netflix", "https://www.netflix.com/"),
    ("disneyplus", "Disney+", "https://www.disneyplus.com/"),
    ("spotify", "Spotify", "https://open.spotify.com/"),
    ("bbc_iplayer", "BBC iPlayer", "https://www.bbc.co.uk/iplayer"),
    ("hulu", "Hulu", "https://www.hulu.com/"),
)

# Per-service region-block wording, on top of the generic
# REGION_MARKERS. Lowercase substrings matched against the body.
STREAMING_EXTRA_MARKERS = {
    "netflix": ("netflix is not available",),
    "disneyplus": ("disney+ is not available", "coming soon"),
    "spotify": ("spotify is currently not available",),
    "bbc_iplayer": ("only available in the uk", "outside the uk",
                    "only available to viewers in the uk"),
    "hulu": ("only available in the united states",),
}

# Redirect targets that themselves say "not served here".
STREAMING_REDIRECT_MARKERS = ("not-available", "not_available",
                              "unavailable", "coming-soon",
                              "coming_soon", "geo-block", "geoblock")


def classify_streaming(service, res, exit_country_code=None):
    """Classify one streaming probe response. Returns (verdict,
    evidence) with the same vocabulary as classify_verdict minus
    "sent-to-china": ok | region-blocked | captcha | blocked | error.
    """
    status = res.status
    text = _body_text(res).lower()
    if _is_cloudflare_challenge(res):
        return ("captcha",
                f"HTTP {status}, Cloudflare verification page served")
    markers = REGION_MARKERS + STREAMING_EXTRA_MARKERS.get(service, ())
    if any(m in text for m in markers):
        return ("region-blocked",
                f"HTTP {status}, page says this region is not served"
                + (f" (exit in {exit_country_code})"
                   if exit_country_code else ""))
    loc = (res.headers.get("location") or "").lower()
    if status in (301, 302, 303, 307, 308) and \
            any(m in loc for m in STREAMING_REDIRECT_MARKERS):
        return ("region-blocked",
                f"HTTP {status}, redirects to {loc} — "
                f"this region is not served")
    if status in (200, 301, 302, 303, 307, 308):
        return ("ok", f"HTTP {status}"
                + (f", redirects to {loc}" if loc else ""))
    if status == 429:
        return ("blocked", "HTTP 429 rate-limited")
    if status >= 500:
        return ("error", f"HTTP {status} from the service")
    return ("blocked", f"HTTP {status}")


def run_streaming(spec, fetch, timeout, exit_country_code=None):
    """Probe every STREAMING_SERVICES URL through the proxy.

    Returns {key: {"service", "url", "verdict", "evidence", "status"}},
    exactly like run_verdicts; a failed fetch is "blocked".
    """
    out = {}
    for key, label, url in STREAMING_SERVICES:
        try:
            res = fetch(spec, url, timeout)
        except Exception as e:
            out[key] = {"service": label, "url": url,
                        "verdict": "blocked",
                        "evidence": f"{type(e).__name__}: {e}",
                        "status": None}
            continue
        verdict, evidence = classify_streaming(
            key, res, exit_country_code)
        out[key] = {"service": label, "url": url, "verdict": verdict,
                    "evidence": evidence, "status": res.status}
    return out


def latency_points(median_ms):
    """Latency sub-score (20 max) from the median sample."""
    if median_ms is None:
        return 0
    if median_ms <= 150:
        return 20
    if median_ms <= 300:
        return 15
    if median_ms <= 600:
        return 10
    if median_ms <= 1200:
        return 5
    return 0


def score_result(alive, median_ms, anonymity, dns_mode):
    """Overall score (100 max) and letter grade.

    alive 30 + latency 20 + anonymity 30 + DNS 20. A dead proxy scores
    0 outright — the other checks never ran.
    """
    if not alive:
        return 0, "F"
    pts = 30 + latency_points(median_ms)
    pts += ANONYMITY_POINTS.get(anonymity, 10)
    pts += 20 if dns_mode == "remote" else 0
    if pts >= 80:
        grade = "A"
    elif pts >= 60:
        grade = "B"
    elif pts >= 40:
        grade = "C"
    else:
        grade = "D"
    return pts, grade


def run_check(spec, timeout=10.0, samples=5, fetch=None, direct_fetch=None,
              verdicts=False, streaming=False):
    """Run the full checkup. Returns a JSON-able result dict.

    verdicts=True additionally probes the AI services (stage 2) once
    the proxy is known alive; streaming=True likewise probes the
    streaming services (stage 4). Both are reported as-is and do not
    change the 0-100 score.
    """
    fetch = fetch or http_fetch_via_proxy
    direct_fetch = direct_fetch or http_get_direct
    result = {"proxy": spec.display, "scheme": spec.scheme,
              "alive": False, "exit_ip": None, "country": None,
              "country_code": None, "city": None, "isp": None,
              "org": None, "asn": None, "latency_ms": None,
              "anonymity": "unknown", "anonymity_evidence": [],
              "dns": {"mode": "unknown", "evidence": "not run"},
              "verdicts": None, "streaming": None,
              "direct_ip": None, "score": 0, "grade": "F",
              "error": None}

    direct = direct_fetch(IP_API_URL, timeout)
    if direct and direct.get("status") == "success":
        result["direct_ip"] = direct.get("query")

    try:
        first = fetch(spec, IP_API_URL, timeout)
        geo = {}
        if first.status == 200:
            try:
                geo = json.loads(first.body.decode("utf-8", "replace"))
            except ValueError:
                geo = {}
        if first.status != 200 or geo.get("status") != "success":
            raise ProxyError(
                f"IP info endpoint returned HTTP {first.status}")
    except Exception as e:
        result["error"] = f"{type(e).__name__}: {e}"
        return result

    samples_ms = [first.elapsed_ms]
    for _ in range(max(0, samples - 1)):
        try:
            samples_ms.append(fetch(spec, IP_API_URL, timeout).elapsed_ms)
        except Exception:
            pass
    median_ms = statistics.median(samples_ms)
    result["latency_ms"] = {
        "median": round(median_ms),
        "min": round(min(samples_ms)),
        "max": round(max(samples_ms)),
        "samples": len(samples_ms),
    }

    result.update(alive=True, exit_ip=geo.get("query"),
                  country=geo.get("country"), country_code=geo.get("countryCode"),
                  city=geo.get("city"), isp=geo.get("isp"),
                  org=geo.get("org"), asn=geo.get("as"))

    try:
        hb = fetch(spec, HEADERS_URL, timeout)
        seen = {}
        if hb.status == 200:
            try:
                seen = json.loads(hb.body.decode("utf-8", "replace")).get(
                    "headers", {})
            except ValueError:
                seen = {}
        anon, evidence = grade_anonymity(seen, result["exit_ip"],
                                         result["direct_ip"])
    except Exception:
        anon, evidence = ("unknown",
                          ["header-echo endpoint unreachable through "
                           "the proxy"])
    result["anonymity"] = anon
    result["anonymity_evidence"] = evidence

    result["dns"] = dns_probe(spec, fetch, timeout)

    if verdicts:
        result["verdicts"] = run_verdicts(
            spec, fetch, timeout, result.get("country_code"))
    if streaming:
        result["streaming"] = run_streaming(
            spec, fetch, timeout, result.get("country_code"))

    result["score"], result["grade"] = score_result(
        True, median_ms, anon, result["dns"]["mode"])
    return result


# --------------------------------------------------------------------------
# Subscription mode (stage 3)
# --------------------------------------------------------------------------

# Clash proxy types this tool can speak itself, without a core.
DIRECT_TYPES = ("socks5", "http")


def parse_subscription_text(text):
    """Parse Clash subscription YAML text into a dict.

    Needs PyYAML; without it this raises ProxyError with an install
    hint instead of crashing with an ImportError traceback.
    """
    try:
        import yaml
    except ImportError:
        raise ProxyError(
            "subscription mode needs PyYAML: pip install pyyaml")
    try:
        data = yaml.safe_load(text)
    except Exception as e:
        raise ProxyError(f"cannot parse subscription YAML: {e}")
    if not isinstance(data, dict):
        raise ProxyError("subscription YAML is not a mapping")
    proxies = data.get("proxies")
    if not isinstance(proxies, list) or not proxies:
        raise ProxyError("subscription YAML has no non-empty 'proxies' list")
    return data


def load_subscription(path):
    """Read and parse a Clash subscription YAML file."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError as e:
        raise ProxyError(f"cannot read subscription file: {e}")
    return parse_subscription_text(text)


def proxy_entry_to_spec(entry):
    """Map one Clash `proxies:` entry to a ProxySpec.

    Returns (spec, None) for directly testable types, or
    (None, reason) when the entry cannot be checked without a core
    or is malformed. Never raises on a bad entry: one broken node in
    a subscription must not abort the whole scorecard.
    """
    if not isinstance(entry, dict):
        return None, "entry is not a mapping"
    ptype = str(entry.get("type") or "").lower()
    if ptype not in DIRECT_TYPES:
        return None, (f"type {ptype or '?'} needs a core "
                      "(use --controller)")
    server = entry.get("server")
    port = entry.get("port")
    if not server or not isinstance(port, int) or not 1 <= port <= 65535:
        return None, "missing or invalid server/port"
    return ProxySpec(ptype, str(server), port,
                     entry.get("username"), entry.get("password")), None


def group_membership(sub):
    """{proxy name: [group names]} from `proxy-groups:` (order kept)."""
    membership = {}
    for group in sub.get("proxy-groups") or []:
        if not isinstance(group, dict):
            continue
        gname = group.get("name")
        if not gname:
            continue
        for pname in group.get("proxies") or []:
            membership.setdefault(str(pname), []).append(str(gname))
    return membership


class ControllerClient:
    """Minimal Mihomo external-controller client for group selection.

    ``request`` is injectable for --self-test: it takes
    (method, path, body_dict_or_None) and returns (status, parsed_json).
    The default implementation talks plain HTTP to the controller,
    ignoring environment proxies (the controller is a local API).
    """

    def __init__(self, base_url, secret=None, timeout=10.0, request=None):
        self.base_url = base_url.rstrip("/")
        self.secret = secret
        self.timeout = timeout
        self._request = request or self._http_request

    def _http_request(self, method, path, body):
        url = self.base_url + path
        data = None
        headers = {"User-Agent": USER_AGENT}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers,
                                       method=method)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, {}
        except Exception as e:
            raise ProxyError(
                f"controller request failed: {type(e).__name__}: {e}")

    def current_selection(self, group):
        """The node currently selected in `group` (its `now` field)."""
        status, data = self._request(
            "GET", f"/proxies/{quote(str(group), safe='')}", None)
        if status != 200 or not isinstance(data, dict):
            raise ProxyError(
                f"controller: cannot read group {group!r} "
                f"(HTTP {status})")
        return data.get("now")

    def select(self, group, node):
        """Select `node` in `group`. Raises ProxyError on failure."""
        status, _data = self._request(
            "PUT", f"/proxies/{quote(str(group), safe='')}",
            {"name": str(node)})
        if status not in (200, 204):
            raise ProxyError(
                f"controller: cannot select {node!r} in {group!r} "
                f"(HTTP {status})")


def _rank_key(row):
    """Checked nodes first: score desc, then median latency asc."""
    res = row.get("result") or {}
    lat = (res.get("latency_ms") or {}).get("median")
    return (0 if row["status"] == "checked" else 1,
            -(res.get("score") or 0),
            lat if lat is not None else float("inf"),
            row["name"])


def run_subscription(sub, timeout=10.0, samples=5, verdicts=False,
                     streaming=False,
                     fetch=None, direct_fetch=None, controller=None,
                     controller_group=None, via_spec=None, limit=None):
    """Score every node in a parsed subscription. Returns a report dict.

    Direct mode: socks5/http nodes are checked as-is, other types are
    skipped with a reason. Controller mode (controller + via_spec):
    each named node is selected in `controller_group` and checked
    through via_spec (the core's local proxy port); the group's
    original selection is restored in a finally block, even when a
    check blows up.
    """
    if controller is not None and via_spec is None:
        raise ProxyError("controller mode needs a --via proxy")
    membership = group_membership(sub)
    entries = [e for e in (sub.get("proxies") or [])
               if isinstance(e, dict) and e.get("name")]
    if limit is not None:
        entries = entries[:limit]

    original = None
    if controller is not None:
        original = controller.current_selection(controller_group)

    rows = []
    try:
        for entry in entries:
            name = str(entry["name"])
            row = {"name": name,
                   "type": str(entry.get("type") or "?"),
                   "groups": membership.get(name, []),
                   "status": "skipped", "skip_reason": None,
                   "result": None}
            if controller is not None:
                try:
                    controller.select(controller_group, name)
                except ProxyError as e:
                    row["skip_reason"] = str(e)
                    rows.append(row)
                    continue
                row["result"] = run_check(
                    via_spec, timeout=timeout, samples=samples,
                    fetch=fetch, direct_fetch=direct_fetch,
                    verdicts=verdicts, streaming=streaming)
                row["status"] = "checked"
            else:
                spec, reason = proxy_entry_to_spec(entry)
                if spec is None:
                    row["skip_reason"] = reason
                else:
                    row["result"] = run_check(
                        spec, timeout=timeout, samples=samples,
                        fetch=fetch, direct_fetch=direct_fetch,
                        verdicts=verdicts, streaming=streaming)
                    row["status"] = "checked"
            rows.append(row)
    finally:
        if controller is not None and original:
            try:
                controller.select(controller_group, original)
            except ProxyError:
                pass  # best effort: the scorecard still stands

    rows.sort(key=_rank_key)
    checked = [r for r in rows if r["status"] == "checked"]
    alive = [r for r in checked if r["result"] and r["result"]["alive"]]
    best_by_group = {}
    for row in alive:  # rows are ranked, first alive per group wins
        for gname in row["groups"]:
            best_by_group.setdefault(gname, row["name"])
    return {"mode": "controller" if controller is not None else "direct",
            "controller_group": controller_group,
            "total": len(rows), "checked": len(checked),
            "alive": len(alive), "skipped": len(rows) - len(checked),
            "best_by_group": best_by_group, "nodes": rows}


def render_subscription_table(report):
    """Compact ranked scorecard for a whole subscription."""
    lines = [f"egress-check subscription ({report['mode']} mode): "
             f"{report['alive']}/{report['checked']} checked nodes alive, "
             f"{report['skipped']} skipped, {report['total']} total"]
    header = f"{'#':<4}{'node':<28}{'type':<10}{'score':<11}{'exit':<24}latency"
    lines.append(header)
    lines.append("-" * len(header))
    rank = 0
    for row in report["nodes"]:
        if row["status"] != "checked":
            continue
        rank += 1
        res = row["result"]
        score = f"{res['score']}/100 ({res['grade']})"
        if res["alive"]:
            geo = res["country_code"] or res["country"] or "?"
            exit_ = f"{res['exit_ip'] or '?'} ({geo})"
            lat = f"{res['latency_ms']['median']} ms"
        else:
            exit_, lat = "dead", "-"
        lines.append(f"{rank:<4}{row['name'][:27]:<28}"
                     f"{row['type'][:9]:<10}{score:<11}"
                     f"{exit_[:23]:<24}{lat}")
        if res.get("verdicts"):
            ok = sum(1 for v in res["verdicts"].values()
                     if v["verdict"] == "ok")
            bad = [f"{v['service']}:{v['verdict']}"
                   for v in res["verdicts"].values()
                   if v["verdict"] != "ok"]
            detail = f"{ok}/{len(res['verdicts'])} services ok"
            if bad:
                detail += "; " + ", ".join(bad)
            lines.append(f"{'':<4}verdicts: {detail}")
        if res.get("streaming"):
            ok = sum(1 for v in res["streaming"].values()
                     if v["verdict"] == "ok")
            bad = [f"{v['service']}:{v['verdict']}"
                   for v in res["streaming"].values()
                   if v["verdict"] != "ok"]
            detail = f"{ok}/{len(res['streaming'])} services ok"
            if bad:
                detail += "; " + ", ".join(bad)
            lines.append(f"{'':<4}streaming: {detail}")
    skipped = [r for r in report["nodes"] if r["status"] != "checked"]
    if skipped:
        lines.append("skipped:")
        for row in skipped:
            lines.append(f"  {row['name']} ({row['type']}) — "
                         f"{row['skip_reason']}")
    if report["best_by_group"]:
        lines.append("best per group:")
        for gname in sorted(report["best_by_group"]):
            lines.append(f"  {gname}: {report['best_by_group'][gname]}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

def render_table(result):
    """Human-readable scorecard. Never prints proxy credentials."""
    def row(label, value):
        return f"{label:<12} {value}"

    lines = [f"egress-check  {result['proxy']}"]
    if not result["alive"]:
        lines.append(row("alive", "no"))
        lines.append(row("error", result["error"] or "unknown"))
        lines.append(row("score", "0/100 (F)"))
        return "\n".join(lines)
    geo = ", ".join(x for x in (result["city"], result["country"])
                    if x)
    if result["country_code"]:
        geo += f" ({result['country_code']})"
    lat = result["latency_ms"]
    lines.append(row("alive", "yes"))
    lines.append(row("exit IP", result["exit_ip"] or "n/a"))
    lines.append(row("geo", geo or "n/a"))
    lines.append(row("ASN", result["asn"] or "n/a"))
    lines.append(row("ISP", result["isp"] or result["org"] or "n/a"))
    lines.append(row("latency",
                     f"median {lat['median']} ms "
                     f"(min {lat['min']}, max {lat['max']}; "
                     f"{lat['samples']} samples)"))
    lines.append(row("anonymity",
                     result["anonymity"] + " — " +
                     "; ".join(result["anonymity_evidence"])))
    lines.append(row("DNS",
                     result["dns"]["mode"] + " — " +
                     result["dns"]["evidence"]))
    if result.get("verdicts"):
        lines.append("verdicts")
        for key, _label, _url in VERDICT_SERVICES:
            v = result["verdicts"][key]
            lines.append(f"  {v['service']:<11} {v['verdict']} — "
                         f"{v['evidence']}")
    if result.get("streaming"):
        lines.append("streaming")
        for key, _label, _url in STREAMING_SERVICES:
            v = result["streaming"][key]
            lines.append(f"  {v['service']:<11} {v['verdict']} — "
                         f"{v['evidence']}")
    lines.append(row("score",
                     f"{result['score']}/100 ({result['grade']})"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# History and comparison (stage 4)
# --------------------------------------------------------------------------

def _utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def history_entry(kind, payload, ts=None):
    """Wrap one run for the history file. kind is "single" or
    "subscription"; payload is the run_check result or the
    run_subscription report. Payloads never contain credentials:
    results carry only the credential-free proxy display form."""
    return {"ts": ts or _utc_now(), "version": VERSION, "kind": kind,
            "payload": payload}


def append_history(path, entry):
    """Append one entry as a JSON line, creating the file if needed."""
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError as e:
        raise ProxyError(f"cannot write history file {path}: {e}")


def load_history(path):
    """Read all entries from a JSONL history file, oldest first.

    Blank lines are skipped. A missing file or a corrupt line raises
    ProxyError — history is evidence, so it is never silently dropped.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        raise ProxyError(f"history file not found: {path}")
    except OSError as e:
        raise ProxyError(f"cannot read history file {path}: {e}")
    entries = []
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError as e:
            raise ProxyError(
                f"history file {path} line {lineno}: not valid JSON ({e})")
        if not isinstance(entry, dict) or "kind" not in entry \
                or "payload" not in entry:
            raise ProxyError(
                f"history file {path} line {lineno}: not a history entry")
        entries.append(entry)
    return entries


def latest_matching(entries, kind, proxy_display=None):
    """Most recent entry of the given kind (and proxy, for single
    runs), or None when the history has no match yet."""
    for entry in reversed(entries):
        if entry.get("kind") != kind:
            continue
        if kind == "single" and proxy_display is not None and \
                (entry.get("payload") or {}).get("proxy") != proxy_display:
            continue
        return entry
    return None


def _verdict_changes(old_verdicts, new_verdicts):
    """{key: {"from": old, "to": new}} for services whose verdict
    differs. A side without verdicts counts as None."""
    old_verdicts = old_verdicts or {}
    new_verdicts = new_verdicts or {}
    changes = {}
    for key in sorted(set(old_verdicts) | set(new_verdicts)):
        old = (old_verdicts.get(key) or {}).get("verdict")
        new = (new_verdicts.get(key) or {}).get("verdict")
        if old != new:
            changes[key] = {"from": old, "to": new}
    return changes


def _latency_delta(current, previous):
    cur = (current.get("latency_ms") or {}).get("median")
    prev = (previous.get("latency_ms") or {}).get("median")
    if cur is None or prev is None:
        return None
    return cur - prev


def compare_single(current, previous):
    """Delta between two run_check results for the same proxy."""
    return {
        "score_delta": (current.get("score") or 0)
                       - (previous.get("score") or 0),
        "grade_from": previous.get("grade"),
        "grade_to": current.get("grade"),
        "alive_from": bool(previous.get("alive")),
        "alive_to": bool(current.get("alive")),
        "latency_delta_ms": _latency_delta(current, previous),
        "exit_ip_from": previous.get("exit_ip"),
        "exit_ip_to": current.get("exit_ip"),
        "country_code_from": previous.get("country_code"),
        "country_code_to": current.get("country_code"),
        "anonymity_from": previous.get("anonymity"),
        "anonymity_to": current.get("anonymity"),
        "dns_from": (previous.get("dns") or {}).get("mode"),
        "dns_to": (current.get("dns") or {}).get("mode"),
        "verdict_changes": _verdict_changes(previous.get("verdicts"),
                                            current.get("verdicts")),
        "streaming_changes": _verdict_changes(
            previous.get("streaming"), current.get("streaming")),
    }


def compare_subscription(current, previous):
    """Per-node deltas between two run_subscription reports,
    matched by node name."""
    prev_by_name = {r["name"]: r for r in previous.get("nodes") or []}
    nodes = {}
    added = []
    improved = worsened = unchanged = 0
    for row in current.get("nodes") or []:
        name = row["name"]
        prev_row = prev_by_name.get(name)
        if prev_row is None:
            added.append(name)
            continue
        cur_res = row.get("result") or {}
        prev_res = prev_row.get("result") or {}
        delta = {
            "status_from": prev_row.get("status"),
            "status_to": row.get("status"),
            "score_delta": (cur_res.get("score") or 0)
                           - (prev_res.get("score") or 0)
            if row.get("status") == "checked"
            and prev_row.get("status") == "checked" else None,
            "alive_from": bool(prev_res.get("alive")),
            "alive_to": bool(cur_res.get("alive")),
            "latency_delta_ms": _latency_delta(cur_res, prev_res),
            "exit_ip_from": prev_res.get("exit_ip"),
            "exit_ip_to": cur_res.get("exit_ip"),
            "verdict_changes": _verdict_changes(prev_res.get("verdicts"),
                                                cur_res.get("verdicts")),
            "streaming_changes": _verdict_changes(
                prev_res.get("streaming"), cur_res.get("streaming")),
        }
        nodes[name] = delta
        if delta["score_delta"] is not None:
            if delta["score_delta"] > 0:
                improved += 1
            elif delta["score_delta"] < 0:
                worsened += 1
            else:
                unchanged += 1
    current_names = {r["name"] for r in current.get("nodes") or []}
    removed = [n for n in prev_by_name if n not in current_names]
    return {"nodes": nodes, "added": added, "removed": removed,
            "improved": improved, "worsened": worsened,
            "unchanged": unchanged}


def _signed(value):
    return f"+{value}" if value > 0 else str(value)


def render_comparison_single(cmp, previous_ts):
    """Human-readable delta block for a single-node comparison."""
    lines = [f"compared with previous run ({previous_ts}):"]
    bits = [f"score {_signed(cmp['score_delta'])}"]
    if cmp["grade_from"] != cmp["grade_to"]:
        bits.append(f"grade {cmp['grade_from']} -> {cmp['grade_to']}")
    if cmp["alive_from"] != cmp["alive_to"]:
        bits.append("alive " + ("yes" if cmp["alive_to"] else "no")
                    + " (was " + ("yes" if cmp["alive_from"] else "no")
                    + ")")
    if cmp["latency_delta_ms"] is not None:
        bits.append(f"latency {_signed(cmp['latency_delta_ms'])} ms")
    lines.append("  " + ", ".join(bits))
    if cmp["exit_ip_from"] != cmp["exit_ip_to"]:
        lines.append(f"  exit IP {cmp['exit_ip_from']} -> "
                     f"{cmp['exit_ip_to']}")
    if cmp["country_code_from"] != cmp["country_code_to"]:
        lines.append(f"  country {cmp['country_code_from']} -> "
                     f"{cmp['country_code_to']}")
    if cmp["anonymity_from"] != cmp["anonymity_to"]:
        lines.append(f"  anonymity {cmp['anonymity_from']} -> "
                     f"{cmp['anonymity_to']}")
    if cmp["dns_from"] != cmp["dns_to"]:
        lines.append(f"  DNS {cmp['dns_from']} -> {cmp['dns_to']}")
    for key, change in cmp["verdict_changes"].items():
        lines.append(f"  verdict {key}: {change['from']} -> "
                     f"{change['to']}")
    for key, change in cmp.get("streaming_changes", {}).items():
        lines.append(f"  streaming {key}: {change['from']} -> "
                     f"{change['to']}")
    if len(lines) == 2 and cmp["score_delta"] == 0 and \
            cmp["latency_delta_ms"] in (None, 0):
        lines.append("  no change in score, latency, exit, verdicts "
                     "or streaming")
    return "\n".join(lines)


def render_comparison_subscription(cmp, previous_ts):
    """Human-readable delta block for a subscription comparison."""
    lines = [f"compared with previous run ({previous_ts}): "
             f"{cmp['improved']} improved, {cmp['worsened']} worsened, "
             f"{cmp['unchanged']} unchanged"]
    for name in sorted(cmp["nodes"]):
        d = cmp["nodes"][name]
        bits = []
        if d["score_delta"]:
            bits.append(f"score {_signed(d['score_delta'])}")
        if d["alive_from"] != d["alive_to"]:
            bits.append("alive " + ("yes" if d["alive_to"] else "no"))
        if d["latency_delta_ms"]:
            bits.append(f"latency {_signed(d['latency_delta_ms'])} ms")
        if d["exit_ip_from"] != d["exit_ip_to"]:
            bits.append(f"exit {d['exit_ip_from']} -> {d['exit_ip_to']}")
        for key, change in d["verdict_changes"].items():
            bits.append(f"{key}: {change['from']} -> {change['to']}")
        for key, change in d.get("streaming_changes", {}).items():
            bits.append(f"streaming {key}: {change['from']} -> "
                        f"{change['to']}")
        if bits:
            lines.append(f"  {name}: " + ", ".join(bits))
    if cmp["added"]:
        lines.append("  added: " + ", ".join(sorted(cmp["added"])))
    if cmp["removed"]:
        lines.append("  removed: " + ", ".join(sorted(cmp["removed"])))
    return "\n".join(lines)


def render_history_summary(entries, limit=20):
    """One line per stored run, newest first (last `limit` runs)."""
    if not entries:
        return "history is empty: no runs recorded yet"
    shown = entries[-limit:]
    lines = [f"history: {len(entries)} run(s) recorded"
             + (f", showing last {len(shown)}" if len(shown) < len(entries)
                else "")]
    for entry in reversed(shown):
        payload = entry.get("payload") or {}
        if entry.get("kind") == "subscription":
            best = next((r for r in payload.get("nodes") or []
                         if r.get("status") == "checked"
                         and (r.get("result") or {}).get("alive")), None)
            best_text = (f"best {best['name']} "
                         f"{best['result']['score']}/100"
                         if best else "no node alive")
            lines.append(
                f"{entry.get('ts')}  subscription  "
                f"{payload.get('alive')}/{payload.get('checked')} alive, "
                f"{best_text}")
        else:
            lat = (payload.get("latency_ms") or {}).get("median")
            lines.append(
                f"{entry.get('ts')}  {payload.get('proxy')}  "
                f"{payload.get('score')}/100 ({payload.get('grade')})"
                + (f", {lat} ms" if lat is not None else ", dead"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Scheduled patrol (--watch)
# --------------------------------------------------------------------------

def run_watch(pass_fn, interval, count=None, sleep_fn=None):
    """Run pass_fn(iteration) repeatedly, every `interval` seconds.

    pass_fn takes the 1-based iteration number and returns an exit
    code (0 alive / 1 dead / 2 usage or config error). The patrol
    stops when `count` passes have completed (forever when count is
    None), when a pass returns 2 (config errors do not heal by
    retrying), or on KeyboardInterrupt. There is no sleep after the
    final pass. Returns the last completed pass's exit code, or 130
    when interrupted before the first pass completed. sleep_fn is
    injectable for tests (defaults to time.sleep).
    """
    if interval is None or interval <= 0:
        raise ValueError("watch interval must be positive")
    if count is not None and count < 1:
        raise ValueError("watch count must be at least 1")
    sleep = sleep_fn if sleep_fn is not None else time.sleep
    last_code = None
    iteration = 0
    try:
        while count is None or iteration < count:
            iteration += 1
            last_code = pass_fn(iteration)
            if last_code == 2:
                return 2
            if count is not None and iteration >= count:
                break
            sleep(interval)
    except KeyboardInterrupt:
        return last_code if last_code is not None else 130
    return last_code


# --------------------------------------------------------------------------
# Self-test (fully offline)
# --------------------------------------------------------------------------

class _FakeSocket:
    """A socket that replays canned bytes and records what was sent."""

    def __init__(self, recv_bytes):
        self._recv = recv_bytes
        self.sent = b""
        self.timeout = None

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        chunk, self._recv = self._recv[:n], self._recv[n:]
        return chunk

    def settimeout(self, timeout):
        self.timeout = timeout

    def close(self):
        pass


def _stub_fetch_factory():
    """A fake fetch() serving canned responses for --self-test."""
    def fetch(spec, url, timeout):
        if "ip-api.com" in url:
            body = json.dumps({
                "status": "success", "country": "United States",
                "countryCode": "US", "city": "Los Angeles",
                "isp": "Example ISP", "org": "Example Org",
                "as": "AS12345 Example", "query": "203.0.113.7"}).encode()
            return FetchResult(200, {}, body, 120.0)
        if "httpbin.org" in url:
            body = json.dumps({"headers": {
                "Host": "httpbin.org", "User-Agent": "egress-check"}}).encode()
            return FetchResult(200, {}, body, 90.0)
        if "example.com" in url:
            return FetchResult(200, {}, b"<!doctype html>", 100.0)
        if "generativelanguage.googleapis.com" in url:
            body = json.dumps({"error": {
                "code": 400,
                "message": "API key not valid. Please pass a valid "
                           "API key."}}).encode()
            return FetchResult(400, {}, body, 80.0)
        if "claude.ai" in url:
            return FetchResult(200, {}, b"<html>Claude</html>", 110.0)
        if "chatgpt.com" in url:
            return FetchResult(200, {}, b"<html>ChatGPT</html>", 100.0)
        if "youtube.com" in url:
            return FetchResult(200, {}, b"<html>YouTube</html>", 130.0)
        if "api.github.com" in url:
            body = json.dumps(
                {"current_user_url": "https://api.github.com/user"}).encode()
            return FetchResult(200, {}, body, 90.0)
        if "google.com" in url:
            return FetchResult(200, {}, b"<html>Google</html>", 95.0)
        if "netflix.com" in url:
            return FetchResult(200, {}, b"<html>Netflix</html>", 105.0)
        if "disneyplus.com" in url:
            return FetchResult(200, {}, b"<html>Disney+</html>", 115.0)
        if "spotify.com" in url:
            return FetchResult(200, {}, b"<html>Spotify</html>", 85.0)
        if "bbc.co.uk" in url:
            return FetchResult(200, {}, b"<html>BBC iPlayer</html>", 95.0)
        if "hulu.com" in url:
            return FetchResult(200, {}, b"<html>Hulu</html>", 100.0)
        raise ProxyError(f"stub: unexpected URL {url}")
    return fetch


def _stub_direct(url, timeout):
    return {"status": "success", "query": "198.51.100.9"}


def self_test():
    """Offline checks. Returns True when every test passes."""
    tests = []

    def check(name):
        def deco(fn):
            tests.append((name, fn))
            return fn
        return deco

    @check("parse: socks5 with auth and default ports")
    def _():
        s = parse_proxy_url("socks5://user:pass@host.example:1080")
        assert (s.scheme, s.host, s.port, s.username, s.password) == \
            ("socks5", "host.example", 1080, "user", "pass")
        assert parse_proxy_url("socks5://h").port == 1080
        assert parse_proxy_url("http://h").port == 8080
        assert parse_proxy_url("https://h:8443").port == 8443
        assert parse_proxy_url("socks5://h").display == "socks5://h:1080"

    @check("parse: bad scheme / host / port rejected")
    def _():
        for bad in ("ftp://h:21", "http://", "socks5://h:0",
                    "socks5://h:99999", "socks5://h:abc", "not a url"):
            try:
                parse_proxy_url(bad)
            except ProxyError:
                continue
            raise AssertionError(f"{bad!r} should have been rejected")

    @check("socks5: no-auth handshake bytes")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        fake = _FakeSocket(bytes([5, 0]) +          # greeting reply
                           bytes([5, 0, 0, 1, 203, 0, 113, 1, 0, 80]))
        sock = socks5_connect(spec, "example.com", 80, 5,
                              _connect=lambda a, timeout: fake)
        assert sock is fake
        assert fake.sent == (bytes([5, 1, 0]) +     # greeting: no auth
                             bytes([5, 1, 0, 3, 11]) +
                             b"example.com" + (80).to_bytes(2, "big"))

    @check("socks5: user/pass auth handshake bytes")
    def _():
        spec = parse_proxy_url("socks5://u:p@127.0.0.1:1080")
        fake = _FakeSocket(bytes([5, 2]) + bytes([1, 0]) +
                           bytes([5, 0, 0, 1, 1, 2, 3, 4, 1, 187]))
        socks5_connect(spec, "example.com", 443, 5,
                       _connect=lambda a, timeout: fake)
        assert fake.sent == (bytes([5, 1, 2]) +     # greeting: user/pass
                             bytes([1, 1]) + b"u" + bytes([1]) + b"p" +
                             bytes([5, 1, 0, 3, 11]) + b"example.com" +
                             (443).to_bytes(2, "big"))

    @check("socks5: refused CONNECT raises")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        fake = _FakeSocket(bytes([5, 0]) + bytes([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
        try:
            socks5_connect(spec, "example.com", 80, 5,
                           _connect=lambda a, timeout: fake)
        except ProxyError as e:
            assert "refused" in str(e)
            return
        raise AssertionError("expected ProxyError")

    @check("http: content-length and chunked bodies parse")
    def _():
        body = b'{"a":1}'
        fake = _FakeSocket(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n" + body)
        status, headers, got = read_http_response(fake, 5)
        assert (status, got) == (200, body)
        fake = _FakeSocket(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n")
        status, headers, got = read_http_response(fake, 5)
        assert got == b"Wikipedia"

    @check("http proxy: CONNECT tunnel + absolute-URI fallback")
    def _():
        spec = parse_proxy_url("http://127.0.0.1:8080")
        fake = _FakeSocket(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        sock = http_proxy_connect(spec, "example.com", 80, 5,
                                  _connect=lambda a, timeout: fake)
        assert sock is fake
        assert fake.sent.startswith(b"CONNECT example.com:80 HTTP/1.1")
        # CONNECT refused -> fall back to absolute-URI GET for plain HTTP
        fake1 = _FakeSocket(b"HTTP/1.1 403 Forbidden\r\n\r\n")
        fake2 = _FakeSocket(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        fakes = [fake1, fake2]
        res = http_fetch_via_proxy(
            spec, "http://example.com/", 5,
            _connect=lambda a, timeout: fakes.pop(0))
        assert res.status == 200 and res.body == b"{}"
        assert fake2.sent.startswith(b"GET http://example.com/")

    @check("anonymity: transparent / anonymous / elite / unknown")
    def _():
        grade, _ = grade_anonymity(
            {"X-Forwarded-For": "198.51.100.9"}, "203.0.113.7",
            "198.51.100.9")
        assert grade == "transparent"
        grade, _ = grade_anonymity(
            {"Via": "1.1 proxy"}, "203.0.113.7", "198.51.100.9")
        assert grade == "anonymous"
        grade, _ = grade_anonymity(
            {"Host": "httpbin.org"}, "203.0.113.7", "198.51.100.9")
        assert grade == "elite"
        grade, _ = grade_anonymity(
            {"Host": "httpbin.org"}, "203.0.113.7", "203.0.113.7")
        assert grade == "transparent"  # exit == direct

    @check("scoring: boundaries and dead proxy")
    def _():
        assert score_result(True, 100, "elite", "remote") == (100, "A")
        assert score_result(True, 250, "anonymous", "remote") == (85, "A")
        assert score_result(True, 900, "anonymous", "unknown") == (55, "C")
        assert score_result(True, 5000, "transparent", "unknown") == (30, "D")
        assert score_result(False, None, "unknown", "unknown") == (0, "F")
        assert latency_points(150) == 20
        assert latency_points(1200) == 5
        assert latency_points(1201) == 0

    @check("run_check: stubbed happy path scores 100 (A)")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        res = run_check(spec, timeout=5, samples=3,
                        fetch=_stub_fetch_factory(),
                        direct_fetch=_stub_direct)
        assert res["alive"] is True
        assert res["exit_ip"] == "203.0.113.7"
        assert res["country_code"] == "US"
        assert res["anonymity"] == "elite"
        assert res["dns"]["mode"] == "remote"
        assert (res["score"], res["grade"]) == (100, "A")
        table = render_table(res)
        assert "203.0.113.7" in table and "100/100 (A)" in table
        data = json.loads(json.dumps(res))  # JSON-able
        assert data["latency_ms"]["samples"] == 3

    @check("run_check: dead proxy scores 0 and renders")
    def _():
        def dead(spec, url, timeout):
            raise ProxyError("stub: connection refused")
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        res = run_check(spec, timeout=5, samples=3, fetch=dead,
                        direct_fetch=_stub_direct)
        assert res["alive"] is False and res["score"] == 0
        assert "no" in render_table(res)

    @check("verdicts: classify gemini / google / captcha / region-blocked")
    def _():
        v, _ = classify_verdict(
            "gemini", FetchResult(400, {}, json.dumps(
                {"error": {"message": "API key not valid"}}).encode(), 10.0))
        assert v == "ok"  # auth error, no key: API itself reachable
        v, _ = classify_verdict(
            "gemini", FetchResult(400, {}, json.dumps(
                {"error": {"message": "User location is not supported "
                                      "for the API use"}}).encode(), 10.0))
        assert v == "region-blocked"
        v, ev = classify_verdict(
            "google",
            FetchResult(302, {"location": "https://www.google.com.hk/"},
                        b"", 10.0), "US")
        assert v == "sent-to-china" and "US" in ev
        v, _ = classify_verdict(
            "google", FetchResult(200, {}, b"ok", 10.0), "US")
        assert v == "ok"
        v, _ = classify_verdict(
            "chatgpt",
            FetchResult(403, {}, b"<title>Just a moment...</title>", 10.0))
        assert v == "captcha"
        v, _ = classify_verdict(
            "youtube", FetchResult(403, {}, b"Forbidden", 10.0))
        assert v == "blocked"
        v, _ = classify_verdict(
            "claude", FetchResult(200, {}, b"ok", 10.0))
        assert v == "ok"

    @check("verdicts: run_verdicts via stub covers all six services")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        out = run_verdicts(spec, _stub_fetch_factory(), 5, "US")
        assert set(out) == {"gemini", "claude", "chatgpt",
                            "youtube", "github", "google"}
        assert out["gemini"]["verdict"] == "ok"
        assert out["claude"]["verdict"] == "ok"
        assert out["github"]["verdict"] == "ok"
        assert out["google"]["verdict"] == "ok"
        assert all(v["status"] is not None for v in out.values())

    @check("verdicts: fetch failure is blocked, not a crash")
    def _():
        def boom(spec, url, timeout):
            raise ProxyError("stub: timeout")
        out = run_verdicts(parse_proxy_url("socks5://127.0.0.1:1080"),
                           boom, 5, "US")
        assert all(v["verdict"] == "blocked" for v in out.values())

    @check("run_check: verdicts=True adds verdicts and renders them")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        res = run_check(spec, timeout=5, samples=1,
                        fetch=_stub_fetch_factory(),
                        direct_fetch=_stub_direct, verdicts=True)
        assert res["verdicts"] is not None
        assert res["verdicts"]["gemini"]["verdict"] == "ok"
        table = render_table(res)
        assert "verdicts" in table and "Gemini API" in table
        assert json.loads(json.dumps(res))["verdicts"]["google"][
            "verdict"] == "ok"

    @check("streaming: classify ok / region-blocked / captcha / blocked")
    def _():
        v, _ = classify_streaming(
            "netflix", FetchResult(200, {}, b"<html>Netflix</html>",
                                   10.0), "US")
        assert v == "ok"
        # Region-block pages are often HTTP 200 with block wording.
        v, ev = classify_streaming(
            "bbc_iplayer",
            FetchResult(200, {},
                        b"Sorry, this is only available in the UK",
                        10.0), "US")
        assert v == "region-blocked" and "US" in ev
        v, _ = classify_streaming(
            "hulu",
            FetchResult(403, {},
                        b"This is only available in the United States",
                        10.0), "GB")
        assert v == "region-blocked"
        # A redirect to a "not available" page is itself the signal.
        v, _ = classify_streaming(
            "disneyplus",
            FetchResult(302, {"location":
                              "https://www.disneyplus.com/not-available"},
                        b"", 10.0), "CN")
        assert v == "region-blocked"
        v, _ = classify_streaming(
            "spotify",
            FetchResult(403, {}, b"<title>Just a moment...</title>",
                        10.0))
        assert v == "captcha"
        v, _ = classify_streaming(
            "netflix", FetchResult(403, {}, b"Forbidden", 10.0))
        assert v == "blocked"
        v, _ = classify_streaming(
            "netflix", FetchResult(503, {}, b"oops", 10.0))
        assert v == "error"

    @check("streaming: run_streaming via stub covers all five services")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        out = run_streaming(spec, _stub_fetch_factory(), 5, "US")
        assert set(out) == {"netflix", "disneyplus", "spotify",
                            "bbc_iplayer", "hulu"}
        assert all(v["verdict"] == "ok" for v in out.values())
        assert all(v["status"] is not None for v in out.values())

    @check("streaming: fetch failure is blocked, not a crash")
    def _():
        def boom(spec, url, timeout):
            raise ProxyError("stub: timeout")
        out = run_streaming(parse_proxy_url("socks5://127.0.0.1:1080"),
                            boom, 5, "US")
        assert all(v["verdict"] == "blocked" for v in out.values())

    @check("run_check: streaming=True adds streaming and renders it")
    def _():
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        res = run_check(spec, timeout=5, samples=1,
                        fetch=_stub_fetch_factory(),
                        direct_fetch=_stub_direct, streaming=True)
        assert res["streaming"] is not None
        assert res["streaming"]["netflix"]["verdict"] == "ok"
        assert res["verdicts"] is None  # independent of --verdicts
        table = render_table(res)
        assert "streaming" in table and "Netflix" in table
        assert json.loads(json.dumps(res))["streaming"]["hulu"][
            "verdict"] == "ok"

    @check("compare: streaming flips are reported")
    def _():
        prev = {"score": 80, "grade": "A", "alive": True,
                "streaming": {"netflix": {"verdict": "ok"},
                              "hulu": {"verdict": "ok"}}}
        cur = {"score": 80, "grade": "A", "alive": True,
               "streaming": {"netflix": {"verdict": "region-blocked"},
                             "hulu": {"verdict": "ok"}}}
        cmp = compare_single(cur, prev)
        assert cmp["streaming_changes"] == {
            "netflix": {"from": "ok", "to": "region-blocked"}}
        assert "streaming netflix: ok -> region-blocked" in \
            render_comparison_single(cmp, "2026-12-01T00:00:00Z")
        # A side without streaming counts as None, like verdicts.
        cmp = compare_single(cur, {"score": 80, "grade": "A",
                                   "alive": True})
        assert cmp["streaming_changes"]["netflix"]["from"] is None

    @check("https: TLS wrap failure surfaces as ProxyError")
    def _():
        # A fake socket is not a real socket, so the TLS handshake
        # cannot run; the failure must still come back as ProxyError,
        # never a raw ssl/socket error.
        spec = parse_proxy_url("socks5://127.0.0.1:1080")
        fake = _FakeSocket(bytes([5, 0]) +
                           bytes([5, 0, 0, 1, 203, 0, 113, 1, 0, 80]))
        try:
            http_fetch_via_proxy(spec, "https://example.com/", 5,
                                 _connect=lambda a, timeout: fake)
        except ProxyError:
            return
        raise AssertionError("expected ProxyError from failed TLS wrap")

    @check("run_check: credentials never appear in output")
    def _():
        spec = parse_proxy_url("socks5://secretuser:secretpass@127.0.0.1:1080")
        res = run_check(spec, timeout=5, samples=1,
                        fetch=_stub_fetch_factory(),
                        direct_fetch=_stub_direct)
        blob = render_table(res) + json.dumps(res)
        assert "secretuser" not in blob and "secretpass" not in blob

    _SUB_YAML = """
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: subuser
    password: subpass
  - name: node-b
    type: http
    server: 127.0.0.1
    port: 8080
  - name: node-c
    type: vless
    server: example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000000
  - name: node-broken
    type: socks5
    server: 127.0.0.1
proxy-groups:
  - name: PROXY
    type: select
    proxies: [node-a, node-b, node-c]
  - name: US
    type: select
    proxies: [node-a]
"""

    @check("subscription: YAML parse + entry mapping + groups")
    def _():
        try:
            import yaml  # noqa: F401
        except ImportError:
            try:
                parse_subscription_text(_SUB_YAML)
            except ProxyError as e:
                assert "PyYAML" in str(e)
                return
            raise AssertionError("expected ProxyError without PyYAML")
        sub = parse_subscription_text(_SUB_YAML)
        assert [e["name"] for e in sub["proxies"]] == [
            "node-a", "node-b", "node-c", "node-broken"]
        spec, reason = proxy_entry_to_spec(sub["proxies"][0])
        assert reason is None
        assert (spec.scheme, spec.host, spec.port) == (
            "socks5", "127.0.0.1", 1080)
        assert spec.display == "socks5://127.0.0.1:1080"
        spec, reason = proxy_entry_to_spec(sub["proxies"][2])
        assert spec is None and "core" in reason
        spec, reason = proxy_entry_to_spec(sub["proxies"][3])
        assert spec is None and "server/port" in reason
        membership = group_membership(sub)
        assert membership["node-a"] == ["PROXY", "US"]
        assert membership["node-c"] == ["PROXY"]
        for bad in ("proxies: []\n", "- just\n- a\n- list\n"):
            try:
                parse_subscription_text(bad)
            except ProxyError:
                continue
            raise AssertionError(f"{bad!r} should have been rejected")

    @check("subscription: direct run ranks, skips, hides credentials")
    def _():
        sub = {"proxies": [
            {"name": "node-a", "type": "socks5", "server": "127.0.0.1",
             "port": 1080, "username": "subuser", "password": "subpass"},
            {"name": "node-b", "type": "http", "server": "127.0.0.1",
             "port": 8080},
            {"name": "node-c", "type": "vless", "server": "example.com",
             "port": 443},
        ], "proxy-groups": [
            {"name": "PROXY", "type": "select",
             "proxies": ["node-a", "node-b", "node-c"]},
        ]}
        report = run_subscription(
            sub, timeout=5, samples=1, fetch=_stub_fetch_factory(),
            direct_fetch=_stub_direct)
        assert (report["total"], report["checked"],
                report["alive"], report["skipped"]) == (3, 2, 2, 1)
        assert report["nodes"][-1]["name"] == "node-c"
        assert report["nodes"][-1]["status"] == "skipped"
        assert report["best_by_group"] == {
            "PROXY": report["nodes"][0]["name"]}
        blob = render_subscription_table(report) + json.dumps(report)
        assert "subuser" not in blob and "subpass" not in blob
        assert "node-a" in blob and "100/100 (A)" in blob
        assert json.loads(json.dumps(report))["alive"] == 2
        limited = run_subscription(
            sub, timeout=5, samples=1, fetch=_stub_fetch_factory(),
            direct_fetch=_stub_direct, limit=1)
        assert limited["total"] == 1

    @check("controller: select/restore with quoted names + auth")
    def _():
        calls = []

        def fake_request(method, path, body):
            calls.append((method, path, body))
            if method == "GET":
                return 200, {"now": "node-a"}
            return 204, {}

        client = ControllerClient("http://127.0.0.1:9090/",
                                  secret="s3cret", request=fake_request)
        assert client.current_selection("PROXY") == "node-a"
        client.select("My Group", "node b")
        assert calls[0] == ("GET", "/proxies/PROXY", None)
        assert calls[1] == ("PUT", "/proxies/My%20Group",
                            {"name": "node b"})

        def failing(method, path, body):
            return 404, {}

        bad = ControllerClient("http://127.0.0.1:9090", request=failing)
        for fn in (lambda: bad.current_selection("PROXY"),
                   lambda: bad.select("PROXY", "node-a")):
            try:
                fn()
            except ProxyError:
                continue
            raise AssertionError("expected ProxyError on HTTP 404")

    @check("subscription: controller mode checks all, restores selection")
    def _():
        sub = {"proxies": [
            {"name": "node-a", "type": "vless", "server": "a.example",
             "port": 443},
            {"name": "node-b", "type": "ss", "server": "b.example",
             "port": 8388},
        ], "proxy-groups": [
            {"name": "PROXY", "type": "select",
             "proxies": ["node-a", "node-b"]},
        ]}
        selected = []

        def fake_request(method, path, body):
            if method == "GET":
                return 200, {"now": "node-a"}
            selected.append(body["name"])
            return 204, {}

        client = ControllerClient("http://127.0.0.1:9090",
                                  request=fake_request)
        via = parse_proxy_url("socks5://127.0.0.1:7890")
        report = run_subscription(
            sub, timeout=5, samples=1, fetch=_stub_fetch_factory(),
            direct_fetch=_stub_direct, controller=client,
            controller_group="PROXY", via_spec=via)
        assert report["mode"] == "controller"
        assert (report["checked"], report["alive"],
                report["skipped"]) == (2, 2, 0)
        # Both nodes selected for checks, original restored last.
        assert selected == ["node-a", "node-b", "node-a"]
        try:
            run_subscription(sub, controller=client,
                             controller_group="PROXY", via_spec=None)
        except ProxyError:
            pass
        else:
            raise AssertionError("controller without via must fail")

    @check("history: append/load roundtrip, no credentials stored")
    def _():
        import tempfile
        spec = parse_proxy_url("socks5://user:s3cretpass@host.example:1080")
        result = {"proxy": spec.display, "alive": True, "score": 90,
                  "grade": "A", "latency_ms": {"median": 120}}
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        os.unlink(path)  # append must create the file
        try:
            append_history(path, history_entry("single", result,
                                               ts="2026-11-29T00:00:00Z"))
            append_history(path, history_entry("single", result,
                                               ts="2026-11-29T01:00:00Z"))
            with open(path, encoding="utf-8") as fh:
                assert "s3cretpass" not in fh.read()
            entries = load_history(path)
            assert len(entries) == 2
            assert entries[0]["ts"] == "2026-11-29T00:00:00Z"
            assert entries[0]["version"] == VERSION
            assert entries[0]["kind"] == "single"
            assert entries[0]["payload"]["score"] == 90
            latest = latest_matching(entries, "single", spec.display)
            assert latest["ts"] == "2026-11-29T01:00:00Z"
            assert latest_matching(entries, "single",
                                   "socks5://other:1080") is None
            assert latest_matching(entries, "subscription") is None
        finally:
            if os.path.exists(path):
                os.unlink(path)

    @check("history: missing file and corrupt lines raise ProxyError")
    def _():
        import tempfile
        try:
            load_history("/nonexistent-dir-xyz/history.jsonl")
        except ProxyError as e:
            assert "not found" in str(e)
        else:
            raise AssertionError("missing history file must raise")
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n")  # blank lines are skipped
                fh.write('{"ts": "t", "kind": "single", "payload": {}}\n')
                fh.write("not json\n")
            try:
                load_history(path)
            except ProxyError as e:
                assert "line 3" in str(e)
            else:
                raise AssertionError("corrupt history line must raise")
        finally:
            if os.path.exists(path):
                os.unlink(path)

    @check("compare single: score/latency/exit/verdict deltas")
    def _():
        prev = {"proxy": "socks5://h:1080", "alive": True, "score": 85,
                "grade": "A", "exit_ip": "203.0.113.1",
                "country_code": "US", "anonymity": "elite",
                "dns": {"mode": "remote"},
                "latency_ms": {"median": 300},
                "verdicts": {"claude": {"verdict": "ok"},
                             "google": {"verdict": "ok"}}}
        cur = {"proxy": "socks5://h:1080", "alive": True, "score": 90,
               "grade": "A", "exit_ip": "203.0.113.2",
               "country_code": "US", "anonymity": "anonymous",
               "dns": {"mode": "remote"},
               "latency_ms": {"median": 250},
               "verdicts": {"claude": {"verdict": "captcha"},
                            "google": {"verdict": "ok"}}}
        cmp = compare_single(cur, prev)
        assert cmp["score_delta"] == 5
        assert cmp["latency_delta_ms"] == -50
        assert cmp["exit_ip_from"] == "203.0.113.1"
        assert cmp["verdict_changes"] == {
            "claude": {"from": "ok", "to": "captcha"}}
        same = compare_single(prev, prev)
        assert same["score_delta"] == 0 and same["verdict_changes"] == {}
        text = render_comparison_single(cmp, "2026-11-28T00:00:00Z")
        assert "score +5" in text and "latency -50 ms" in text
        assert "claude: ok -> captcha" in text

    @check("compare subscription: per-node deltas, added/removed")
    def _():
        def node(name, score, alive=True, median=100):
            return {"name": name, "type": "socks5", "groups": [],
                    "status": "checked", "skip_reason": None,
                    "result": {"alive": alive, "score": score,
                               "grade": "A", "exit_ip": "203.0.113.1",
                               "latency_ms": {"median": median},
                               "verdicts": None}}
        prev = {"nodes": [node("a", 80), node("b", 70), node("gone", 60)]}
        cur = {"nodes": [node("a", 90), node("b", 70), node("new", 50)]}
        cmp = compare_subscription(cur, prev)
        assert cmp["nodes"]["a"]["score_delta"] == 10
        assert cmp["nodes"]["b"]["score_delta"] == 0
        assert cmp["added"] == ["new"] and cmp["removed"] == ["gone"]
        assert (cmp["improved"], cmp["worsened"],
                cmp["unchanged"]) == (1, 0, 1)
        text = render_comparison_subscription(cmp, "2026-11-28T00:00:00Z")
        assert "1 improved" in text and "a: score +10" in text
        assert "added: new" in text and "removed: gone" in text

    @check("history summary: newest first, single + subscription")
    def _():
        entries = [
            history_entry("single",
                          {"proxy": "socks5://h:1080", "score": 85,
                           "grade": "A", "latency_ms": {"median": 300}},
                          ts="2026-11-28T00:00:00Z"),
            history_entry("subscription",
                          {"alive": 1, "checked": 2, "nodes": [
                              {"name": "a", "status": "checked",
                               "result": {"alive": True, "score": 90}}]},
                          ts="2026-11-29T00:00:00Z"),
        ]
        text = render_history_summary(entries)
        assert text.index("2026-11-29") < text.index("2026-11-28")
        assert "85/100 (A), 300 ms" in text
        assert "1/2 alive, best a 90/100" in text
        assert "empty" in render_history_summary([])

    @check("watch: exact count, sleeps only between passes, last code wins")
    def _():
        calls = []
        sleeps = []
        codes = iter([1, 0, 0])

        def one_pass(i):
            calls.append(i)
            return next(codes)

        result = run_watch(one_pass, 5, count=3,
                           sleep_fn=sleeps.append)
        assert calls == [1, 2, 3]
        assert sleeps == [5, 5]  # no sleep after the final pass
        assert result == 0

    @check("watch: interrupt during sleep keeps last pass result")
    def _():
        calls = []

        def boom(_seconds):
            raise KeyboardInterrupt

        result = run_watch(lambda i: calls.append(i) or 1, 60,
                           count=None, sleep_fn=boom)
        assert calls == [1]
        assert result == 1

    @check("watch: config error (2) stops patrol, bad args rejected")
    def _():
        calls = []
        result = run_watch(lambda i: calls.append(i) or 2, 5,
                           count=5, sleep_fn=lambda s: None)
        assert calls == [1] and result == 2
        for kwargs in ({"interval": 0}, {"interval": -1},
                       {"interval": 5, "count": 0}):
            try:
                run_watch(lambda i: 0, sleep_fn=lambda s: None, **kwargs)
            except ValueError:
                pass
            else:
                raise AssertionError(f"run_watch must reject {kwargs}")

    @check("watch + history: each pass appends one entry")
    def _():
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        os.unlink(path)
        try:
            def one_pass(_i):
                append_history(path, history_entry(
                    "single",
                    {"proxy": "socks5://h:1080", "alive": True,
                     "score": 90, "grade": "A",
                     "latency_ms": {"median": 100}}))
                return 0

            assert run_watch(one_pass, 1, count=2,
                             sleep_fn=lambda s: None) == 0
            assert len(load_history(path)) == 2
        finally:
            if os.path.exists(path):
                os.unlink(path)

    passed = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as e:
            print(f"FAIL {name}: {type(e).__name__}: {e}")
        else:
            print(f"PASS {name}")
            passed += 1
    print(f"{passed}/{len(tests)} self-tests passed")
    return passed == len(tests)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="egress-check",
        description="Egress quality scorecard for a proxy or a whole "
                    "Clash subscription.")
    parser.add_argument("proxy", nargs="?",
                        help="proxy URL, e.g. socks5://user:pass@host:1080 "
                             "or http://host:8080")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-request timeout in seconds (default 10)")
    parser.add_argument("--samples", type=int, default=5,
                        help="latency samples to take (default 5)")
    parser.add_argument("--verdicts", action="store_true",
                        help="also probe AI services (Gemini, Claude, "
                             "ChatGPT, YouTube, GitHub, Google) and report "
                             "reachability verdicts incl. sent-to-China "
                             "detection")
    parser.add_argument("--streaming", action="store_true",
                        help="also probe streaming services (Netflix, "
                             "Disney+, Spotify, BBC iPlayer, Hulu) and "
                             "report reachability / region-block "
                             "signals from their public pages (no "
                             "login; playback unlock is not guaranteed)")
    parser.add_argument("--subscription", metavar="FILE",
                        help="score every node in a Clash subscription "
                             "YAML file (needs PyYAML) instead of a "
                             "single proxy URL")
    parser.add_argument("--controller", metavar="URL",
                        help="Mihomo external-controller base URL, e.g. "
                             "http://127.0.0.1:9090 (subscription mode: "
                             "check every node through the core)")
    parser.add_argument("--controller-group", metavar="NAME",
                        default="PROXY",
                        help="proxy group to select nodes in "
                             "(default PROXY)")
    parser.add_argument("--secret", metavar="SECRET",
                        help="external-controller secret, if set")
    parser.add_argument("--via", metavar="PROXY_URL",
                        help="local proxy URL of the core's mixed port, "
                             "e.g. socks5://127.0.0.1:7890 (required "
                             "with --controller)")
    parser.add_argument("--limit", type=int, default=None,
                        help="check at most N subscription nodes")
    parser.add_argument("--history", metavar="FILE",
                        help="append this run to a JSONL history file "
                             "(created if missing); with no proxy or "
                             "--subscription, print a summary of the "
                             "stored runs instead of probing")
    parser.add_argument("--compare", metavar="FILE",
                        help="compare this run with the most recent "
                             "matching run in a history FILE (read "
                             "before --history appends, so both flags "
                             "may point at the same file)")
    parser.add_argument("--watch", metavar="SECONDS", type=float,
                        default=None,
                        help="repeat the check every SECONDS until "
                             "Ctrl-C (scheduled patrol); each pass "
                             "compares and appends history like a "
                             "one-off run")
    parser.add_argument("--watch-count", metavar="N", type=int,
                        default=None,
                        help="stop after N watch passes (default: "
                             "run until Ctrl-C)")
    parser.add_argument("--json", action="store_true",
                        help="print the result as JSON instead of a table")
    parser.add_argument("--self-test", action="store_true",
                        help="run the offline self-test suite and exit")
    parser.add_argument("--version", action="version",
                        version=f"egress-check {VERSION}")
    args = parser.parse_args(argv)

    if args.self_test:
        return 0 if self_test() else 1
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.samples < 1:
        parser.error("--samples must be at least 1")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.watch is not None and args.watch <= 0:
        parser.error("--watch must be positive")
    if args.watch_count is not None:
        if args.watch is None:
            parser.error("--watch-count needs --watch")
        if args.watch_count < 1:
            parser.error("--watch-count must be at least 1")

    def previous_entry(kind, proxy_display=None):
        """Latest matching history entry for --compare, or None.
        A compare file that does not exist yet means "first run";
        a corrupt one raises ProxyError."""
        if not args.compare or not os.path.exists(args.compare):
            return None
        return latest_matching(load_history(args.compare), kind,
                               proxy_display)

    # History summary mode: --history with nothing to probe.
    if args.history and not args.proxy and not args.subscription \
            and not args.compare:
        if args.verdicts or args.streaming or args.controller \
                or args.via or args.secret \
                or args.limit or args.watch is not None:
            parser.error("--verdicts/--streaming/--controller/--via/"
                         "--secret/--limit/--watch do not apply when "
                         "only showing history")
        try:
            entries = load_history(args.history)
        except ProxyError as e:
            print(f"egress-check: {e}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(entries, indent=2, ensure_ascii=False))
        else:
            print(render_history_summary(entries))
        return 0
    if args.compare and not args.proxy and not args.subscription:
        parser.error("--compare needs a proxy URL or --subscription "
                     "to compare against")

    def watched(pass_fn):
        """Run pass_fn once, or as the --watch scheduled patrol."""
        if args.watch is None:
            return pass_fn()

        def one_pass(iteration):
            if not args.json:
                print(f"--- watch run {iteration} at {_utc_now()} ---")
            return pass_fn()

        return run_watch(one_pass, args.watch,
                         count=args.watch_count)

    # In watch mode each pass prints one compact JSON object per
    # line (JSONL); one-off runs keep the pretty-printed block.
    json_indent = None if args.watch is not None else 2

    if args.subscription:
        if args.proxy:
            parser.error("give either a proxy URL or --subscription, "
                         "not both")
        if bool(args.controller) != bool(args.via):
            parser.error("--controller and --via must be given together")

        def subscription_pass():
            # Re-read the subscription every pass so a patrol picks
            # up updated node lists between runs.
            try:
                sub = load_subscription(args.subscription)
                controller = None
                via_spec = None
                if args.controller:
                    controller = ControllerClient(
                        args.controller, secret=args.secret,
                        timeout=args.timeout)
                    via_spec = parse_proxy_url(args.via)
                report = run_subscription(
                    sub, timeout=args.timeout, samples=args.samples,
                    verdicts=args.verdicts, streaming=args.streaming,
                    controller=controller,
                    controller_group=args.controller_group,
                    via_spec=via_spec, limit=args.limit)
            except ProxyError as e:
                print(f"egress-check: {e}", file=sys.stderr)
                return 2
            try:
                prev = previous_entry("subscription")
            except ProxyError as e:
                print(f"egress-check: {e}", file=sys.stderr)
                return 2
            comparison = (compare_subscription(report, prev["payload"])
                          if prev else None)
            if args.json:
                out = dict(report)
                if args.compare:
                    out["comparison"] = (
                        {"previous_ts": prev["ts"], **comparison}
                        if comparison is not None else None)
                print(json.dumps(out, indent=json_indent,
                                 ensure_ascii=False))
            else:
                print(render_subscription_table(report))
                if args.compare:
                    if comparison is not None:
                        print(render_comparison_subscription(
                            comparison, prev["ts"]))
                    else:
                        print(f"no previous subscription run in "
                              f"{args.compare} to compare with")
            if args.history:
                try:
                    append_history(args.history,
                                   history_entry("subscription", report))
                except ProxyError as e:
                    print(f"egress-check: {e}", file=sys.stderr)
                    return 2
            return 0 if report["alive"] else 1

        return watched(subscription_pass)

    if args.controller or args.via or args.secret or args.limit:
        parser.error("--controller/--via/--secret/--limit only apply "
                     "to --subscription mode")
    if not args.proxy:
        parser.error("a proxy URL is required (or --self-test, "
                     "--subscription FILE, or --history FILE to show "
                     "stored runs)")

    try:
        spec = parse_proxy_url(args.proxy)
    except ProxyError as e:
        print(f"egress-check: {e}", file=sys.stderr)
        return 2

    def single_pass():
        result = run_check(spec, timeout=args.timeout,
                           samples=args.samples,
                           verdicts=args.verdicts,
                           streaming=args.streaming)
        try:
            prev = previous_entry("single", spec.display)
        except ProxyError as e:
            print(f"egress-check: {e}", file=sys.stderr)
            return 2
        comparison = (compare_single(result, prev["payload"])
                      if prev else None)
        if args.json:
            out = dict(result)
            if args.compare:
                out["comparison"] = (
                    {"previous_ts": prev["ts"], **comparison}
                    if comparison is not None else None)
            print(json.dumps(out, indent=json_indent,
                             ensure_ascii=False))
        else:
            print(render_table(result))
            if args.compare:
                if comparison is not None:
                    print(render_comparison_single(comparison,
                                                   prev["ts"]))
                else:
                    print(f"no previous run for {spec.display} in "
                          f"{args.compare} to compare with")
        if args.history:
            try:
                append_history(args.history,
                               history_entry("single", result))
            except ProxyError as e:
                print(f"egress-check: {e}", file=sys.stderr)
                return 2
        return 0 if result["alive"] else 1

    return watched(single_pass)


if __name__ == "__main__":
    sys.exit(main())
