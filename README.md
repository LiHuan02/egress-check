# egress-check

A single-file CLI that scores a proxy's **egress quality**: is this
node alive, where does traffic actually come out, does it leak your
real IP, how slow is it, does DNS leak — and, with `--verdicts`, can
the exit actually reach the AI services you care about (Gemini,
Claude, ChatGPT, YouTube, GitHub, Google), or is it geo-routed to
China? With `--streaming`, do streaming services (Netflix, Disney+,
Spotify, BBC iPlayer, Hulu) serve this exit, or refuse its region?
Point it at one proxy URL, or at a whole Clash subscription
file (`--subscription`) to score every node in it, ranked best-first.
Runs can be recorded to a history file (`--history`) and compared
against the previous run (`--compare`), so scheduled re-checks show
how a node's quality moves over time.

```text
$ python3 egress-check.py socks5://user:pass@host:1080 --verdicts
egress-check  socks5://host:1080
alive        yes
exit IP      203.0.113.7
geo          Los Angeles, United States (US)
ASN          AS12345 Example
ISP          Example ISP
latency      median 120 ms (min 98, max 210; 5 samples)
anonymity    elite — no proxy-identifying headers seen
DNS          remote — proxy was given only the hostname, so the lookup happened on the proxy side
verdicts
  Gemini API  ok — HTTP 400 (auth error expected without an API key — the API itself is reachable)
  Claude      ok — HTTP 200
  ChatGPT     ok — HTTP 200
  YouTube     ok — HTTP 200
  GitHub      ok — HTTP 200
  Google      ok — HTTP 200
score        100/100 (A)
```

Exit status: `0` when the proxy is alive (subscription mode: at least
one node alive), `1` when it is dead, `2` on usage errors — so it
composes with scripts
(`egress-check.py socks5://host:1080 || echo "node down"`).

Subscription mode ranks the whole file in one table:

```text
$ python3 egress-check.py --subscription clash.yaml --verdicts
egress-check subscription (direct mode): 9/11 checked nodes alive, 2 skipped, 13 total
#   node                        type      score      exit                    latency
------------------------------------------------------------------------------------
1   US-LA-1                     socks5    100/100 (A) 198.23.243.226 (US)     120 ms
    verdicts: 6/6 services ok
2   UK-London                   socks5    85/100 (A)  45.38.107.97 (GB)       300 ms
    verdicts: 5/6 services ok; Claude:captcha
...
skipped:
  AWS-VLESS (vless) — type vless needs a core (use --controller)
best per group:
  PROXY: US-LA-1
```

## Why this exists

"Is the node up?" is the wrong question when you are picking a proxy to
actually use. The questions that matter are: does traffic come out where
the node claims (or is it geo-routed somewhere unexpected), does the
egress IP get flagged by the services you use, does the proxy leak your
real IP through `X-Forwarded-For`, and is DNS resolved on the proxy side
or on your machine? This tool answers all of those in one run, in one
file, with no server and no dependencies.

It is the egress companion to
[clash-yaml-check](https://github.com/LiHuan02/clash-yaml-check) (static
semantic checks for a subscription file) and
[clash-sub-health](https://github.com/LiHuan02/clash-sub-health) (liveness
probes). The three tools deliberately do not overlap: one reads the file,
one checks the nodes are up, this one checks what the exit looks like.

## Usage

```
python3 egress-check.py socks5://user:pass@host:1080
python3 egress-check.py http://host:8080 --json
python3 egress-check.py socks5://host:1080 --samples 3 --timeout 8
python3 egress-check.py socks5://host:1080 --verdicts
python3 egress-check.py socks5://host:1080 --streaming
python3 egress-check.py --subscription clash.yaml
python3 egress-check.py --subscription clash.yaml --verdicts --json
python3 egress-check.py --subscription clash.yaml \
    --controller http://127.0.0.1:9090 --secret SECRET \
    --controller-group PROXY --via socks5://127.0.0.1:7890
python3 egress-check.py socks5://host:1080 --verdicts \
    --history history.jsonl --compare history.jsonl
python3 egress-check.py socks5://host:1080 --watch 3600 \
    --history history.jsonl --compare history.jsonl
python3 egress-check.py --history history.jsonl
python3 egress-check.py --self-test
```

* The proxy URL is `socks5://` or `http(s)://`, with optional
  `user:pass@`. Default ports: 1080 (socks5), 8080 (http). Credentials
  are never printed: reports show only `scheme://host:port`.
* `--samples` sets how many requests the latency median is taken over
  (default 5). `--timeout` sets the per-request timeout in seconds
  (default 10).
* `--verdicts` additionally probes six services through the proxy and
  reports one verdict per service (see below). Off by default, so a
  plain run stays fast.
* `--streaming` additionally probes five streaming services through
  the proxy and reports one verdict per service (see below). Also
  off by default; combinable with `--verdicts`, `--subscription`,
  `--history`/`--compare` and `--watch`.
* `--json` prints the full result as machine-readable JSON instead of
  the table.
* `--subscription FILE` scores every node in a Clash/Mihomo
  subscription YAML instead of one proxy URL (needs PyYAML, see
  Requirements). `--limit N` checks only the first N nodes.
  * `socks5` and `http` nodes are spoken to directly. Every other
    type (`ss`, `vmess`, `vless`, `trojan`, ...) needs a real core,
    so those nodes are reported as skipped — one broken or
    unsupported entry never aborts the whole run.
  * With `--controller URL` (a Mihomo external-controller, plus
    `--secret` if one is set), *every* node is checked through the
    core: the node is selected in `--controller-group` (default
    `PROXY`) via the controller API, checked through the core's
    local proxy port (`--via socks5://127.0.0.1:7890`), and the
    group's original selection is restored afterwards — even if a
    check fails midway.
  * The table ranks checked nodes by score (then latency), lists
    skipped nodes with their reasons, and ends with the best alive
    node per proxy group. Node credentials are never printed.
* `--history FILE` appends the run to a JSONL history file (one JSON
  object per line: timestamp, tool version, run kind, full result;
  created if missing). Credentials are never stored — results only
  carry the credential-free `scheme://host:port` form.
* `--compare FILE` compares the fresh run with the most recent
  matching run already in FILE (same proxy for single-node runs,
  per node name for subscription runs) and reports what changed:
  score and latency deltas, exit-IP / country moves, anonymity and
  DNS changes, and per-service verdict and streaming flips
  (subscription mode:
  improved/worsened/unchanged counts plus added/removed nodes). The
  comparison is read *before* `--history` appends, so pointing both
  flags at the same file gives "what changed since last time" on
  every scheduled re-check. A missing compare file means "first
  run"; a corrupt one is a hard error naming the bad line. With
  `--json` the comparison rides along under a `comparison` key.
* `egress-check.py --history FILE` with no proxy or subscription
  prints a summary of the stored runs (newest first) instead of
  probing anything — handy for a quick trend check.
* `--watch SECONDS` repeats the check every SECONDS until Ctrl-C —
  a scheduled patrol. `--watch-count N` stops after N passes. Each
  pass re-reads the subscription (in subscription mode), compares,
  and appends history exactly like a one-off run, so pointing
  `--history` and `--compare` at the same file makes every pass
  after the first report what changed since the pass before it.
  The exit status is the last completed pass's status; a
  usage/config error (status 2) stops the patrol immediately
  instead of retrying. With `--json`, each pass prints one compact
  JSON object per line (JSONL).

## How each check works

* **Alive / exit IP / geo / ASN** — a request to ip-api.com through the
  proxy. Country, city, ISP and AS number come from the same response.
* **Latency** — median of N requests to the same endpoint through the
  proxy (min/max also reported).
* **Anonymity** — a request to a header-echo endpoint (httpbin.org)
  through the proxy, then the echoed request headers are graded:
  *transparent* if the client's real (direct) IP shows up in
  `X-Forwarded-For`/`Forwarded`/`X-Real-IP`, or the exit IP equals the
  direct IP; *anonymous* if proxy-identifying headers (`Via`,
  `X-Forwarded-For`, ...) are present but leak no client IP; *elite* if
  no proxy-identifying header is seen at all. The direct IP is fetched
  once without the proxy for comparison; if that fetch fails, the grade
  falls back to header-only evidence.
* **DNS** — the probe fetch hands the proxy only a hostname (SOCKS5
  CONNECT with a domain name, or an absolute-URI GET for HTTP proxies),
  so the lookup happens on the proxy side by construction. As extra
  evidence the local resolver is tried first: if it fails while the
  proxy fetch succeeds, remote resolution is proven, not just assumed.
* **Service verdicts** (`--verdicts`) — one small GET per service
  through the same proxy, over a TLS-wrapped tunnel (the proxy sees
  only the destination host, never the plaintext). No accounts, keys
  or logins are involved; each probe just asks whether the exit can
  reach the service. Redirects are deliberately *not* followed — the
  redirect target is itself evidence. Verdicts:
  * `ok` — the service answered (for the Gemini API, a 400/401/403
    auth error *is* the expected answer without an API key: the API
    is reachable, the key is just missing).
  * `region-blocked` — the service answered but refuses this region
    ("not supported in your region", "location is not supported").
  * `captcha` — a Cloudflare verification page ("Just a moment",
    "Attention Required") was served instead of the service.
  * `sent-to-china` — Google only: `google.com` redirects the exit
    to `google.com.hk` / `google.cn` while the exit IP is elsewhere,
    i.e. Google georoutes this exit to China/HK.
  * `blocked` — no answer at all (timeout, DNS/TLS failure, proxy
    refusal) or a plain 403/429.
  * `error` — the service answered with a 5xx.
  Verdicts are reported as-is and do **not** change the 0–100 score.
* **Streaming probes** (`--streaming`) — one small GET of a public
  page per streaming service (Netflix, Disney+, Spotify, BBC
  iPlayer, Hulu) through the same proxy, redirects not followed.
  Same verdict vocabulary minus `sent-to-china`. Region-block pages
  are often served with HTTP 200, so the body and the redirect
  target are checked for block wording ("only available in the
  UK", "only available in the United States", a redirect to a
  `not-available` page, ...), not just the status code. No accounts
  or logins are involved: `ok` means the public page was served
  without a region-block signal. It does **not** guarantee that
  playback after login will not still be geo-fenced — treat it as a
  first signal, not an unlock certificate. Streaming verdicts also
  do not change the score, and `--compare` reports streaming flips
  alongside verdict flips.

## Scoring

| Check | Points | Rule |
| --- | --- | --- |
| Alive | 30 | 0 if dead — a dead proxy scores 0 outright |
| Latency (median) | 20 | ≤150 ms: 20; ≤300: 15; ≤600: 10; ≤1200: 5; else 0 |
| Anonymity | 30 | elite 30; anonymous 20; transparent 0; unknown 10 |
| DNS remote | 20 | 20 if names resolve on the proxy side, else 0 |

Grades: A ≥ 80, B ≥ 60, C ≥ 40, D below.

## Requirements

Python 3.9+. Single-node mode is standard library only — the SOCKS5
handshake (RFC 1928, with username/password auth per RFC 1929) is
implemented by hand, because the standard library has no SOCKS
client. Subscription mode additionally needs PyYAML
(`pip install pyyaml`); without it, `--subscription` exits with a
clear install hint instead of a traceback.

## Self-test

`--self-test` runs fully offline (35 checks): proxy-URL parsing, exact
SOCKS5 handshake bytes (no-auth and user/pass), refused-CONNECT errors,
HTTP response parsing (Content-Length and chunked), the HTTP-proxy
CONNECT tunnel plus absolute-URI fallback, anonymity grading,
scoring boundaries, a stubbed end-to-end run (scores 100/A), a dead
proxy (scores 0), a check that credentials never appear in output,
verdict classification (Gemini auth error vs region refusal, Google
redirect to `.hk` vs plain 200, Cloudflare challenge pages), a stubbed
verdicts run covering all six services, a fetch failure degrading to
`blocked`, streaming classification (region-block wording on an
HTTP 200 page, a redirect to a `not-available` page, Cloudflare
challenge pages), a stubbed streaming run covering all five services,
streaming flips in comparisons, a TLS-wrap failure surfacing as
`ProxyError`, subscription
YAML parsing and entry mapping (including malformed entries being
skipped, not crashing), a stubbed direct subscription run (ranking,
skip reasons, best-per-group, credentials hidden), the controller
client's select/restore calls with quoted names, and a stubbed
controller-mode run proving the original group selection is restored,
history append/load roundtrips (including that credentials never
reach the file, and that missing or corrupt history files fail
loudly with the bad line named), single-node and subscription
comparison deltas (score, latency, exit IP, verdict flips,
added/removed nodes), the history summary rendering, and the watch
patrol loop (exact pass counts, sleeping only between passes,
Ctrl-C keeping the last result, config errors stopping the patrol,
and one history entry appended per pass).

## Related work and roadmap

Similar tools cover parts of this: `proxyprobe` (Roam) does liveness /
latency / exit IP / anonymity / geo for a single proxy in one Python
file; `proxy-lane-checker` does TCP / geo / DNSBL checks;
`lmc999/RegionRestrictionCheck` (`check.sh`) does streaming and AI
unlock detection. What this project is building toward, and what none
of those do in one place, is a scorecard driven by a Clash subscription
file, with AI-service verdicts (Gemini / Claude / ChatGPT / YouTube /
GitHub reachability plus "sent to China" detection) at its core.

Roadmap: stage 1 — single-node mode. Stage 2 — AI service verdicts.
Stage 3 — subscription mode: read a Clash YAML and score every node
in it, directly or through a Mihomo external-controller. Stage 4
(this release) — history and comparison plus scheduled patrol and
streaming probes: JSONL run history, delta reports against the
previous run, a stored-runs summary, `--watch` re-checks, and
`--streaming` region-block signals for Netflix / Disney+ / Spotify /
BBC iPlayer / Hulu, so node quality can be tracked as it moves over
time. The four-stage roadmap is now complete.

## Limitations

* Geo/ASN data comes from ip-api.com (free tier, no key); if it is
  unreachable, the check reports the proxy dead even though the proxy
  itself may be fine — the error message says which endpoint failed.
* Latency includes the full request round-trip through the proxy, not
  just TCP connect time.
* Verdicts are a single GET each: a service that is slow or flaky can
  show `blocked` on one run and `ok` on the next — re-run before
  concluding a node is unusable for that service.
* Streaming probes only fetch public pages without logging in. An
  `ok` streaming verdict means no region-block signal was seen on
  that page; the service may still geo-fence playback, catalogs or
  account signup after login. Conversely, block wording on a page
  is a signal, not proof — confirm with a real login before buying
  a node for streaming.
* In subscription direct mode, only `socks5`/`http` nodes can be
  checked; everything else is skipped. Checking those nodes needs a
  running Mihomo core with the subscription loaded, reachable via
  `--controller`, and its local proxy port passed as `--via`.
  Subscription checks run sequentially, so a large file with
  `--verdicts` takes a while — `--limit` and smaller `--samples`
  keep a quick pass quick.

## License

MIT.
