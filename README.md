# nitjsr-netcheck

A community diagnostic tool for students at **NIT Jamshedpur** to check which websites are reachable on the campus Wi-Fi or LAN they are currently connected to.

Static site. No build step. No backend. Every probe runs in your own browser, and nothing leaves the tab.

---

## What it does

- Loads **641 student-relevant domains across 22 categories** from `targets.json`
- Probes each one from your browser with a concurrency pool
- Labels each host `OK`, `TIMEOUT`, or `BLOCKED`, with approximate round-trip latency
- **Detects captive portals and transparent proxies automatically** (see *Canary* below)
- Lets you filter, search, and test your own domains
- Exports a shareable Markdown report or raw JSON

### Categories

| | | |
|---|---|---|
| Connectivity Baseline | AI & Research | Dev & Competitive Programming |
| Package Registries & CDNs | Scientific Computing & Data | Engineering & Simulation Tools |
| Learning & Courses | Academic & Papers | Campus & Institutional |
| Cloud & Productivity | Cloud Platforms & Consoles | Messaging & Social |
| Streaming & Media | Gaming | Career & Placement |
| Banking & Payments | Travel & Transport | Shopping & Daily Life |
| News & Reference | Government & Exams | Network & Security Tools |
| DNS & Privacy | | |

Scan depths: **Quick** (53 hosts), **Standard** (189), **Full** (641).

## What it does **not** do

It is strictly passive and diagnostic. It reports reachability and nothing else. It does not tunnel, proxy, circumvent, or work around any network policy, and the project does not accept contributions that add such material.

---

## Quick start

### Run locally

Any static file server works — you need one, because `fetch("targets.json")` will not work from `file://`.

```bash
git clone https://github.com/kae432721-coder/nitjsr-netcheck.git
cd nitjsr-netcheck
python3 -m http.server 8080
# open http://localhost:8080
```

### Deploy to Vercel

1. Push this repo to GitHub.
2. In Vercel: **Add New → Project → Import** the repo.
3. Framework preset: **Other**. Build command: *(leave empty)*. Output directory: *(leave empty — it serves the repo root)*.
4. Deploy.

`vercel.json` sets `Cache-Control: no-cache, no-store, must-revalidate` on `/targets.json`, so a merged community PR is live for everyone on the next page load — no redeploy wait, no stale CDN copy.

---

## Using it

1. **Disable your VPN** and any **Private DNS (DoH/DoT)** setting. Otherwise you are measuring the tunnel, not the campus network.
2. **Pause your adblocker.** uBlock Origin, Brave Shields and AdGuard cancel requests inside the browser, which looks identical to a network block from this page's point of view. Social and tracker-adjacent domains are the usual false positives.
3. Pick a **scan depth**:
   - *Quick* — priority 1 hosts only, the ones most students actually need
   - *Standard* — priority 1 + 2
   - *Full* — everything in `targets.json`
4. Optionally tick/untick **categories**, set a **location label** (`Hostel I Wi-Fi`, `LHC LAN`), and hit **Run scan**.
5. Use **Copy Markdown report** to paste a clean table into a GitHub issue, a Reddit thread, or a mail to the network admins.

Default timeout is 5000 ms and default concurrency is 7. Lower the concurrency if your browser or the campus gateway struggles; raise the timeout on a congested connection before trusting a `TIMEOUT`.

---

## Methodology: get a control, or don't publish the numbers

A single scan cannot tell you *why* a host failed. Four different causes produce an identical `BLOCKED`:

1. the campus network filters it
2. the site is down, geo-blocked, or doesn't serve browsers properly
3. your adblocker cancelled the request locally
4. transient packet loss

Adding more target domains multiplies all four equally — the noise grows exactly as fast as the signal. The tool therefore ships three controls, and you should use all of them.

**1. The reference scan (the important one).** Run a scan on mobile data, hit **Download JSON**, then run the same scan on campus Wi-Fi and load that file into **Compare against a reference scan**. Hosts that work on mobile but fail on campus are the ones this network is filtering. Hosts that fail on both are *not* the campus's doing, and the compare panel counts them separately so you can say so honestly.

**2. The canaries.** A `.invalid` host that must fail (catches captive portals answering everything) and two tracker domains that must succeed on a clean line (catches your own adblocker). Both raise banners and both get stamped into the exports.

**3. Two-method confirmation.** Every `BLOCKED` is re-probed with a *different method* before being reported — an `<img>` request instead of a `fetch()`. This matters more than it sounds:

A cross-site `no-cors` `fetch()` to `/` carries `Sec-Fetch-Dest: empty`. Bot-protection layers in front of sites like `claude.ai` and `perplexity.ai` reject exactly that, while allowing an image request (`Sec-Fetch-Dest: image`). Measured on a completely unfiltered connection:

| host | `fetch()` × 3 | `<img>` probe |
|---|---|---|
| `claude.ai` | FAIL, FAIL, FAIL | **loaded in 71 ms** |
| `perplexity.ai` | FAIL, FAIL, FAIL | **loaded in 595 ms** |
| `api.anthropic.com` | OK, OK, OK | error |
| `chatgpt.com` | OK, OK, OK | error |

`fetch()` alone would report the first two as blocked on *any* network. Neither method is sufficient alone, so a host counts as reachable if **either** succeeds.

The signal is deliberately asymmetric: an image `onload` proves reachability, but `onerror` proves nothing (a missing `favicon.ico` also fires `onerror`). So the second opinion can only ever overturn `BLOCKED` into `OK` — never the reverse. `TIMEOUT` is not re-probed; it already cost a full wait.

**A `BLOCKED` result therefore means two different request types both failed.** That is a much stronger claim than a single failed `fetch`.

Beyond that, latency is used as a weak classifier: an instant failure suggests nothing was ever dialled (DNS-level or local), a failure after a few hundred milliseconds suggests a reset mid-handshake, and a full timeout suggests a silent drop. Hover a status badge to see the guess. It is a **hint, not evidence** — the browser does not expose the real cause, and the tool never claims otherwise.

### The Tranco sample (optional)

`targets.json` is a curated list of hosts students actually use. If you also want to estimate how much of the *general* web is reachable, generate a statistical sample:

```bash
node make-tranco-sample.js
```

This writes `tranco-sample.json` — 200 domains drawn across four Tranco rank bands with a fixed seed, so every contributor samples the same set. It appears in the UI as a dashed, **unticked** category; tick it deliberately. 200 random domains give a reachability estimate of roughly ±7 points at 95% confidence, which is all the precision the question warrants.

**Tranco, not Cisco Umbrella, and not the full million.** Umbrella ranks by raw DNS query volume: around half its entries are not real websites (bare TLDs, ad and telemetry endpoints, 1800+ subdomains of google.com alone), roughly 28% are unreachable even on an open connection, and ~10% of the list churns daily. Scanning it would produce a mountain of false `BLOCKED`s and two scans a week apart would not be comparable. Tranco aggregates several rankings and is built for stability and reproducibility. And a full 1M sweep from a browser is tens of hours of sustained requests against the campus gateway — that is a load test, not a diagnostic, and this project does not do it.

## How it works

Each host is probed with a single request:

```js
fetch("https://" + host + "/", {
  mode: "no-cors",
  cache: "no-store",
  credentials: "omit",
  signal: controller.signal
})
```

> **Do not add `redirect: "manual"` to that call.** The Fetch spec requires redirect mode `"follow"` whenever `mode` is `"no-cors"`, and Chrome enforces it by rejecting with a synchronous `TypeError` before any network activity happens. The engine would read that as `BLOCKED` — for every host, on every network, permanently. The giveaway is a 0 ms failure: a real DNS lookup can never be that fast. It also cannot be caught by tests that stub `fetch`, because a stub does not enforce the spec.

`mode: "no-cors"` returns an **opaque response** — the page cannot read the status code, headers, or body. That is fine: we only care whether the browser managed to complete a connection at all.

| Outcome | Status | What it usually means |
|---|---|---|
| Promise resolves (opaque response) | `OK` | TLS handshake completed and a response came back. Reachability only — it does not mean the site is logged in, fully functional, or unfiltered at the application layer. |
| Rejects with `AbortError` after the timeout | `TIMEOUT` | Nothing answered in time. Typically a silently dropped packet, or a very slow path. |
| Rejects with `TypeError` / network error | `BLOCKED` | The connection failed outright: DNS returned nothing or a sinkhole, the connection was reset mid-handshake, or the certificate was not trusted. |

Latency is measured with `performance.now()` around the request. It includes DNS resolution and the TLS handshake, so treat it as an order-of-magnitude figure, not a clean RTT.

### The canary

`targets.json` includes one host that **cannot exist**:

```
netcheck-canary-should-not-resolve.invalid
```

`.invalid` is a reserved TLD (RFC 2606) — no resolver anywhere on the real internet will ever answer for it. So it must come back `BLOCKED`.

If it comes back `OK`, something on the path is answering *every* request regardless of destination: a captive portal you have not signed into, a transparent proxy, or a filtering appliance returning its own page. In that state every other `OK` in the scan is meaningless, so the page raises a red banner and stamps the warning into the Markdown and JSON exports.

This is the single most useful check in the tool. Do not remove it from `targets.json`, and do not report results from a scan where it tripped.

### Known limitations

- **The browser hides the cause.** This is a deliberate security property, not a bug in the tool. A `BLOCKED` result cannot distinguish DNS filtering from an SNI/DPI reset from a TLS interception certificate the device does not trust.
- **Local blocking is indistinguishable from network blocking.** Extensions, host files, parental controls and corporate MDM profiles all produce `BLOCKED`.
- **`OK` is not "fully working."** It means a connection completed, not that the site loads, logs in, or is unfiltered at the application layer. A transparent proxy answering everything also produces `OK` — which is exactly what the canary exists to catch.
- **Browser connection limits.** A `Full` scan is 641 hosts. At the default concurrency of 7 with a 5000 ms timeout, a worst case where everything times out runs around seven to eight minutes. Raise concurrency (up to 16) on a healthy connection, or use `Quick`/`Standard` for a fast picture. The ceiling is the browser's socket budget, not the network's.
- **HTTPS only.** Hosts are probed over `https://`. A host that serves plain HTTP only will read as `BLOCKED`.
- **Results are per-device, per-moment.** Compare runs across hostels, blocks and times of day before drawing conclusions.

---

## `targets.json` format

```json
{
  "schemaVersion": 2,
  "categories": [
    {
      "id": "dev",
      "name": "Dev & Competitive Programming",
      "hosts": [
        { "host": "github.com", "priority": 1, "note": "optional short label" }
      ]
    }
  ]
}
```

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Short, stable, lowercase. Used for the category checkbox state. |
| `name` | yes | Shown in the UI and in exported reports. |
| `host` | yes | **Hostname only** — no scheme, no path, no port. `raw.githubusercontent.com`, not `https://raw.githubusercontent.com/`. |
| `priority` | yes | `1` core / student-critical, `2` commonly needed, `3` extended. Controls which scan depths include it. |
| `note` | no | One short clause, shown under the host. Good for "actual pip download host" style context. |

A plain string is also accepted in place of an object and is treated as `priority: 2`.

---

## Contributing

PRs to `targets.json` are the whole point of this repo — that is how the list stays current as campus filtering changes.

**To add or fix a host:**

1. Fork, and edit `targets.json`.
2. Add the host to the most fitting existing category. Only add a new category if nothing fits.
3. Use a **hostname only**, lowercase, no scheme or path.
4. Set `priority` honestly. `1` is for things that genuinely interrupt coursework or placement prep when they break — not for things you personally use a lot.
5. Prefer the host that actually carries the traffic. `files.pythonhosted.org` tells you more about whether `pip install` will work than `pypi.org` does.
6. Keep the JSON valid and the diff small. One logical change per PR.
7. In the PR description, say briefly **why** — e.g. "`mettl.com` is used for on-campus placement assessments."

**Please do not submit:**

- VPN, proxy, DNS-bypass, or DPI-evasion recommendations, in code, in the UI, or in docs. These PRs will be closed.
- Piracy, illegal streaming, or malware-distribution domains.
- Large unexplained batches of domains with no student relevance.
- Anything that turns this into an active scanner (port sweeps, path enumeration, credential probing). The tool checks one `https://host/` per entry and that is the ceiling.

**Reporting results:** open an issue with the Markdown export from the **Copy Markdown report** button, and include your location label and rough time of day. Re-runs from different hostels and blocks are far more useful than a single run.

---

## Privacy

There is no backend, no analytics, no cookies, and no telemetry. Results exist only in your tab until you explicitly copy or download them. The only network requests this page makes are the probes you trigger, plus loading its own four static files.

Note that the probes themselves are ordinary outbound requests from your device, and are as visible to the network operator as any other browsing you do.

---

## License

MIT — see [`LICENSE`](LICENSE).

Not affiliated with, endorsed by, or operated by NIT Jamshedpur or its IT department.
