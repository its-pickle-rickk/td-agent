# td-agent: a Rust Linux RAT that hides in plain TLS

*Phoenix A honeypot project. Defensive threat-intelligence writeup of the "td-agent" / "TD" implant kit,
from honeypot capture, static analysis and a contained lab run. Description and detection only.*

*First published 2026-11-23. Updated 2026-11-28 with a second campaign (`dadian2026`). Revision 3
(2026-12-05) is a claim-by-claim re-check that withdrew several statements; see
[Revision history](#revision-history).*

> **Not Fluentd.** `td-agent` is also the long-standing package and service name of Treasure Data's Fluentd
> log collector (renamed `fluent-package` in v5, with `td-agent` kept as a service alias). A `td-agent`
> service, `/etc/td-agent` or `/var/log/td-agent` on a server is normally that legitimate software. The
> implant described here uses the name for a hidden dotfile, `.td-agent`, started with a lone `--bypass`
> argument, and leaves the `/tmp` files listed under *Indicators of compromise*. We do not know whether the
> name was chosen as a disguise.

---

## TL;DR

**td-agent** is a bespoke **Rust** Linux remote-access implant, captured by our honeypot sensors on
2026-11-15 and again on fresh infrastructure on 2026-11-28. We found no public write-up of it when we first
published, but we were not the first to see the file: VirusTotal received the campaign-1 implant on
2026-11-07, eight days before our capture, and one engine already labelled it `Backdoor.Linux.TdTunnel`.
It is notable for three reasons:

1. **It hides inside standard TLS.** Many custom RATs use a home-made transport that a network sensor can
   recognise by its bytes. td-agent runs its control channel over **standard TLS 1.3** (`rustls`), and in
   the one campaign we could check, the server sat **behind Cloudflare**. There is no bespoke *transport*
   to write a signature for. Like any TLS client it could still be fingerprinted by its handshake, but we
   have no capture to publish a fingerprint from. Inside TLS it runs its own framed protocol, `td-enc-v1`,
   which includes an encryption layer of its own. How that layer is keyed is something we did **not**
   determine; an earlier revision of this report claimed otherwise (see `td-enc-v1` below).
2. **It's a full access/pivot platform, not a bot.** Remote shell, file transfer, on-host HTTP server, port
   listeners, and tunnelling over four transports — not a DDoS/miner payload.
3. **It appears built to stall under analysis instead of quitting.** The code suggests that when it
   suspects an analysis environment it keeps connecting but holds back its working stage, so a sandbox
   would see a live but idle process. We read this from the code and never saw it happen.

Detection was low when we looked: 2 of 74 VirusTotal engines flagged the campaign-1 implant on 2026-11-17,
and 17 of 72 flagged the campaign-2 build on 2026-11-28 (the full table is under *Indicators of
compromise*). It was delivered by a short, disposable two-tier campaign off throwaway infrastructure.
Builder artifacts in the binary indicate td-agent is one instance of a **reusable kit**, and the 2026-11-28
campaign supports that: new infrastructure, a new campaign tag, and a rebuilt copy of the same code whose
strings match the first build apart from its configuration. The host-, binary-, and protocol-level
fingerprints below are the durable intelligence and recur across campaigns.

---

## Update — 2026-11-28: the kit is back (`dadian2026`)

Thirteen days after the first capture and five days after the original infrastructure was torn down
(`876553.xyz` de-registered, OVH stager dead), a **new td-agent loader** was captured on a honeypot sensor,
pulling a freshly-built implant from **new disposable infrastructure under a new campaign tag,
`TD_PROJ=dadian2026`** (was `0day-lib`).

A strings-diff of the new x86-64 build against the original shows **the same kit rebuilt for a new campaign —
no capability evolution.** Identical: `rustc 1.97.1`, the full crate stack (`rustls-0.23.44` +
`chacha20poly1305` + `curve25519`), the entire command surface, the `td-enc-v1` protocol, the `@@TDHOST@@`
builder placeholder, the `TD_PROJ`/`TD_IDSALT` configuration, and **the unchanged default gate token
`ChangeMe_GateToken_9f3K`** (still the kit's unmodified placeholder). The only differences are the
campaign tag, the hardcoded fallback infrastructure, and a ~154 KB size bump from a routine recompile.

The one artifact that survived the entire infrastructure
rotation is the **reused URL path-secret `Q1fc8a9OCb7AsC6f`** — baked into the original delivery CDN
(`cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/…`) *and* into the new campaign's delivery URL and C2 WebSocket
endpoints. The same string is compiled into both implant builds. It outlives the disposable infrastructure
and is what let us recognise the second campaign. We cannot tell whether it identifies this operator or is
simply a kit default nobody changed, like the gate token.

New campaign delivery is now the kit's **full three-way model** (confirming v1's inference from the original
stager's *"no R2 fallback"* comment): try a primary raw-IP CDN → a Cloudflare-fronted `.xyz` domain → a
**Cloudflare R2** object-storage bucket. The loader also fires an HTTP **telemetry beacon** reporting the
victim hostname, architecture, and the download's HTTP status.

> **Status.** This infrastructure was live when we last checked, on 2026-11-28. We have not checked since,
> so treat the `dadian2026` indicators below as recent, not as confirmed current.

---

## How it was found

**Campaign 1 (`0day-lib`, 2026-11-15):** a web-RCE spraying host hit two honeypot sensors over a ~3.5-hour
window (07:33–10:58 UTC), firing directory-traversal and shell-injection probes across a spread of HTTP
ports. One chain completed: a small shell stager was fetched, which pulled the td-agent implant from a
domain-fronted CDN.

**Campaign 2 (`dadian2026`, 2026-11-28):** a new loader was captured on the sensor and recognised by the
reused path-secret; the new x86-64 implant was retrieved from the campaign's live infrastructure for
comparison against the first build. Samples were only ever run inside an isolated lab; see
*Method and limits* for exactly what was run and what contact was made with the operator's servers.

---

## Delivery chain

A deliberately disposable, **two-tier** delivery architecture (sprayer → stager → tokenised binary pull),
consistent across both campaigns:

```
  web-RCE sprayer
        │  traversal + shell injection
        ▼
  stager  (raw IP, plain HTTP, arch-selecting shell script)
        │  selects arch, fetches binary
        ▼
  implant pull  primary CDN  →  .xyz domain (Cloudflare)  →  Cloudflare R2   (three-way fallback)
        │
        ▼
  td-agent  (static-PIE Rust ELF, run as `<binary> --bypass`)
```

**Campaign 1 (`0day-lib`):** stager `http://188.165.53.219:8080/stager_lib.sh` (OVH FR) → implant from
`https://cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/<uuid>?a=<arch>`. The stager self-identified in a comment —
*"library 0day campaign stager — CDN binary only (no R2 fallback)"* — set `TD_PROJ=0day-lib`, installed a
**3-minute cron respawn**, and spoofed a `Wget/1.21.4` User-Agent. **Dead since 2026-11-23:** `876553.xyz`
NXDOMAIN, OVH stager RSTs on all ports.

**Campaign 2 (`dadian2026`):** the three-way pull is now fully populated —
- primary `http://149.104.111.71/srv/agent-linux-{arm64,armv7,armv6,x86,x86_64}` (raw IP, set via the
  build's `@@TDHOST@@` placeholder),
- fallback `https://123872.xyz/Q1fc8a9OCb7AsC6f/dl/50919e9a-9a60-4703-9059-6cb069788450?a=<arch>`
  (Cloudflare-fronted),
- R2 fallback `https://pub-9f713b44098e49fc88246a955a24dd58.r2.dev/agent-linux-{arch}`.

The loader requires the fetched binary to exceed ~800 KB, `chmod 755`s it, and drops it as `.td-agent` across
multiple directories (`/var/tmp`, `/dev/shm`, `$HOME`, `/run/user/<uid>`, `/tmp`). It also fires a
cleartext-HTTP **telemetry beacon**: `http://149.104.111.71/d2?h=<hostname>&m=<arch>&s=c2_<httpcode>`.

The `.xyz`/R2 legs confirm the kit's delivery model is cloud-fronted storage, not operator-owned servers; the
only operator-rented boxes in the chain are the raw-IP stager/CDN VPSes.

---

## The implant

- **Language/build:** Rust, static-PIE ELF, multi-architecture. `rustc 1.97.1`; transport crate fingerprint
  **`rustls-0.23.44`** with the **`oxitls-rustcrypto-provider`** backend; app-crypto crates
  `chacha20poly1305` + `curve25519`.
- **Architecture coverage:** the loader offers five builds — `arm64`, `armv7`, `armv6`, `x86`, `x86-64` —
  chosen by the loader, which passes it in the `?a=<arch>` download parameter. The characterization in this writeup is of the
  **x86-64** build (confirmed across both campaigns); the other four are offered by the same delivery URLs but
  were not individually analyzed.
- **Launch:** requires the **`--bypass`** flag to enter bot mode; without it the process exits immediately.
  A **`--nosb`** flag (and `TD_NOSB` env) disables the sandbox screen.
- **Configuration** is supplied via environment (the kit substitutes a build-time `@@TDHOST@@` placeholder):
  `TD_HOST`, `TD_PORT`, `TD_WSPATH`, `TD_WSPORT`, `TD_WSGATE`, `TD_CDN`, `TD_TUNPORT`, `TD_TUNPROTO`,
  `TD_VIA`, `TD_PROJ`, `TD_LOCK`, `TD_IDSALT`, `TD_NOSB`.
- **On-host artifacts:** a run lock `/tmp/.td-agent.lock` (and a `.td-singleton` marker), and
  `/tmp/.dsync_rs.cache` holding a generated **bot UUID** (stable identity across restarts; related to
  `TD_IDSALT`). A debug log `ag_dbg.log` and a `.td-www` working directory also appear in the binary.

### `td-enc-v1` — control protocol

- **Transport = standard TLS 1.3** (RFC 8446) via `rustls` + `oxitls-rustcrypto-provider`, fronted
  by **Cloudflare** in the campaign we could check (the C2 `123872.xyz:443` presents a Let's Encrypt cert `CN=123872.xyz` and
  upgrades to WebSocket with `HTTP 101`). TLS record encryption, key schedule, and X25519 key agreement are
  the stock TLS stack.

- **An encryption layer exists inside TLS; how it is keyed is not determined.** The binary's error
  messages (`bad enc chunk`, `enc auth fail`), the `enc=<0|1>` switch on the WebSocket endpoint and its
  cryptographic libraries show that protocol frames can be encrypted and authenticated above TLS. *(code)*

  **Withdrawn.** Revision 2 of this report said the key for that layer is derived from the TLS session
  through the RFC 5705 exporter, and concluded that the protocol cannot be joined by a sensor even after TLS
  is terminated. We found no code path supporting that. It was inferred from the probe described below, and
  it could not work as described: a proxy that terminates TLS, as Cloudflare does, gives the implant and the
  real server two different TLS sessions, and the `tcp` and `udp` transports have no TLS session at all.

  **What the probe showed.** On 2026-11-28, after the access token was accepted, we sent the protocol's
  opening message with the encryption switch both off and on. Each time the server closed the connection
  without replying. We do not know why, and we draw no conclusion from it. *(probe)*

- **Handshake:** the opening exchange uses the ASCII markers `ENCSTART1` (client) and `ENCOK1` (server);
  the trailing `1` is part of the marker and matches the protocol name `td-enc-v1`. The opening message also
  carries a 32-byte random value. These markers travel in cleartext only in the plaintext tunnel mode.
  *(code)*
- **Framing:** 4-byte big-endian length prefix + payload; error states `bad frame len` / `bad enc chunk` /
  `enc auth fail` / `no complete frame yet`.
- **Opcodes are ASCII keyword tokens** (not opaque bytes): `HELLO`/`OK`, `EXEC`, `RESULT`, the shell family
  `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND`/`SHCLOSED`, `UDP`, the tunnel family `TUN`/`TUNOK`/`TUNPING`/`TUNPLAIN`,
  `RECONN`, `BYE`.
- **Transports:** four are selectable via `TD_TUNPROTO` — `tls`, `ws`, `tcp`, `udp`. In WebSocket mode the
  endpoints are `/<path-secret>/wsGate` and `/<path-secret>/wsTunnel`. A **plaintext tunnel mode**
  (`TUNPLAIN` / `TD_TUNPLAIN`) also exists — in that mode the ASCII protocol tokens travel the wire **in
  cleartext**.

- **The WebSocket gate is a token in the URL query.** It is carried in the **WebSocket-upgrade URL
  query string**: `GET /<path-secret>/wsGate?token=<token>&id=<botid>&enc=<0|1>`. An absent or wrong token is
  rejected with a WebSocket close code **1008 ("bad token")**; a correct token proceeds. **The kit default
  `ChangeMe_GateToken_9f3K` is accepted** on the live `dadian2026` C2 (the operator never changed it). *(probe)*

- **Correlation IOC:** the URL **path-secret is reused** across the delivery CDN and the C2 WebSocket
  endpoints, and **across campaigns and infrastructure** (`Q1fc8a9OCb7AsC6f` in both `0day-lib` and
  `dadian2026`). It links delivery to C2 and links these two campaigns to each other. Whether it is set per
  operator or is a kit default is not known.

### Capabilities

td-agent is a general-purpose access/pivot platform. Its command surface (ASCII tokens routed by an ordered
dispatcher) includes:

| Commands | What they do | Basis |
| :--- | :--- | :--- |
| `EXEC`, `RESULT` | Run a command and return its output | Supported by code and strings |
| `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND`/`SHCLOSED` | Interactive terminal session, with window resizing | Supported by code and strings |
| `TUN`, `UDP` | Tunnel and relay TCP and UDP traffic through the host | Supported by code and strings |
| `HELLO`, `RECONN`, `BYE` | Register, reconnect and disconnect | Supported by code and strings |
| `UPLOAD` / `DELETE` / `LIST` | Presumably file write, delete and directory listing | Name only |
| `LISTEN` | Presumably opens a listener on the host | Name only |
| `HTTPD` / `UNHTTPD` | Presumably starts and stops a web server on the host | Name only |

"Name only" means the command exists as a keyword in the binary but we did not examine its handler, so the
description is a reading of the name. We found no command for sending files from the victim back to the
operator, though a shell and a tunnel make one unnecessary.

**A compromised host may also serve as a node.** Several of the binary's internal log messages (quoted
under *Provenance & attribution*) describe a listening node that shares one port between control traffic,
payload downloads and tunnels, and that fetches payloads from an upstream panel. Read together they suggest
an infected machine can be turned into a relay or staging point for others. We did not observe this.

### Analysis-environment check (read from code, not observed)

At startup the implant builds a list of indicator substrings — **`sandbox`, `malware`, `cuckoo`, `virus`,
`sample`, `analys`** — and compares something against them.

- **What the code suggests.** On a match the implant does not exit. It counts, waits and loops, holding
  back its working stage; with no match it carries on. *(code)*
- **What we saw.** Nothing that confirms it. No lab run got further than trying to connect, so the effect
  of the check has never been observed. A lab comparison between a clean machine name and one seeded with
  the indicator words (hostname, user name and file path) showed identical connection attempts, which tells
  us only that the implant tries to reach its server before the check matters. *(lab)*
- **What is compared against the words is not known.** That same comparison shows it is not simply the
  hostname, user name or binary path.
- **Withdrawn.** Earlier revisions said the check is container- or cgroup-based, because cgroup file paths
  sit near this code. The Rust standard library reads those same paths to count available CPUs, so their
  presence is not evidence of container detection.
- **No debugger check.** The implant ran normally under a system-call tracer in the lab. *(lab)*

### Persistence

- **Observed: the stager's cron job.** The campaign-1 stager installed a cron entry that runs every three
  minutes, checks whether any process with a `--bypass` argument is running, and restarts the dropped
  binary with `--bypass` if not. It replaces the user's whole crontab instead of adding to it, so existing
  entries are lost, which is itself a sign of compromise. *(sensor)*
- **Not observed: the implant's own watchdog.** The binary contains strings that point to a watchdog of
  its own (`watchdog`, `crontab`, `@reboot`, `/proc/`, `cmdline`, `--bypass`). We never saw it install
  anything: a 20-second lab run left only the run lock (`/tmp/.td-agent.lock`) and the cached bot ID
  (`/tmp/.dsync_rs.cache`). *(code, lab)*
- **Withdrawn.** Earlier revisions said the implant writes its crontab after registering with a server.
  That was a guess from its absence in the lab run. A run that short, or persistence simply being the
  stager's job, would explain the absence equally well.

---

## Provenance & attribution

Behavioural, not vendor attribution. Two concrete indicators:

- **The developer's working language is Chinese.** The implant's internal status, error and log messages
  are Chinese. That describes whoever wrote the kit, not necessarily whoever runs it. A sample, verbatim,
  with translations:

  | String (verbatim) | Translation |
  | :--- | :--- |
  | `节点启动失败: 端口无效` | node start failed: invalid port |
  | `复制失败: 无法定位自身程序` | copy failed: cannot locate own program |
  | `已复制: 新实例已启动 (salt=…), 约 5 秒后上线` | copied: new instance started (salt=…), online in ~5s |
  | `单端口复用: 控制TLS/载荷HTTP/隧道 分流` | single-port multiplexing: control=TLS / payload=HTTP / tunnel demux |
  | `下载载荷失败(上游需可访问面板)` | payload download failed (upstream must be able to reach the panel) |
  | `节点监听已启动: 0.0.0.0:` | node listener started: 0.0.0.0: |
  | `本机内网 IP:` | local (intranet) IP: |
  | `命令执行失败` / `未知任务类型` | command execution failed / unknown task type |

  Two of these reveal architecture beyond simple provenance: the **single-port multiplexing** line confirms
  td-agent reuses one port to carry the TLS control channel, HTTP payload transfer, and tunnelling
  (demultiplexed server-side) — consistent with the lab-observed `:443` connection plus assorted probing;
  and `面板` ("panel") indicates an operator control-panel upstream. The self-replication line
  (`新实例… salt=… ~5秒后上线`) shows it re-launches a fresh instance carrying a salt.
- **td-agent is a kit.** The binary carries a build-time template placeholder **`@@TDHOST@@`** and ships a
  default gate token **`ChangeMe_GateToken_9f3K`** (an unchanged placeholder, still default in `dadian2026`).
  Combined with the `TD_PROJ` campaign field — now observed carrying two distinct values (`0day-lib`,
  `dadian2026`) across two infrastructure generations — this is a builder/framework, not a one-off tool.

---

## Independent corroboration

After this writeup's initial publication, **DFIR_Radar** independently documented the same implant from a very
different vantage point: an **exposed operator working directory** (`130.94.37.220`) that laid the whole
operation bare. Their findings corroborate the core of this writeup — the Rust implant, the `--bypass` launch
flag, the Chinese operator strings, `cdn.876553.xyz` compiled in, and the reusable-kit / path-secret model —
and extend it well past what a single honeypot sensor can see.

This is **genuinely independent**, not the same telemetry seen twice: our sensors never observed
`130.94.37.220` or the second operator's `147.182.248.124` at all (our capture came from a separate web-RCE
sprayer, `202.160.70.69`). The following are credited to **DFIR_Radar's** reporting, not ours:

- **The "factory."** ~85 exploit kits and **443,706 queued targets**, fed by 65 Shodan and 12 FOFA queries,
  mostly abusing **no-authentication management interfaces** — Node-RED, go2rtc, Flowise, Langflow, Ray,
  Jupyter, ttyd, the Docker API on 2375, Hadoop YARN, Apache Doris — plus a set tracking fresh edge-product
  CVEs as they publish. A tracked "hit" is not a live host: of thousands of hits, a much smaller number
  fetched a stager and fewer still registered.
- **More campaign tags.** `TD_PROJ` values `dadian1000` and `quanliang2026` — alongside the `0day-lib` and
  `dadian2026` seen in our own telemetry. **Four** known campaign tags across the two reports, reinforcing the
  per-deployment-tag kit model documented above.
- **Honeypot-pool evasion (`fire_gated.sh`).** The operator fires a 150-host sample, waits ~150 s, and asks
  the panel how many registered — writing off low-conversion pools as "honeypot farms." Worth noting for
  anyone running a sensor: filtering is done on *pools*, not hosts, so a decoy sitting in an otherwise-real
  target pool is not skipped.
- **A second operator** sharing the same compromised hosts, dropping from `147.182.248.124:38181`; each
  operator re-posted the other's implanted nodes — so finding one set of planted nodes means reading the whole
  config, because a second intruder may be in it.
- **More stager variants.** PHP and Windows stagers in addition to the five ELF architectures; the Windows
  stager drops the implant as `%TEMP%\svchost.exe`.
- **Additional host artifacts to hunt** (reported by DFIR_Radar; *not all present in the sample we analyzed*,
  so treat as variant/stager-dependent): `/var/tmp/.td-agent`, `/var/tmp/.tda`, `/var/tmp/.sx`,
  `/tmp/.cache_*`.

**Reference:** [DFIR_Radar's report](https://x.com/DFIR_Radar/status/2123748862976549277). We hold no
archived copy of it and have not verified its figures.

---

## Detection

Because td-agent rides stock TLS (usually behind Cloudflare), payload-inspection signatures only fire against
its **plaintext** tunnel mode, its **cleartext loader/telemetry HTTP**, and the **static binary**. The most
durable detection is host- and binary-based.

### YARA

Rules are in [`detection/td-agent.yar`](detection/td-agent.yar).

| Rule | What it matches | Status |
| :--- | :--- | :--- |
| `td_agent_rust_rat` | The Linux implant (ELF), by protocol markers, kit defaults, configuration names and on-host file names | Compiles cleanly; matches the x86-64 implants from both campaigns and not the stager or loader scripts |
| `td_agent_path_secret` | The reused URL path-secret, in any file | Hunt rule. Matches both implants, the stager and the loader, and also any log or document containing the string |

The first rule covers Linux builds only. Third-party reporting mentions Windows and PHP stagers, which we
have not seen and do not cover.

### Suricata

Rules are in [`detection/td-enc-v1.rules`](detection/td-enc-v1.rules).

| SID | What it matches |
| :--- | :--- |
| 4200008, 4200009 | DNS lookups for the two campaign domains |
| 4200010, 4200011, 4200012 | TLS connections naming the two campaign domains or the R2 fallback bucket |
| 4200007 | The cleartext raw-IP implant download (`/srv/agent-linux-…`) |
| 4200005 | The loader's cleartext telemetry beacon |
| 4200004 | A WebSocket upgrade carrying the kit's default gate token (visible only without TLS, or with TLS inspection) |
| 4200006 | An implant download carrying the path-secret (same visibility limit) |
| 4200001, 4200002 | Hunt rules for the protocol's opening markers |

Revision 3 corrected the order of the buffer keyword in the three older HTTP rules, which previously loaded
with a warning each, and added the DNS, TLS and raw-IP rules. The earlier claim that the path-secret rule
fires on the delivery legs was wrong: those downloads were HTTPS.

All 12 rules load in Suricata 7.0.3 with no errors or warnings. That is a load test only: we have no
captured traffic to replay, so none of these rules has been seen to fire.

> **Note on the handshake rules (4200001/4200002):** on the deployment we observed the whole protocol is
> inside TLS, so the `ENCSTART1`/`ENCOK1` markers are **not** visible on the wire. These two rules can fire
> only against the plaintext tunnel mode (`TUNPLAIN`) or a deployment without TLS, neither of which we have
> seen in use. Treat them as hunt rules, and rely on the host, binary and cleartext-HTTP (loader and
> telemetry) signatures first.

### Host / behavioural

- Files: `/tmp/.td-agent.lock` (+ `.td-singleton`), `/tmp/.dsync_rs.cache` (36-byte UUID), `.td-www`,
  `ag_dbg.log`.
- A binary named `.td-agent` dropped into any of `/var/tmp`, `/dev/shm`, `$HOME`, `/run/user/<uid>`, `/tmp`,
  invoked with a lone **`--bypass`** argument.
- A cron entry running every three minutes that looks for a process with a `--bypass` argument and
  restarts a hidden binary if none is found, in a crontab whose earlier entries have disappeared (the
  campaign-1 stager replaces the whole crontab). An `@reboot` entry is suggested by strings in the implant
  but was not observed.
- Unexpected on-host HTTP listener or outbound tunnels from a server process.
- A non-browser Linux process holding a long-lived TLS 1.3 WebSocket connection to a recently registered
  domain. We have no handshake capture, so we publish no JA3 or JA4 value.
- **The implant tries to reach its server before any analysis check matters**, so network monitoring sees
  it even in a sandbox. That much was observed in the lab.
- **Do not alert on the name alone.** A `td-agent` service, `/etc/td-agent` and `/var/log/td-agent` belong
  to the legitimate Fluentd package. The implant is a hidden dotfile, `.td-agent`, in a temporary or home
  directory.

---

## Indicators of compromise

### Detection at the time we looked (VirusTotal)

| Sample | Detections | Date of reading |
| :--- | :--- | :--- |
| Campaign-1 implant `babd6404…` | 2 of 74 | 2026-11-17 |
| Campaign-1 stager `49fad589…` | 10 of 74 | 2026-11-17 |
| Campaign-2 implant `d417b32f…` | 17 of 72 | 2026-11-28 |
| Campaign-2 loader `df92029c…` | 2 of 72 | 2026-11-28 |

VirusTotal first received the campaign-1 implant on 2026-11-07, eight days before our capture. One of the
two engines flagging it on 2026-11-17 used the label `Backdoor.Linux.TdTunnel`. All four samples are on
MalwareBazaar.

### Campaign 2 — `dadian2026` (live when last checked, 2026-11-28)

| Type | Value |
| :--- | :--- |
| Implant SHA-256 (x86-64) | `d417b32fa0969341f3896d58b986034a23d87ddac078f3fe486817a0b695565b` |
| Loader SHA-256 | `df92029c29d2b5a3c56e8379deabfaaaabb578f49ff18d5435d893c20a5a7352` |
| Reached our sensor | Docker API container-create request from `211.167.49.80`, 2026-11-28 16:07 UTC |
| Loader URL | `http://149.104.111.71/stg6.sh` |
| Control C2 | `123872.xyz:443` (TLS 1.3, Cloudflare-fronted; WS `/Q1fc8a9OCb7AsC6f/wsGate`) |
| Primary CDN (raw IP) | `http://149.104.111.71/srv/agent-linux-{arm64,armv7,armv6,x86,x86_64}` |
| Telemetry beacon | `http://149.104.111.71/d2?h=<hostname>&m=<arch>&s=c2_<httpcode>` |
| Delivery URL (.xyz) | `https://123872.xyz/Q1fc8a9OCb7AsC6f/dl/50919e9a-9a60-4703-9059-6cb069788450?a=<arch>` |
| R2 fallback | `https://pub-9f713b44098e49fc88246a955a24dd58.r2.dev/agent-linux-{arch}` |
| Gate (URL query) | `?token=ChangeMe_GateToken_9f3K&id=<botid>&enc=<0\|1>` |
| Campaign ID | `TD_PROJ=dadian2026` |

### Campaign 1 — `0day-lib` (infrastructure dead since 2026-11-23)

| Type | Value |
| :--- | :--- |
| Implant SHA-256 | `babd64048ff87611dfa55af74a882d62e4d6eb42e51fc0de495b74226bc90845` |
| Stager SHA-256 | `49fad589b95e8ed3f9c2816691ceb2906a4fb91ebbd51584ce5ecc124f4c9abc` |
| Reached our sensors | Apache path-traversal requests (CVE-2021-41773 family) from `202.160.70.69` (SparkTech LTD, AS215595, TW), 2026-11-15 07:33–10:58 UTC |
| Stager host | `188.165.53.219:8080` (OVH SAS, AS16276, FR) — `/stager_lib.sh` (dead) |
| Delivery CDN and control C2 | `cdn.876553.xyz`, port 443 (NXDOMAIN since 2026-11-23) |
| Delivery URL | `https://cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/7e86f0a7-1f6f-4568-ace9-5569b17bb75d?a=<arch>` |
| Campaign ID | `TD_PROJ=0day-lib` |

### Cross-campaign (durable)

| Type | Value |
| :--- | :--- |
| Path-secret (delivery + C2 WS, **reused across both campaigns**) | `Q1fc8a9OCb7AsC6f` |
| Gate token (kit default) | `ChangeMe_GateToken_9f3K` |
| Builder placeholder | `@@TDHOST@@` |
| Host artifacts | `/tmp/.td-agent.lock`, `/tmp/.td-singleton`, `/tmp/.dsync_rs.cache`, `.td-www`, `ag_dbg.log` |
| Protocol markers | `td-enc-v1`, `ENCSTART1`, `ENCOK1` |
| Build | `rustc 1.97.1`; `rustls-0.23.44` + `oxitls-rustcrypto-provider`; `chacha20poly1305` + `curve25519` |

---

## Method and limits

Earlier revisions described this work as "static analysis only". That was not accurate. This is what was
done:

- **Sensor capture.** Both campaigns were recorded by our honeypot sensors, which also fetched the files the
  attackers pointed them at.
- **Static analysis.** Strings, disassembly and decompilation of the x86-64 builds from both campaigns. The
  other four architectures were offered by the same delivery URLs and were not analysed.
- **Lab run (2026-11-23).** The campaign-1 implant was run for about 20 seconds in an isolated virtual
  machine whose only network was a simulated internet. It never reached a real server. The simulator
  completed TLS but cannot speak the implant's protocol, so the implant only retried its connection.
- **Liveness checks (2026-11-23).** From a disposable host we checked whether the campaign-1 domain and
  stager still answered. They did not.
- **Contact with the live campaign-2 server (2026-11-28).** From a disposable host we downloaded the new
  build from the campaign's delivery addresses, connected to its control endpoint, tested whether the kit's
  default access token was accepted, and sent the protocol's opening message. The server closed the
  connection at that point and we went no further.

Limits a reader should keep in mind:

- Statements about what the implant does after it registers with a server come from the code, not from
  observation. No run ever completed the protocol handshake.
- We have no capture of the implant's TLS handshake, so we publish no JA3 or JA4 value.
- Infrastructure status was last checked on 2026-11-28.
- The third-party findings under *Independent corroboration* are cited from a single post. We hold no
  archived copy and have not verified its figures.

---

## Status

td-agent is a **reusable kit**. Campaign 1 (`0day-lib`) infrastructure is dead; campaign 2 (`dadian2026`)
was live when last checked on 2026-11-28. The host-, binary-, and protocol-level fingerprints — above all
the **reused path-secret**, the `@@TDHOST@@`/`ChangeMe_GateToken_9f3K` kit defaults, and the `td-enc-v1`
markers — are the durable intelligence and are expected to recur under further campaign names and fresh
infrastructure.

## Revision history

- **Revision 3 (2026-12-05).** A claim-by-claim re-check against the samples, the lab record and the sensor
  records.
  - *Withdrawn:* that the protocol's encryption key is derived from the TLS session, and the conclusion
    that a sensor cannot join the protocol; that the analysis check is container-based; that the implant
    writes its crontab after registering; that this work was "static analysis only"; that the second build
    was "byte-for-byte" the same; that an unchanged default token shows the author runs the campaigns.
  - *Corrected:* "first caught in the wild" and "near-undetected" are replaced by the VirusTotal dates and
    counts; the compiled-in strings indicate the developer's language, not the operator's; the campaign-2
    status is dated.
  - *Added:* the Fluentd naming note; a method and limits section listing every contact with live
    infrastructure; the campaign-1 C2; how each campaign reached our sensors.
- **Revision 2 (2026-11-28).** Added the `dadian2026` campaign. Corrected the WebSocket gate: the token is
  in the URL query, not a header, and the Suricata rule for it was replaced.
- **Revision 1 (2026-11-23).** Initial publication.

---

*All four samples are on MalwareBazaar. This document characterises td-agent and its protocol for defenders;
it contains no exploit or offensive tooling.*
