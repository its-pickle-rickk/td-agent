# td-agent: a novel Rust Linux RAT that hides in plain TLS

*Defensive threat-intelligence writeup of the "td-agent" / "TD" implant framework, from honeypot capture
and static analysis (first published 2026-11-23, when the family was undocumented). Description and detection
only — no decryptor or exploit code. Since independently corroborated from an exposed operator directory —
see [Independent corroboration](#independent-corroboration).*

*Updated 2026-11-28 (v2): the kit resurfaced on fresh infrastructure under a new campaign tag
(`dadian2026`) and is **active at time of writing**. This revision adds the new campaign, corrects two
protocol details from v1 (the WebSocket gate mechanism and the app-layer crypto), and fixes one detection
signature those corrections invalidate. See **Update — 2026-11-28** and the ⚠ notes below.*

---

## TL;DR

**td-agent** is a previously-undocumented, bespoke **Rust** Linux remote-access implant, first caught in the
wild by a honeypot sensor on 2026-11-15 and seen again on fresh infrastructure on 2026-11-28. It is notable
for three reasons:

1. **It hides inside standard TLS.** Unlike most custom RATs that roll their own transport cipher (and are
   therefore JA3/JA4-fingerprintable on the wire and sinkholeable), td-agent runs its control channel over
   **standard TLS 1.3** (`rustls`), typically **fronted by Cloudflare**. There is no bespoke *transport*
   cipher to signature. Above TLS it adds a **thin application-layer AEAD record layer** keyed from the TLS
   session (⚠ corrected in v2 — see `td-enc-v1`), which is what makes the control plane resist a plaintext
   sensor/sinkhole even after TLS termination.
2. **It's a full access/pivot platform, not a bot.** Remote shell, file transfer, on-host HTTP server, port
   listeners, and tunnelling over four transports — not a DDoS/miner payload.
3. **Its anti-analysis is evasion-by-stalling.** On detecting an analysis environment it does not exit or
   crash (the usual tell); it keeps beaconing but silently withholds its operational stage, so a sandbox sees
   a live-but-inert process.

It was near-undetected at first capture, delivered by a short, disposable two-tier campaign off throwaway
infrastructure. Builder artifacts in the binary indicate td-agent is one instance of a **reusable kit** — a
prediction the 2026-11-28 resurgence confirmed exactly: new disposable infrastructure, new campaign tag,
**byte-for-byte the same kit**. The host-, binary-, and protocol-level fingerprints below are the durable
intelligence and recur across campaigns.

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
`ChangeMe_GateToken_9f3K`** (still an unmodified placeholder → still author-run). The only differences are the
campaign tag, the hardcoded fallback infrastructure, and a ~154 KB size bump from a routine recompile.

**This validates the v1 thesis directly.** The single durable artifact that survived the entire infrastructure
rotation is the **reused URL path-secret `Q1fc8a9OCb7AsC6f`** — baked into the original delivery CDN
(`cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/…`) *and* into the new campaign's delivery URL and C2 WebSocket
endpoints. It is an **operator/kit fingerprint that outlives the disposable infrastructure**, exactly as v1
predicted — and it is what let this campaign window be recognised on sight.

New campaign delivery is now the kit's **full three-way model** (confirming v1's inference from the original
stager's *"no R2 fallback"* comment): try a primary raw-IP CDN → a Cloudflare-fronted `.xyz` domain → a
**Cloudflare R2** object-storage bucket. The loader also fires an HTTP **telemetry beacon** reporting the
victim hostname, architecture, and the download's HTTP status.

> **This infrastructure is LIVE.** The `dadian2026` IOCs below are published as current threat intelligence;
> operators monitor for their own exposure, so treat the disclosure timing accordingly.

---

## How it was found

**Campaign 1 (`0day-lib`, 2026-11-15):** a web-RCE spraying host hit two honeypot sensors over a ~3.5-hour
window (07:33–10:58 UTC), firing directory-traversal and shell-injection probes across a spread of HTTP
ports. One chain completed: a small shell stager was fetched, which pulled the td-agent implant from a
domain-fronted CDN.

**Campaign 2 (`dadian2026`, 2026-11-28):** a new loader was captured on the sensor and recognised by the
reused path-secret; the new x86-64 implant was retrieved from the campaign's live infrastructure for
static diff (static analysis only — the sample was never executed outside an isolated lab).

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
  selected server-side by the `?a=<arch>` download parameter. The characterization in this writeup is of the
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

- **Transport = standard TLS 1.3** (RFC 8446) via `rustls` + `oxitls-rustcrypto-provider`, typically fronted
  by **Cloudflare** (the pinned C2 `123872.xyz:443` presents a Let's Encrypt cert `CN=123872.xyz` and
  upgrades to WebSocket with `HTTP 101`). TLS record encryption, key schedule, and X25519 key agreement are
  the stock TLS stack.

- **⚠ Correction to v1 — there IS a thin application-layer AEAD record layer.** v1 stated the app protocol
  "rides the TLS session keys" with "no bespoke application-layer cipher or KDF." That was **incomplete.**
  Above the TLS session, each post-handshake app frame is an authenticated **"enc chunk"** carrying a
  **16-byte authentication tag** (ChaCha20-Poly1305, per the binary's crate set), with the record key
  **derived from the TLS session via the RFC 5705 keying-material exporter** rather than from a static
  embedded key or a bespoke key agreement. Practical consequences:
  - You **cannot enroll a sensor/sinkhole by speaking a plaintext `ENCSTART`** even after terminating TLS:
    the server rejects any first app frame that is not a valid sealed record (observed as an immediate
    WebSocket close against every plaintext first-frame attempt, in both `enc=0` and `enc=1` modes).
  - Because the record key is **bound to the live TLS session** (not a static key in the binary), the layer
    resists offline/static key recovery — there is no embedded key to lift from the sample.

  So td-enc-v1 rides TLS **for keying** but adds its own authenticated record framing on top. *The exact
  key-derivation inputs and the seal/nonce/AAD construction are intentionally omitted from this public
  document* — this writeup characterises the layer for defenders; it is not a decryptor.

- **Handshake:** `ENCSTART` (client) → `ENCOK` (server), versioned on the wire as `ENCSTART1` / `ENCOK1` (the
  `1` = protocol version `td-enc-v1`). `ENCSTART` carries a magic, a `u32` big-endian version, and a 32-byte
  random nonce (replay/session binding — not a keying input). In the default `enc` mode the first app frame
  must already be a valid AEAD record (above), so the cleartext `ENCSTART1` magic is visible on the wire
  **only** in the plaintext tunnel mode.
- **Framing:** 4-byte big-endian length prefix + payload; error states `bad frame len` / `bad enc chunk` /
  `enc auth fail` / `no complete frame yet`.
- **Opcodes are ASCII keyword tokens** (not opaque bytes): `HELLO`/`OK`, `EXEC`, `RESULT`, the shell family
  `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND`/`SHCLOSED`, `UDP`, the tunnel family `TUN`/`TUNOK`/`TUNPING`/`TUNPLAIN`,
  `RECONN`, `BYE`.
- **Transports:** four are selectable via `TD_TUNPROTO` — `tls`, `ws`, `tcp`, `udp`. In WebSocket mode the
  endpoints are `/<path-secret>/wsGate` and `/<path-secret>/wsTunnel`. A **plaintext tunnel mode**
  (`TUNPLAIN` / `TD_TUNPLAIN`) also exists — in that mode the ASCII protocol tokens travel the wire **in
  cleartext**.

- **⚠ Correction to v1 — the WebSocket gate is a URL-query token, not a header.** v1 described the gate token
  as presented "on the upgrade" (implying a header). It is actually carried in the **WebSocket-upgrade URL
  query string**: `GET /<path-secret>/wsGate?token=<token>&id=<botid>&enc=<0|1>`. An absent or wrong token is
  rejected with a WebSocket close code **1008 ("bad token")**; a correct token proceeds. **The kit default
  `ChangeMe_GateToken_9f3K` is accepted** on the live `dadian2026` C2 (the operator never changed it),
  consistent with an author-run deployment. *This correction changes the gate-token Suricata rule — see
  Detection.*

- **Correlation IOC:** the URL **path-secret is reused** across the delivery CDN and the C2 WebSocket
  endpoints, and **across campaigns and infrastructure** (`Q1fc8a9OCb7AsC6f` in both `0day-lib` and
  `dadian2026`). One per-deployment secret links delivery to C2 and, when reused, links campaigns to each
  other.

### Capabilities

td-agent is a general-purpose access/pivot platform. Its command surface (ASCII tokens routed by an ordered
dispatcher) includes:

| Command | Function |
| :--- | :--- |
| `EXEC` | Execute a command |
| `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND`/`SHCLOSED` | Interactive PTY shell (`/bin/sh -i`, winsize) |
| `UPLOAD` / `DELETE` / `LIST` | File write / delete / directory listing |
| `LISTEN` | Open a listener on the victim |
| `HTTPD` / `UNHTTPD` | Start / stop an HTTP server on the victim |
| `TUN` / `UDP` | TCP / UDP tunnelling and relay |
| `RESULT` / `RECONN` / `BYE` | Result return / reconnect / teardown |

### Anti-analysis — a stall-gate, not a kill-switch

At startup the implant builds a list of indicator substrings — **`sandbox`, `malware`, `cuckoo`, `virus`,
`sample`, `analys`** — and screens an environment buffer against them. Observed behaviour (lab detonation)
and static control-flow (decompile) agree:

- The **C2 beacon is not gated** — the implant connects to its C2 regardless of these indicators.
- When an indicator **matches**, the implant does **not** exit. It increments a counter, delays, and
  **loops** — withholding progression to its operational stage. When nothing matches, it proceeds normally.
- The screen is **not** keyed on hostname/username/binary path (poisoning those in a lab A/B had no effect);
  adjacent code reads `/sys/fs/cgroup`, indicating the detection is **container/cgroup-based**.

The design intent is to present as **alive-but-inert** under analysis — avoiding the obvious tell of
exiting-on-detection while still wasting analyst time. **Note:** td-agent has *no* ptrace/debugger
anti-analysis — it runs fully under a tracer.

### Persistence — a crontab watchdog

Persistence is a **crontab watchdog**: an `@reboot` entry plus a periodic cron job that scans
`/proc/[0-9]*/cmdline` for a running `--bypass` process and relaunches the implant if none is found. The
strings backing this — `watchdog`, `crontab`, `@reboot`, `/proc/`, `cmdline`, `--bypass` — are all present in
the analyzed sample, and the campaign-1 stager installed exactly such a `*/3` cron.

In a short lab detonation with **no** live C2, this heavier persistence was **not yet installed** — only the
run-lock (`/tmp/.td-agent.lock`) and the cached bot UUID (`/tmp/.dsync_rs.cache`) appeared — indicating the
watchdog crontab is written **post-registration**, once the implant completes a live C2 handshake.

---

## Provenance & attribution

Behavioural, not vendor attribution. Two concrete indicators:

- **The operator's working language is Chinese.** The implant's internal status/error/log messages are
  Chinese. A sample, verbatim, with translations:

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

**Reference:** [DFIR_Radar's report](https://x.com/DFIR_Radar/status/2123748862976549277).

---

## Detection

Because td-agent rides stock TLS (usually behind Cloudflare), payload-inspection signatures only fire against
its **plaintext** tunnel mode, its **cleartext loader/telemetry HTTP**, and the **static binary**. The most
durable detection is host- and binary-based.

### YARA (static binary)

```yara
rule td_agent_rust_rat
{
    meta:
        description = "td-agent / TD framework Rust Linux RAT (td-enc-v1)"
        reference   = "defensive threat-intel; campaigns 0day-lib, dadian2026"
    strings:
        $p1 = "td-enc-v1" ascii
        $p2 = "ENCSTART1" ascii
        $p3 = "ENCOK1" ascii
        $g  = "ChangeMe_GateToken" ascii        // kit default; match prefix
        $t1 = "TD_TUNPROTO" ascii
        $t2 = "TD_WSGATE" ascii
        $t3 = "TD_IDSALT" ascii
        $tpl = "@@TDHOST@@" ascii                // builder template placeholder
        $a1 = ".td-agent.lock" ascii
        $a2 = ".dsync_rs.cache" ascii
    condition:
        uint32(0) == 0x464c457f and             // ELF
        (
            ( $p1 and 2 of ($p2,$p3,$g,$tpl) ) or
            ( 4 of ($t1,$t2,$t3,$a1,$a2) )
        )
}
```

The reused path-secret is a high-confidence cross-campaign hunt term in network logs and binaries:

```yara
rule td_agent_path_secret
{
    meta:
        description = "td-agent reused per-operator URL path-secret (delivery + C2 WS), survives infra rotation"
    strings:
        $s = "Q1fc8a9OCb7AsC6f" ascii
    condition:
        $s
}
```

### Suricata

```
# cleartext td-enc-v1 (plaintext tunnel mode / non-TLS deployments only)
alert tcp any any -> any any (msg:"td-agent td-enc-v1 handshake (ENCSTART)"; \
    flow:established,to_server; content:"ENCSTART"; depth:16; \
    classtype:trojan-activity; sid:4200001; rev:1;)

alert tcp any any -> any any (msg:"td-agent td-enc-v1 handshake ack (ENCOK)"; \
    flow:established,to_client; content:"ENCOK"; depth:16; \
    classtype:trojan-activity; sid:4200002; rev:1;)

# ⚠ v2 FIX: the gate token is in the wsGate URL QUERY, not an HTTP header.
# (v1 sid:4200003 matched http.header and would NOT have fired.)
alert http any any -> any any (msg:"td-agent wsGate upgrade with default gate token"; \
    flow:established,to_server; content:"/wsGate"; http.uri; \
    content:"token=ChangeMe_GateToken"; http.uri; \
    classtype:trojan-activity; sid:4200004; rev:1;)

# dadian2026 cleartext loader telemetry beacon (raw-IP HTTP)
alert http any any -> any any (msg:"td-agent dadian2026 loader telemetry beacon"; \
    flow:established,to_server; content:"/d2?h="; http.uri; \
    content:"&s=c2_"; http.uri; classtype:trojan-activity; sid:4200005; rev:1;)

# tokenised binary pull (path-secret in URI; fires on CDN/.xyz legs, not Cloudflare-opaque TLS)
alert http any any -> any any (msg:"td-agent tokenised implant pull (reused path-secret)"; \
    flow:established,to_server; content:"Q1fc8a9OCb7AsC6f"; http.uri; \
    content:"/dl/"; http.uri; classtype:trojan-activity; sid:4200006; rev:1;)
```

> **Note on the handshake rules (4200001/4200002):** in the default `enc` mode the first app frame is an AEAD
> "enc chunk", so the cleartext `ENCSTART1`/`ENCOK1` magics are **not** on the wire — these fire only against
> plaintext-tunnel (`TUNPLAIN`) or non-TLS deployments. Over the usual Cloudflare-fronted TLS, rely on the
> host, binary, and cleartext-HTTP (loader/telemetry) signatures instead.

### Host / behavioural

- Files: `/tmp/.td-agent.lock` (+ `.td-singleton`), `/tmp/.dsync_rs.cache` (36-byte UUID), `.td-www`,
  `ag_dbg.log`.
- A binary named `.td-agent` dropped into any of `/var/tmp`, `/dev/shm`, `$HOME`, `/run/user/<uid>`, `/tmp`,
  invoked with a lone **`--bypass`** argument.
- A **crontab watchdog** — a periodic cron job (campaign 1 used `*/3`) plus an `@reboot` entry — that scans
  `/proc/[0-9]*/cmdline` for a `--bypass` process and relaunches the implant if none is running.
- Unexpected on-host HTTP listener or outbound tunnels from a server process.
- TLS client fingerprint (JA3/JA4) consistent with `rustls-0.23.44` from a non-browser Linux process.
- **The beacon is not suppressed in a sandbox** — network monitoring catches td-agent even where its
  stall-gate hides its on-host behaviour. To observe full behaviour in a lab, detonate somewhere that does
  **not** look containerised (the evasion is cgroup/container-keyed) and provide a live or emulated C2.

---

## Indicators of compromise

### Campaign 2 — `dadian2026` (LIVE as of 2026-11-28)

| Type | Value |
| :--- | :--- |
| Implant SHA-256 (x86-64) | `d417b32fa0969341f3896d58b986034a23d87ddac078f3fe486817a0b695565b` |
| Loader SHA-256 | `df92029c29d2b5a3c56e8379deabfaaaabb578f49ff18d5435d893c20a5a7352` |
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
| Sprayer IP | `202.160.70.69` (SparkTech LTD, AS215595, TW) |
| Stager host | `188.165.53.219:8080` (OVH SAS, AS16276, FR) — `/stager_lib.sh` (dead) |
| Delivery CDN | `cdn.876553.xyz` (NXDOMAIN) |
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

## Status

td-agent is a **reusable kit and currently active.** Campaign 1 (`0day-lib`) infrastructure is dead; Campaign
2 (`dadian2026`) is live at time of writing. The host-, binary-, and protocol-level fingerprints — above all
the **reused path-secret**, the `@@TDHOST@@`/`ChangeMe_GateToken_9f3K` kit defaults, and the `td-enc-v1`
markers — are the durable intelligence and are expected to recur under further campaign names and fresh
infrastructure.

*SHA-256 samples can be submitted to MalwareBazaar for tracking. This document characterises td-agent and its
protocol for defenders; it contains no decryptor, key-derivation recipe, exploit, or offensive tooling. The
td-enc-v1 application-layer record cipher is described but intentionally not reproduced.*
