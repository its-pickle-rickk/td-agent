# td-agent: a Rust Linux RAT that hides in plain TLS

*Phoenix A honeypot project. Defensive threat-intelligence writeup of the "td-agent" / "TD" implant kit,
from honeypot capture, static analysis and a contained lab run. Description and detection only.*

*First published 2026-11-23. Updated 2026-11-28 with a second campaign (`dadian2026`). Revision 4
(2026-12-05) adds lab results: a TLS fingerprint, the full command set and the relay mode; see
[Revision history](#revision-history). Revision 6 (2026-12-14, with two loader hashes added in revision 7) adds a third deployment, a live Docker
campaign and a correction to what links the campaigns. Revision 8 carries that correction through the rest
of the report. Revision 9 adds my own reading of the Windows build. All dates and times are UTC.*

> **Not Fluentd.** `td-agent` is also the long-standing package and service name of Treasure Data's Fluentd
> log collector (renamed `fluent-package` in v5, with `td-agent` kept as a service alias). A `td-agent`
> service, `/etc/td-agent` or `/var/log/td-agent` on a server is normally that legitimate software. The
> implant described here uses the name for a hidden dotfile, `.td-agent`, started with a lone `--bypass`
> argument, and leaves the `/tmp` files listed under *Indicators of compromise*. I do not know whether the
> name was chosen as a disguise.

---

## TL;DR

**td-agent** is a bespoke **Rust** Linux remote-access implant, captured by my honeypot sensors on 2026-11-15 and again on fresh infrastructure from 2026-11-26. I found no public write-up of it when I first
published, but one existed: Huntback had reported the same kit three days earlier, from an exposed operator
directory (see [Independent corroboration](#independent-corroboration)). Nor was I the first to see the file: VirusTotal received the campaign-1 implant on
2026-11-07, eight days before my capture, and one engine already labelled it `Backdoor.Linux.TdTunnel`.
It is notable for three reasons:

1. **It hides inside standard TLS.** Many custom RATs use a home-made transport that a network sensor can
   recognise by its bytes. td-agent runs its control channel over **standard TLS 1.3** (`rustls`), and in
   the one campaign I could check, the server sat **behind Cloudflare**. There is no bespoke *transport*
   to write a signature for. Its handshake does give it away, though: a lab capture shows a fixed server name and a
   stable JA4 fingerprint on every control connection (see *Detection*). Inside TLS it runs its own framed protocol, `td-enc-v1`,
   which includes an encryption layer of its own. How that layer is keyed is something I did **not**
   determine; an earlier revision of this report claimed otherwise (see `td-enc-v1` below).
2. **It's a full access/pivot platform, not a bot.** Remote shell, file transfer, on-host HTTP server, port
   listeners, and tunnelling over four transports. It is not a DDoS bot. One build carries configuration for
   relaying mining-pool traffic (see the 2026-12-14 update); I have not seen it used.
3. **It appears built to stall under analysis instead of quitting.** The code suggests that when it
   suspects an analysis environment it keeps connecting but holds back its working stage, so a sandbox
   would see a live but idle process. I read this from the code and never saw it happen.

Detection was low when I looked: 2 of 74 VirusTotal engines flagged the campaign-1 implant on 2026-11-17,
and 17 of 72 flagged the campaign-2 build on 2026-11-28 (the full table is under *Indicators of
compromise*). It was delivered by a short, disposable two-tier campaign off throwaway infrastructure.
Builder artifacts in the binary indicate td-agent is one instance of a **reusable kit**, and the 2026-11-28
campaign supports that: new infrastructure, a new campaign tag, and a rebuilt copy of the same code whose
strings match the first build apart from its configuration. The host-, binary-, and protocol-level
fingerprints below are the durable intelligence and recur across campaigns. In December I found a third
build in public scan data and a live Docker deployment under a new tag, and I withdrew the suggestion that
shared strings tie the campaigns to one operator; see the 2026-12-14 update.

---

## Update — 2026-11-28: a second deployment (`dadian2026`)

*This section was rewritten in revision 8. Its first version told a story of one operation rotating its
infrastructure, which the evidence did not support; see the 2026-12-14 update.*

Eleven days after the first capture, a **new td-agent loader** reached a honeypot sensor, on 2026-11-26,
and a fuller one on 2026-11-28. By then the campaign-1 infrastructure was gone (`876553.xyz` de-registered,
OVH stager dead). The new loaders pulled a freshly built implant from **different disposable
infrastructure**, and the 2026-11-28 loader set **a different campaign tag, `TD_PROJ=dadian2026`**
(campaign 1 used `0day-lib`).

A strings-diff of the new x86-64 build against the original shows **the same kit built again — no
capability change.** Identical: `rustc 1.97.1`, the full crate stack (`rustls-0.23.44` +
`chacha20poly1305` + `curve25519`), the entire command surface, the `td-enc-v1` protocol, the `@@TDHOST@@`
builder placeholder, the `TD_PROJ`/`TD_IDSALT` configuration, and the default gate token
`ChangeMe_GateToken_9f3K`. The differences are the campaign tag, the compiled-in server, some build-time options found only in this
build (described in the 2026-12-14 update), and a ~154 KB size difference.

Both builds also carry the URL path segment `Q1fc8a9OCb7AsC6f`, which appears in the campaign-1 delivery
URL (`cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/…`) and in campaign 2's delivery URL and C2 WebSocket endpoints.
That string is how I recognised the second deployment as td-agent. It identifies the kit. It does not
show that the two deployments have one operator: it is compiled into every build seen so far, including
builds other researchers hold, and I cannot tell whether it is a kit default or one party's choice.

The 2026-11-28 loader used a three-tier download: a raw-address CDN first, then a Cloudflare-fronted
`.xyz` domain, then a **Cloudflare R2** bucket. It also fires an HTTP **telemetry beacon** reporting the
victim hostname, architecture, and the download's HTTP status. The 2026-11-26 loader had only the last two
tiers and no beacon.

> **Status.** This infrastructure was live on 2026-11-28. Since then the domain `123872.xyz` has been
> suspended by its registry (serverHold, recorded 2026-12-04) and no longer resolves (checked 2026-12-14).
> Public urlscan.io scans show the R2 bucket still serving on 2026-12-01 and `149.104.111.71` still
> answering on 2026-12-10. I have no later observation of either, and I made none of these checks by
> contacting the hosts.

---

## Update — 2026-12-14: a third deployment, a live Docker campaign, and a correction

**The deployments, and which of them I saw.** "Campaign 1" and "campaign 2" are numbered in the order they
reached my sensors. "Campaign 3" is numbered in the order I found it; it never reached a sensor.

| Label | Tag | First seen | Source of what I know | Reached my sensors |
| :--- | :--- | :--- | :--- | :--- |
| Campaign 1 | `0day-lib` | 2026-11-15 | sensor, file, lab | yes |
| Campaign 3 (raw-address build) | unknown | 2026-11-17, in public scan data | scan data, file | no |
| Campaign 2 | `dadian2026` | 2026-11-26 | sensor, file, lab, probe | yes |
| `dk812` | `dk812` | 2026-12-11 | sensor, loader only | yes; implant not obtained |
| Windows campaign | not a `TD_PROJ` tag I can cite | December 2026 | vendor reports; file read statically | no |
| Huntback's operation | `dadian1000`, `quanliang2026` | 2026-11-17, on their decoy | vendor report | no |

So three deployments reached my sensors, and I hold implants from two of them, plus the raw-address build and the Windows build.

**What links the campaigns, corrected.** Earlier revisions described campaign 2 as the same operation
returning on new infrastructure, and leaned on two shared strings to say so. That was more than the
evidence carried. td-agent is a kit, and the builds differ only in values a deployer sets at build time
(server, port, a CDN flag). The gate token `ChangeMe_GateToken_9f3K` is a default compiled into the kit:
every build from this kit version carries it unless the deployer overrides it at run time. The path
segment `Q1fc8a9OCb7AsC6f` is compiled in the same way and can be overridden the same way. I still cannot
tell whether it is a kit default or one operator's choice. So neither string shows that two deployments
have the same operator. What can link deployments is infrastructure, and the paragraphs below say where that exists and where it
does not. *(static)*

One more thing bears on this. All four builds I hold (campaign 1, campaign 2, the raw-address build and the Windows build) carry build
paths from the same macOS account, `/Users/hackma/`. That name is already published: Huntback
(2026-11-20) reports that the operator directory it found sat under a macOS user `hackma` and that the same
name is compiled into the implant, and Blackpoint Cyber reports it in the Windows build. Huntback's
operator directory was on a server whose implant used the campaign-1 host `cdn.876553.xyz`. So all four were compiled under the account name of one known operator, with the same compiler commit
and the same 29 library versions. In the Windows build the cargo paths are macOS paths while the standard
library paths use Windows separators, so it was cross-compiled on a Mac for Windows. That points to one
builder. It does not show that one party deploys every build: a builder can compile for other people.
*(static, public)*

**One build carries a mining-pool relay.** Re-reading the campaign-2 build for this revision turned up
build-time configuration that the campaign-1 and raw-address builds do not have: a bootstrap URL on the
campaign's R2 bucket, an empty relay slot, and a mining-pool relay, naming the pool host
`gulf.moneroocean.stream:443` and a local listener on `127.0.0.1:18445`. Arctic Wolf reports the same pool host and the same local listener port in the Windows build, where the
implant relays pool traffic for a miner that is delivered separately, and I found both in that build
myself. A `poolGate` path on the control server is in the campaign-2 Linux build and the Windows build and
in no other. The command that runs a delivered program in memory, `MEMRUN`, is in the Windows build only;
no Linux build has it. So campaign 2 and the Windows campaign share a build option as well as
hosts in one /24. That is consistent with one party configuring both, and it is not proof of it. I have
not seen any build mine or relay pool traffic, and I have not established what uses this configuration in
the Linux build. Earlier revisions said the two Linux builds differed only in campaign tag and
infrastructure. That was wrong: I had not looked for this. *(static, public)*

**Campaign 2 began earlier than I reported.** It first reached my sensors on 2026-11-26, not 2026-11-28:
a Docker API request from `211.167.32.172`, in the same network as the 2026-11-28 source (both AS134823, inside one /19 allocation), whose command
fetched a loader from `123872.xyz` under the same path segment. That loader had two download tiers: the
R2 bucket first, then the `123872.xyz` delivery URL listed in the indicators. It had no raw-address tier
and no beacon. The loader captured two days later, `stg6.sh`, added `149.104.111.71` as a first tier and
the `/d2` beacon. So the three-tier chain with telemetry was built up over those two days. The earlier
loader sets no campaign tag; I assign it to campaign 2 by its infrastructure (same domain, same bucket,
same download ID, same source ASN), not by a tag. *(sensor)* I was not the only one to record this wave:
[URLhaus lists the same loader URL](https://urlhaus.abuse.ch/url/4076788/), added on 2026-11-26 by another reporter and tagged as a Docker API
honeypot capture. *(public)*

**A live Docker deployment, `dk812`.** Since 2026-12-11 the address `149.104.111.81` has been sending
Docker API requests to one of my sensors every few hours. Each creates a privileged container, mounts the
host's root, and pipes a script from a Cloudflare R2 bucket into a shell with `TD_PROJ=dk812` set on the
command line. `TD_PROJ` is the kit's campaign variable, which makes this a fifth known tag after
`0day-lib`, `dadian2026` and the two Huntback reported. The script downloads `agent-linux`, or the build
for the host's architecture, from the same bucket, with one fallback name on that bucket and no other
tier. It drops the file as `.td-agent`, starts it with `--bypass`, and adds a cron watchdog and an
`@reboot` entry, as the campaign-2 loaders do. It contains no server address and no beacon. I do not hold
the implant this deployment delivers: when I requested it, Cloudflare returned its "Suspected Phishing"
warning in place of the bucket. So the identification rests on the tag and the loader, and the attempts
are probably failing for real targets too. *(sensor)*

**The same hosts appear in two vendor reports on a Windows campaign.** Arctic Wolf Labs (9 December,
updated 11 December) describes a Rust backdoor it calls TdAgent, "also reported by other researchers as
TDGate or td-agent", delivered to Windows servers after exploitation of CVE-2026-142748, with its second
stage fetched from `149.104.111.81`. HarfangLab (11 December) lists the same address as a TdAgent download
location, and also lists `149.104.111.71` as a download location, which is the campaign-2 loader and
beacon host in this report. So campaign 2, the `dk812` Docker deployment and the Windows campaign share
hosts in one /24. That is an infrastructure link, and it is the only kind I am offering. The Windows build is the same kit. I have now read it myself (revision 9): the file Arctic Wolf published
by hash carries the same builder path, compiler commit, 29 library versions, gate token, path segment,
`td-enc-v1` marker, server name `td-gate.local` and tunnel port 50031 as the Linux builds. Its compiled-in
server is `888317.xyz` on port 443, with a Cloudflare Workers bootstrap URL. `149.104.111.81` is not
compiled into it, so the link to that address is at delivery, as the vendors report it. Arctic Wolf's
published indicators say the same: the
same TLS library version (`rustls` 0.23.44), the gate token `ChangeMe_GateToken_9f3K` (which they call a
"likely placeholder"), the path segment `Q1fc8a9OCb7AsC6f` on its gate paths, the `td-enc-v1` marker,
tunnel port 50031, and run-time overrides through `TD_` environment variables. Revisions 6 and 7 said I
could not confirm the token and path segment from the published pages. I had not read the page's
indicator tables then; I have now. Blackpoint Cyber's report on the same exploitation wave describes the
Windows build the same way. *(public)*

**Campaign 3: a raw-address server, and files served from other people's machines.** A third build of the
same kit version exists: the same compiler commit, the same 29 library versions, and both of my published
YARA rules match it unchanged. Its server is `38.76.169.180`, port 50030, with tunnel port 50031, and no
CDN or domain. Campaigns 1 and 2 used a domain on port 443 behind Cloudflare. *(static)*

I did not capture this build on a sensor. Public scan data shows the same 1,632,016-byte file being served
over bare HTTP, on a high port with nothing else on it, from 14 addresses between 2026-11-17 and
2026-12-13. Most are shared-hosting control-panel servers that appear to be compromised. I downloaded the
file from two of them. I am not listing those addresses, because they look like victims. The kit has a
mode in which an implanted host serves the payload onward (the "single-port multiplexing" message quoted
under *Provenance*), which would explain the pattern, but I have not shown that this is what those hosts
are doing. *(public, static)*

I do not know this deployment's campaign tag: it is set by a loader I do not have. I found no
infrastructure overlap between `38.76.169.180` and any other deployment. It was being served during the
same weeks as campaign 2. **Same kit; operator not established.**

I found this build in no public malware feed when I matched it. I am not publishing its hash for now,
because that would tell whoever deployed it that this build has been found. The indicators above and the
YARA rules identify it without the hash.

---

## How it was found

**Campaign 1 (`0day-lib`, 2026-11-15):** a web-RCE spraying host hit two honeypot sensors over a ~3.5-hour
window (07:33–10:58 UTC), firing directory-traversal and shell-injection probes across a spread of HTTP
ports. One chain completed: a small shell stager was fetched, which pulled the td-agent implant from a
domain-fronted CDN.

**Campaign 2 (`dadian2026`, from 2026-11-26):** a new loader was captured on the sensor on 2026-11-26 and a
fuller one on 2026-11-28, both recognised as td-agent by the path segment; the new x86-64 implant was retrieved from the campaign's live infrastructure for
comparison against the first build. Samples were only ever run inside an isolated lab; see
*Method and limits* for exactly what was run and what contact was made with the operator's servers.

---

## Delivery chain

A deliberately disposable, **two-tier** delivery architecture (sprayer → stager → tokenised binary pull),
consistent across campaigns 1 and 2:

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
- primary `http://149.104.111.71/srv/agent-linux` (x86-64) and `…/srv/agent-linux-{arm64,armv7,armv6,x86}` (raw IP, set via the
  build's `@@TDHOST@@` placeholder),
- fallback `https://123872.xyz/Q1fc8a9OCb7AsC6f/dl/50919e9a-9a60-4703-9059-6cb069788450?a=<arch>`
  (Cloudflare-fronted),
- R2 fallback `https://pub-9f713b44098e49fc88246a955a24dd58.r2.dev/agent-linux[-<arch>]`.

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
  **x86-64** build (confirmed in campaigns 1 and 2); the other four are offered by the same delivery URLs but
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
  by **Cloudflare** in the campaign I could check (the C2 `123872.xyz:443` presents a Let's Encrypt cert `CN=123872.xyz` and
  upgrades to WebSocket with `HTTP 101`). TLS record encryption, key schedule, and X25519 key agreement are
  the stock TLS stack.

- **An encryption layer exists inside TLS; how it is keyed is not determined.** The binary's error
  messages (`bad enc chunk`, `enc auth fail`), the `enc=<0|1>` switch on the WebSocket endpoint and its
  cryptographic libraries show that protocol frames can be encrypted and authenticated above TLS. *(code)*

  **Withdrawn.** Revision 2 of this report said the key for that layer is derived from the TLS session
  through the RFC 5705 exporter, and concluded that the protocol cannot be joined by a sensor even after TLS
  is terminated. I found no code path supporting that. It was inferred from the probe described below, and
  it could not work as described: a proxy that terminates TLS, as Cloudflare does, gives the implant and the
  real server two different TLS sessions, and the `tcp` and `udp` transports have no TLS session at all.

  **What the probe showed.** On 2026-11-28, after the access token was accepted, I sent the protocol's
  opening message with the encryption switch both off and on. Each time the server closed the connection
  without replying. I do not know why, and I draw no conclusion from it. *(probe)*

- **Handshake:** the opening exchange uses the ASCII markers `ENCSTART1` (client) and `ENCOK1` (server);
  the trailing `1` is part of the marker and matches the protocol name `td-enc-v1`. The opening message also
  carries a 32-byte random value. In the lab the implant wrapped its connection in TLS in every mode I tried, so I never saw these markers in
  cleartext.
  *(code)*
- **Framing:** 4-byte big-endian length prefix + payload; error states `bad frame len` / `bad enc chunk` /
  `enc auth fail` / `no complete frame yet`.
- **Opcodes are ASCII keyword tokens** (not opaque bytes): `HELLO`/`OK`, `EXEC`, `RESULT`, the shell family
  `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND`/`SHCLOSED`, `UDP`, the tunnel family `TUN`/`TUNOK`/`TUNPING`/`TUNPLAIN`,
  `RECONN`, `BYE`.
- **Transports:** four are selectable via `TD_TUNPROTO` — `tls`, `ws`, `tcp`, `udp`. In WebSocket mode the
  endpoints are `/<path-secret>/wsGate` and `/<path-secret>/wsTunnel`. A switch called `TUNPLAIN`
  (`TD_TUNPLAIN`) also exists. In the lab, setting it together with the `tcp` transport still produced a TLS
  handshake, so it appears to turn off the protocol's inner encryption, not the TLS wrapper. *(lab)*

- **The WebSocket gate is a token in the URL query.** It is carried in the **WebSocket-upgrade URL
  query string**: `GET /<path-secret>/wsGate?token=<token>&id=<botid>&enc=<0|1>`. An absent or wrong token is
  rejected with a WebSocket close code **1008 ("bad token")**; a correct token proceeds. **The kit default
  `ChangeMe_GateToken_9f3K` is accepted** on the live `dadian2026` C2 (nobody had overridden it). *(probe)*

- **Correlation IOC:** the URL **path segment is the same** across the delivery CDN and the C2 WebSocket endpoints, and **across campaigns and infrastructure** (`Q1fc8a9OCb7AsC6f` in both `0day-lib` and
  `dadian2026`). It links delivery to C2 within a deployment. It does not link deployments to one operator: it is compiled
  into every build seen, and whether it is a kit default or one party's choice is not known.

### Capabilities

td-agent is a general-purpose access/pivot platform. Its command surface (ASCII tokens routed by an ordered
dispatcher) includes:

| Commands | What they do | Basis |
| :--- | :--- | :--- |
| `EXEC`, `RESULT` | Run a command and return its output | Confirmed from code and strings |
| `SHSTART`/`SHSIZE`/`SHDATA`/`SHEND` | Interactive terminal session (`/bin/sh -i`), with window resizing | Confirmed |
| `UPLOAD` | Write a file to the victim (operator → victim) | Confirmed from error strings |
| `DOWNLOAD` | Read a file from the victim back to the operator | Confirmed from error strings |
| `DELETE`, `LIST` | Delete a file, list a directory | Confirmed from error strings |
| `LISTEN`, `UNLISTEN` | Start and stop a listener on the victim (see node mode) | Confirmed from strings |
| `HTTPD`, `UNHTTPD` | Start and stop a plain-HTTP server on the victim (web root `.td-www`) | Confirmed from strings |
| `TUN`, `UDP` | Tunnel and relay TCP and UDP traffic through the host | Confirmed |
| `DUP` | Relaunch a fresh instance carrying an identity salt | Confirmed from strings |
| `HELLO`, `RECONN`, `BYE` | Register, reconnect and disconnect | Confirmed |

The handlers were confirmed from the binary's strings, including its own Chinese status and error messages.
Note **`DOWNLOAD`**: the implant can read files off the victim and send them to the operator, so it is a
data-theft tool as well as an access one. An earlier revision missed this and said no such command existed.

**The victim can be turned into a relay node.** The implant has a node mode in which it listens on a port
and multiplexes three things across that one port — a TLS control channel, plain-HTTP payload delivery, and
tunnelled traffic — forwarding to an upstream panel. Its own log strings describe it: "node listener
started: 0.0.0.0:", "single-port multiplexing: control TLS / payload HTTP / tunnel demux; upstream", and
"download payload failed (upstream must be able to reach the panel)". So a compromised host can sit between
other bots and the operator's panel: a mesh/relay design, not a plain one-to-one RAT. An env var `TD_VIA`
appears to set the upstream address. I did not run this in the lab; it is read from the code. *(code)*

### Analysis-environment check (read from code, not observed)

At startup the implant builds a list of indicator substrings — **`sandbox`, `malware`, `cuckoo`, `virus`,
`sample`, `analys`** — and compares something against them.

- **What the code suggests.** On a match the implant does not exit. It counts, waits and loops, holding
  back its working stage; with no match it carries on. *(code)*
- **What I saw.** Nothing that confirms it. No lab run got further than trying to connect, so the effect
  of the check has never been observed. A lab comparison between a clean machine name and one seeded with
  the indicator words (hostname, user name and file path) showed identical connection attempts, which tells
  me only that the implant tries to reach its server before the check matters. *(lab)*
- **What is compared against the words is not known.** A lab comparison shows it is not simply the
  hostname, user name or binary path. In a 10-minute run the implant proceeded normally, so no indicator
  matched in that environment, and the stall itself was never seen. *(lab)*
- **Withdrawn.** Earlier revisions said the check is container- or cgroup-based, because cgroup file paths
  sit near this code. The Rust async runtime reads those same paths to count available CPUs, so their
  presence is not evidence of container detection.
- **No debugger check.** The implant ran normally under a system-call tracer in the lab. *(lab)*

### Persistence

- **Observed: the stager's cron job.** The campaign-1 stager installed a cron entry that runs every three
  minutes, checks whether any process with a `--bypass` argument is running, and restarts the dropped
  binary with `--bypass` if not. It replaces the user's whole crontab instead of adding to it, so existing
  entries are lost, which is itself a sign of compromise. *(sensor)*
- **Not observed: the implant's own watchdog.** The binary contains strings that point to a watchdog of
  its own (`watchdog`, `crontab`, `@reboot`, `/proc/`, `cmdline`, `--bypass`). I never saw it install
  anything: a 10-minute run with no server to register against created only the run lock
  (`/tmp/.td-agent.lock`) and the cached bot ID (`/tmp/.dsync_rs.cache`) — no cron entry, no systemd unit,
  no autostart, no new process. This fits the reading that persistence is written only after a successful
  handshake. (An earlier note that cron files appeared in a lab run was wrong: those files were left by a
  different sample already present in the VM snapshot, not by td-agent.) *(lab)*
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
  Combined with the `TD_PROJ` campaign field — now observed on my sensors carrying three values (`0day-lib`, `dadian2026`, `dk812`) — this is a builder/framework, not a one-off tool.

---

## Independent corroboration

On 2026-11-20, three days before I first published, **Huntback** published
[a report](https://huntback.io/blog/dadian1000-mass-exploitation-quota-honeypot-filter) that documents the same implant from a very
different vantage point: an **exposed operator working directory** (`130.94.37.220`) that laid the whole
operation bare. I did not know of it when I published, and earlier revisions of this report wrongly said
it came after mine. Their findings corroborate the core of this writeup — the Rust implant, the `--bypass` launch
flag, the Chinese operator strings, `cdn.876553.xyz` compiled in, and the reusable-kit / path-secret model —
and extend it well past what a single honeypot sensor can see.

This is **genuinely independent**, not the same telemetry seen twice: my sensors never observed
`130.94.37.220` or the second operator's `147.182.248.124` at all (my capture came from a separate web-RCE
sprayer, `202.160.70.69`). The following are Huntback's findings, not mine:

- **The "factory."** ~85 exploit kits and **443,706 queued targets**, fed by 65 Shodan and 12 FOFA queries,
  mostly abusing **no-authentication management interfaces** — Node-RED, go2rtc, Flowise, Langflow, Ray,
  Jupyter, ttyd, the Docker API on 2375, Hadoop YARN, Apache Doris — plus a set tracking fresh edge-product
  CVEs as they publish. A tracked "hit" is not a live host: of thousands of hits, a much smaller number
  fetched a stager and fewer still registered.
- **More campaign tags.** `TD_PROJ` values `dadian1000` and `quanliang2026` — alongside the `0day-lib` and
  `dadian2026` seen in my own telemetry. With `dk812`, **five** known campaign tags across the two reports, reinforcing the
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
- **Additional host artifacts to hunt** (reported by Huntback; *not all present in the sample I analyzed*,
  so treat as variant/stager-dependent): `/var/tmp/.td-agent`, `/var/tmp/.tda`, `/var/tmp/.sx`,
  `/tmp/.cache_*`.

**A Windows campaign (added in revision 6).** Two vendor reports published in December describe a Windows
build of what they call TdAgent, delivered after exploitation of CVE-2026-142748:
[Arctic Wolf Labs](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/)
(2026-12-09, updated 2026-12-11) and
[HarfangLab](https://harfanglab.io/insidethelab/nemesiis-widespread-exploitation-within-24-hours-of-disclosure/)
(2026-12-11). What I take from them, and how it connects to my own records, is in the 2026-12-14 update.
I read them from the published pages. In revision 9 I also read the Windows build itself. [Blackpoint Cyber](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/) reports the same Windows build from its own cases.
In revision 8 I read Arctic Wolf's page in full, including its indicator tables.

**Reference:** [Huntback's report](https://huntback.io/blog/dadian1000-mass-exploitation-quota-honeypot-filter) (2026-11-20). Until revision 8 I had read only
[DFIR_Radar's summary](https://x.com/DFIR_Radar/status/2123748862976549277) of it. I read the report itself
on 2026-12-14 and checked each item above against it. I have not verified its figures independently.

---

## Detection

Because td-agent rides stock TLS (usually behind Cloudflare), payload-inspection signatures only fire against
its **cleartext loader/telemetry HTTP** and the **static binary**. The most durable detection is
host- and binary-based, plus two things visible in the TLS handshake itself (below).

### TLS handshake *(lab)*

A lab capture of the implant's own TLS handshakes closed the gap earlier revisions left open:

- **SNI `td-gate.local`.** Every control connection I captured sent this server name, across both builds and
  every transport mode, including the so-called plaintext tunnel mode. A client sending a `.local` name to a
  public address is itself odd. This is the strongest transport-agnostic network indicator after the campaign
  domains. The string `td-tun.local` is also in the binary, for tunnel connections, but I did not see it on
  the wire.
- **It is the control channel's name, not the implant's only one.** In one run, after the control
  handshake failed, the campaign-2 implant opened a second TLS connection that named the campaign's storage
  bucket instead. That looks like its download fallback, though I did not confirm the purpose. So blocking
  `td-gate.local` catches the control channel, while downloads use the campaign's real host names.
- **JA4 `t13d101000_61a7ad8aa9b6_09394ecdfecc`**, identical across both campaign builds and every connection,
  including that second one. The JA4 is therefore the signal common to everything the implant sends.
- **JA3 is useless here.** The implant's TLS library randomises the order of its handshake extensions per
  connection, so its JA3 hash changes every time (confirmed across 25+ connections). Use JA4, which sorts the
  extensions and stays stable, not JA3.
- A sanitized capture of three ClientHellos is published at
  [`detection/td_agent_clienthello.pcap`](detection/td_agent_clienthello.pcap) (lab addresses only, MACs and
  timestamps zeroed) for independent verification. Two frames name `td-gate.local`; the third is the
  bucket connection described above, with the same JA4. The file holds bare handshake frames without the TCP
  setup, so use it to check the JA4 with a tool such as tshark; Suricata will not raise alerts from it,
  because it needs a complete TCP connection before it parses TLS.

Note: in the captured deployment the whole protocol runs inside TLS even when the transport is set to "tcp"
or the application-layer encryption is turned off, so the `TUNPLAIN` switch controls the inner encryption,
not the TLS wrapper. Rules that match inside the protocol need TLS inspection.

### YARA

Rules are in [`detection/td-agent.yar`](detection/td-agent.yar).

| Rule | What it matches | Status |
| :--- | :--- | :--- |
| `td_agent_rust_rat` | The implant, as a Linux ELF or a Windows PE, by protocol markers, kit defaults, configuration names and on-host file names | Compiles cleanly; matches all four builds I hold (three Linux x86-64, one Windows) and not the stager or loader scripts. Two builds match on 10 of the 11 strings: the Windows build uses a mutex in place of the lock file, and the campaign-2 build lacks `TD_WSGATE` |
| `td_agent_path_secret` | The URL path segment, in any file | Hunt rule. Matches all four implant builds, the stager and the loader, and also any log or document containing the string |

Until revision 9 the first rule covered Linux builds only. It now accepts Windows PE files as well. It
does not cover the PHP version or the stagers that third-party reporting mentions, which I have not seen.

False-positive testing: no hits on 1,499 Linux programs from one distribution, its library directory, five
builds of an unrelated Rust malware family, and 8,032 Windows-format files. That last set is a weak test:
it was .NET assemblies and installer stubs and held no native Rust programs, which are the files most
likely to resemble this one.

### Suricata

Rules are in [`detection/td-enc-v1.rules`](detection/td-enc-v1.rules).

| SID | What it matches |
| :--- | :--- |
| 4200013 | A TLS connection with server name `td-gate.local` (the implant's control channel) |
| 4200008, 4200009 | DNS lookups for the two campaign domains |
| 4200010, 4200011, 4200012 | TLS connections naming the two campaign domains or the R2 fallback bucket |
| 4200007 | The cleartext raw-IP implant download (`/srv/agent-linux…`) |
| 4200005 | The loader's cleartext telemetry beacon |
| 4200004 | A WebSocket upgrade carrying the kit's default gate token (visible only without TLS, or with TLS inspection) |
| 4200006 | An implant download carrying the path-secret (same visibility limit) |
| 4200001, 4200002 | Hunt rules for the protocol's opening markers, `ENCSTART1` and `ENCOK1` (tightened in rule revision 5 from the shorter `ENCSTART`/`ENCOK`; bare `ENCOK` is a different, mid-session opcode) |
| 4200014, 4200015 | The `dk812` R2 bucket, as a TLS server name and as an HTTP host (the second needs TLS inspection) |
| 4200016 | HTTP requests to the `dk812` stage host `149.104.111.81` |
| 4200017, 4200018 | TLS connections to the campaign-3 server `38.76.169.180` on ports 50030 and 50031 |

Revision 3 corrected the order of the buffer keyword in the three older HTTP rules, which previously loaded
with a warning each, and added the DNS, TLS and raw-IP rules. The earlier claim that the path-secret rule
fires on the delivery legs was wrong: those downloads were HTTPS.

All 17 rules load in Suricata 7.0.3 with no errors or warnings. The five added in rule revision 5
(4200014 to 4200018) are written from indicators and have not been seen to fire. Seen to fire in the lab:

- **4200013** (the `td-gate.local` server name) on all 25 control connections in a 10-minute implant run.
- **4200008**, **4200010** and **4200012** (the campaign-2 domain lookup, its TLS server name, and the storage
  bucket's server name) when the campaign-2 loader was run against a simulated internet.

That loader run also exposed a gap, now fixed: sid 4200007 required a hyphen after `agent-linux`, but the
x86-64 build is fetched as plain `/srv/agent-linux` with no architecture suffix, so the rule missed the most
common server architecture. The corrected rule fires on the same capture. The remaining rules have not been
seen to fire: the campaign-1 domain rules (that infrastructure is dead), the telemetry beacon (the loader
exits before sending it when its download fails), and the rules that need TLS inspection.

> **Note on the handshake rules (4200001/4200002):** the `ENCSTART1`/`ENCOK1` markers were never visible on
> the wire in the lab: the implant used TLS in every mode I tried, including `tcp` with `TUNPLAIN` set. These
> two rules can therefore fire only behind TLS inspection, or against a deployment that runs without TLS, if
> one exists. Treat them as hunt rules, and rely on the handshake, host, binary and cleartext-HTTP (loader
> and telemetry) signatures first.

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
  domain, sending the server name `td-gate.local` (JA4 above).
- **The implant tries to reach its server before any analysis check matters**, so network monitoring sees
  it even in a sandbox. That much was observed in the lab.
- **Do not alert on the name alone.** A `td-agent` service, `/etc/td-agent` and `/var/log/td-agent` belong
  to the legitimate Fluentd package. The implant is a hidden dotfile, `.td-agent`, in a temporary or home
  directory.

---

## Indicators of compromise

### Detection at the time I looked (VirusTotal)

| Sample | Detections | Date of reading |
| :--- | :--- | :--- |
| Campaign-1 implant `babd6404…` | 2 of 74 | 2026-11-17 |
| Campaign-1 stager `49fad589…` | 10 of 74 | 2026-11-17 |
| Campaign-2 implant `d417b32f…` | 17 of 72 | 2026-11-28 |
| Campaign-2 loader `df92029c…` | 2 of 72 | 2026-11-28 |

VirusTotal first received the campaign-1 implant on 2026-11-07, eight days before my capture. One of the
two engines flagging it on 2026-11-17 used the label `Backdoor.Linux.TdTunnel`. All four samples are on
MalwareBazaar.

### Campaign 2 — `dadian2026` (domain suspended 2026-12-04; other hosts last seen up 2026-12-10)

| Type | Value |
| :--- | :--- |
| Implant SHA-256 (x86-64) | `d417b32fa0969341f3896d58b986034a23d87ddac078f3fe486817a0b695565b` |
| Loader SHA-256 | `df92029c29d2b5a3c56e8379deabfaaaabb578f49ff18d5435d893c20a5a7352` |
| Reached my sensor | Docker API container-create request from `211.167.49.80`, 2026-11-28 16:07 UTC |
| Earlier wave | Docker API request from `211.167.32.172`, 2026-11-26, fetching a two-tier loader from `123872.xyz` (R2 bucket, then the delivery URL below) |
| Earlier-wave loader URL | `https://123872.xyz/Q1fc8a9OCb7AsC6f/dl/dbee0f0c-61d0-429d-97fc-93fb1c2b8970` (also listed on URLhaus by another reporter) |
| Earlier-wave loader SHA-256 | `fa2e2b3da9694d3b1c2656b4a37ce5de50a187e0c94773fabf40eec54f0a7011` |
| Loader URL | `http://149.104.111.71/stg6.sh` |
| Control C2 | `123872.xyz:443` (TLS 1.3, Cloudflare-fronted; WS `/Q1fc8a9OCb7AsC6f/wsGate`) |
| Primary CDN (raw IP) | `http://149.104.111.71/srv/agent-linux` (x86-64) and `…/srv/agent-linux-{arm64,armv7,armv6,x86}` |
| Telemetry beacon | `http://149.104.111.71/d2?h=<hostname>&m=<arch>&s=c2_<httpcode>` |
| Delivery URL (.xyz) | `https://123872.xyz/Q1fc8a9OCb7AsC6f/dl/50919e9a-9a60-4703-9059-6cb069788450?a=<arch>` (the loader omits `?a=` on x86-64) |
| R2 fallback | `https://pub-9f713b44098e49fc88246a955a24dd58.r2.dev/agent-linux[-<arch>]` |
| Gate (URL query) | `?token=ChangeMe_GateToken_9f3K&id=<botid>&enc=<0\|1>` |
| Campaign ID | `TD_PROJ=dadian2026` |
| Build options found only in this build | bootstrap URL `https://pub-9f713b44098e49fc88246a955a24dd58.r2.dev/bootstrap.txt`; mining-pool relay to `gulf.moneroocean.stream:443` through a local listener on `127.0.0.1:18445` |

### `dk812` — Docker deployment (attempts continuing on 2026-12-13)

| Type | Value |
| :--- | :--- |
| Source and stage host | `149.104.111.81` (Docker API requests from 2026-12-11; also named in the Arctic Wolf and HarfangLab reports) |
| Loader | `https://pub-9156483da38d45109355f96a7ae12cc1.r2.dev/sh-v1.txt`, piped to `sh` |
| Loader SHA-256 | `2f96b26c5f516412c5ce7793747ed0ac258d66aa76ac9f6bed44cb99fe32eece` |
| Implant URLs | `https://pub-9156483da38d45109355f96a7ae12cc1.r2.dev/agent-linux[-<arch>]`, fallback `agent-linux-stable` (Cloudflare now serves a warning page) |
| Campaign ID | `TD_PROJ=dk812`, set on the command line |

### Campaign 3 — raw-address server (state unknown)

| Type | Value |
| :--- | :--- |
| Control server | `38.76.169.180:50030` (not contacted) |
| Tunnel port | `38.76.169.180:50031` |
| Implant | x86-64, 1,632,016 bytes; hash not published for now |
| Delivery | bare HTTP from third-party hosts on high ports; addresses withheld |
| Campaign ID | unknown |

### Windows build (read statically; not seen on my sensors)

| Type | Value |
| :--- | :--- |
| SHA-256 | `241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f` (as published by Arctic Wolf and HarfangLab) |
| Control server | `888317.xyz:443`; tunnel port 50031 |
| Bootstrap URL | `https://td-pool-01.f1push-eino.workers.dev/pool` |
| Pool relay | `gulf.moneroocean.stream:443` through a local listener on `127.0.0.1:18445` |
| Host artifacts | mutex `Global\TdAgentSingleInstance`; scheduled task `WinNetCacheSvc`; a `Run` key under HKCU |
| Build stamp | `2026.12.10-bootpool-v7-memrun` |

### Campaign 1 — `0day-lib` (infrastructure dead since 2026-11-23)

| Type | Value |
| :--- | :--- |
| Implant SHA-256 | `babd64048ff87611dfa55af74a882d62e4d6eb42e51fc0de495b74226bc90845` |
| Stager SHA-256 | `49fad589b95e8ed3f9c2816691ceb2906a4fb91ebbd51584ce5ecc124f4c9abc` |
| Reached my sensors | Apache path-traversal requests (CVE-2021-41773 family) from `202.160.70.69` (SparkTech LTD, AS215595, TW), 2026-11-15 07:33–10:58 UTC |
| Stager host | `188.165.53.219:8080` (OVH SAS, AS16276, FR) — `/stager_lib.sh` (dead) |
| Delivery CDN and control C2 | `cdn.876553.xyz`, port 443 (NXDOMAIN since 2026-11-23) |
| Delivery URL | `https://cdn.876553.xyz/Q1fc8a9OCb7AsC6f/dl/7e86f0a7-1f6f-4568-ace9-5569b17bb75d?a=<arch>` |
| Campaign ID | `TD_PROJ=0day-lib` |

### Cross-campaign (durable)

| Type | Value |
| :--- | :--- |
| Path segment (delivery + C2 WS; compiled into every build seen; kit default or one operator's choice unknown) | `Q1fc8a9OCb7AsC6f` |
| Gate token (kit default) | `ChangeMe_GateToken_9f3K` |
| Builder placeholder | `@@TDHOST@@` |
| Tunnel port | 50031 in all four builds I hold |
| Build path | `/Users/hackma/.cargo/registry/` in all four builds I hold (the account name was first published by Huntback, and also by Blackpoint Cyber) |
| Host artifacts | `/tmp/.td-agent.lock`, `/tmp/.td-singleton`, `/tmp/.dsync_rs.cache`, `.td-www`, `ag_dbg.log` |
| Protocol markers | `td-enc-v1`, `ENCSTART1`, `ENCOK1` |
| Build | `rustc 1.97.1`; `rustls-0.23.44` + `oxitls-rustcrypto-provider`; `chacha20poly1305` + `curve25519` |

---

## Method and limits

Earlier revisions described this work as "static analysis only". That was not accurate. This is what was
done:

- **Sensor capture.** Campaigns 1 and 2 and the `dk812` requests were recorded by my honeypot sensors, which also fetched the files the
  attackers pointed them at.
- **Static analysis.** Strings, disassembly and decompilation of the x86-64 builds from campaigns 1 and 2. The raw-address build was compared by strings,
  library versions and rule matching only, and the campaign-2 build's configuration was re-read the same
  way on 2026-12-14. The
  other four architectures were offered by the same delivery URLs and were not analysed.
- **Lab run (2026-11-23).** The campaign-1 implant was run for about 20 seconds in an isolated virtual
  machine whose only network was a simulated internet. It never reached a real server. The simulator
  completed TLS but cannot speak the implant's protocol, so the implant only retried its connection.
- **Further lab runs (2026-12-05).** Both builds were run in the same kind of isolated VM (Ubuntu 24.04)
  against the simulated internet, with a packet capture running: to record the TLS handshake, to watch a
  10-minute run for persistence, and to test the "plaintext" switch against a plain TCP listener. Nothing
  left the lab.
- **Liveness checks (2026-11-23).** From a disposable host I checked whether the campaign-1 domain and
  stager still answered. They did not.
- **Contact with the live campaign-2 server (2026-11-28).** From a disposable host I downloaded the new
  build from the campaign's delivery addresses, connected to its control endpoint, tested whether the kit's
  default access token was accepted, and sent the protocol's opening message. The server closed the
  connection at that point and I went no further.
- **Campaign 3 (2026-12-14).** This build was identified from public scan data, not from a sensor. From a
  VPN address I requested the file from four of the hosts serving it: two refused the connection and two
  returned it, with identical contents. I made no other request to them and did not contact
  `38.76.169.180` myself; I asked Shodan to rescan it.
- **`dk812` (2026-12-11 to 2026-12-14).** My sensor's fetcher retrieved the loader script once. I later
  requested the implant URL once and received Cloudflare's warning page.
- **Windows build (2026-12-14).** Downloaded from MalwareBazaar by the hash Arctic Wolf published, with no
  contact with any operator host. Read statically: strings, configuration values, library versions and a
  capability scanner. It was not run.
- **Vendor reports (2026-12-14).** Read from the published pages: Huntback, Arctic Wolf, HarfangLab and
  Blackpoint Cyber.

Limits a reader should keep in mind:

- Statements about what the implant does after it registers with a server come from the code, not from
  observation. No run ever completed the protocol handshake.
- The TLS fingerprint was captured on one lab OS (Ubuntu 24.04). The implant is statically linked, so it
  should not vary by host, but I have only tested the x86-64 builds.
- The longest lab run was 10 minutes, with no server for the implant to register against.
- I last checked campaign 1 and 2 infrastructure myself on 2026-11-28. Later statements about campaign 2
  come from registry data and public scans, read on 2026-12-14.
- For campaign 3, the tag and the server's state are unknown, and I do not know whether the hosts serving
  the file run the implant or only hold a copy.
- I do not hold the `dk812` implant. The Windows build was read statically and never run, so what its
  commands do is taken from names and messages in the file and from the vendors' reports.
- The third-party findings under *Independent corroboration* are cited from the published reports. I hold
  no archived copies and have not verified their figures.

---

## Status

td-agent is a **reusable kit**. Campaign 1 (`0day-lib`) infrastructure is dead; campaign 2 (`dadian2026`) was live on 2026-11-28 and its domain has since been suspended by the registry; the `dk812` Docker deployment was still sending requests on
2026-12-13, though its payload bucket is now blocked; campaign 3's server has not been checked. The host-,
binary-, and protocol-level fingerprints (the compiled-in path segment, the `@@TDHOST@@` placeholder, the
`ChangeMe_GateToken_9f3K` default and the `td-enc-v1` markers) identify the kit, not an operator, and are
expected to recur under further campaign names and fresh infrastructure.

## Revision history

- **Revision 9 (2026-12-14).** I obtained and read the Windows build, so two statements in revision 8 ("I
  have not analysed the Windows build", "I hold no copy") are replaced by what the file shows: the same kit
  and the same builder account, cross-compiled on a Mac; the pool relay confirmed, and the in-memory
  execution command found in the Windows build only. The main YARA rule now accepts Windows PE files and
  matches all four builds. Added Windows indicators. The social card no longer says "two campaigns".
  Corrected: the revision 8 rule header said all three Linux builds match all 11 strings; the campaign-2
  build matches 10 of 11.
- **Revision 8 (2026-12-14).** Changes after an outside review, which found that revision 6's correction
  had not been carried through.
  - *Corrected:* the 2026-11-28 update and the protocol section still said the path segment links the two
    campaigns; both are rewritten. "Both campaigns" in the rule table is now three builds. Campaign 2's
    date is 2026-11-26 wherever it is given as a first sighting. Revisions 6 and 7 said I could not confirm
    the Windows build's token and path segment; I had not read the vendor's indicator tables, and they list both.
  - *Corrected:* the two Linux builds were said to differ only in tag and infrastructure. The campaign-2
    build also carries a bootstrap URL, a relay slot and a mining-pool relay configuration, which the
    Windows build shares. "Not a miner payload" in the summary is reworded to match.
  - *Widened:* the builder path, the tunnel port, the compiler commit and the library versions are now
    confirmed in all three builds.
  - *Rules:* the YARA hunt rule's description no longer says the path segment survives an infrastructure
    rotation or links campaigns. Suricata rule file revision 5: the two handshake hunt rules now match
    `ENCSTART1`/`ENCOK1`, and five rules were added for the `dk812` bucket and host and the campaign-3
    server (17 rules in all).
  - *Added:* the builder account name in the build paths, which two vendors had already published; the
    2026-11-26 loader URL, which is listed on URLhaus.
  - *Changed:* Huntback's report is now cited from the original, which I read and checked against. A table
    lists every deployment and says which reached my sensors. Campaign 2's status is given as of the last
    check. The reason for withholding one hash is stated. The source network is named.
- **Revision 7 (2026-12-14).** Added the SHA-256 hashes of the two loader scripts described in revision 6.
- **Revision 6 (2026-12-14).**
  - *Corrected:* the gate token and the path segment were offered as what ties the campaigns together.
    The token is a kit default and the path segment may be one; neither identifies an operator. Campaign 2
    first reached my sensors on 2026-11-26, not 2026-11-28.
  - *Added:* how campaign 2's delivery chain grew over its first two days; a live Docker deployment tagged
    `dk812`; two vendor reports of a Windows campaign that shares hosts with campaign 2; a third build with
    a raw-address server, found in public scan data; new indicators; the contacts made for this revision.
- **Revision 5 (2026-12-07).** Corrected the order of events: the Huntback report, summarised by DFIR_Radar
  on 2026-11-20, came three days before my first publication, not after it as earlier revisions said. The
  third-party findings are now credited to Huntback.
- **Revision 4 (2026-12-05).** Lab results.
  - *Added:* the implant's TLS handshake indicators (server name `td-gate.local`, a stable JA4, and why JA3
    does not work) with a published capture and a new Suricata rule; the full command set, including
    `DOWNLOAD` (file theft) and `UNLISTEN`, which revision 3 missed; the relay-node mode.
  - *Corrected:* revision 3 said no command sends files from the victim to the operator. One does. The
    "plaintext" switch does not remove TLS. Several commands marked "name only" are now confirmed from the
    binary's own strings.
  - *Confirmed:* a 10-minute run installed no persistence without a server to register against; the new
    server-name rule fired on every control connection in that run.
  - *Count fixed:* the rule file held 11 rules at revision 3, not 12 as stated then. It holds 12 now.
  - *Rule fixed:* sid 4200007 missed the x86-64 download, whose file name has no architecture suffix. The
    matching indicator was wrong in the same way and is corrected.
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
    infrastructure; the campaign-1 C2; how each campaign reached my sensors.
- **Revision 2 (2026-11-28).** Added the `dadian2026` campaign. Corrected the WebSocket gate: the token is
  in the URL query, not a header, and the Suricata rule for it was replaced.
- **Revision 1 (2026-11-23).** Initial publication.

---

*All four samples are on MalwareBazaar. This document characterises td-agent and its protocol for defenders;
it contains no exploit or offensive tooling.*
