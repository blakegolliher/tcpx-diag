# tcpx — per-connection TCP transport inspector

**Design document — v1**
**Target:** a small CLI that surfaces per-flow `tcp_info` for NFS / S3 connections so a human can attribute latency or throughput problems to the client send path, the receive path, or the network — without the tool rendering any judgment.

---

## 1. Purpose & scope

`ss -tmi` already exposes everything the kernel knows per socket, but it (a) rounds RTT to milliseconds on display, throwing away signal on low-latency NFS, (b) prints monotonic counters as raw cumulative values, which are meaningless without diffing, and (c) is painful to parse with grep/awk/sed across nconnect fan-out.

`tcpx` talks to the kernel's `sock_diag`/`inet_diag` netlink interface directly, decodes the full `struct tcp_info` (plus socket memory and congestion-control info), keeps per-flow state between samples, and prints a clean per-connection view in which **counters are shown as per-interval deltas/rates and gauges are shown as snapshots**.

The tool's job is to *display* the numbers legibly. It does **not** decide what is good or bad.

### In scope (v1)
- Established TCP (IPv4 + IPv6) sockets, filtered by remote port / protocol preset / hostname.
- Full `tcp_info` decode with microsecond RTT.
- Counter/gauge state-diff across poll intervals.
- One-shot, watch (refresh), and JSON output modes.

### Out of scope (v1)
- eBPF event capture (see §14 — deliberately deferred).
- Any heuristic, threshold, color-coded warning, or "this is the bottleneck" verdict. **Non-goal by design.**
- UDP, QUIC, listening sockets.
- RPC- or request-level correlation (that lives in nfs-top / s3slower; `tcpx` stays strictly L4).

---

## 2. Design principles

1. **No interpretation.** No thresholds, no "SATURATED" labels, no red/green judgment. Neutral formatting only (alignment, units, optional dim styling for zero values). The operator reads the numbers and decides. This is to avoid chasing red herrings — normal data must look obviously normal, and the tool must never bias that read.
2. **Counters become rates; gauges stay gauges.** A raw cumulative counter on screen is a bug. Every monotonic field is diffed against the previous sample for the same socket and divided by the measured wall interval. Every snapshot field is shown as-is.
3. **Microsecond fidelity.** RTT, min_rtt, rttvar, rcv_rtt are µs from the kernel; never round.
4. **Kernel-version robust.** `struct tcp_info` is append-only and grows every few releases. Decode by copying `min(attr_len, sizeof(our struct))` bytes into a zeroed `#[repr(C)]` struct, so an older kernel simply leaves trailing fields zero and a newer kernel's extra bytes are ignored. No library's fixed struct definition is trusted to be current.
5. **Identity is the socket inode**, not the 4-tuple, so a close+reopen that reuses a tuple within a poll interval can't smear two connections together.

---

## 3. Language & dependencies

**Rust.** Keeps the tool in the same toolchain and CI (cargo-deny, CodeQL, Semgrep, CodeRabbit) as nfs-top / s3slower / nfs-walker / vamoose, and the µs precision + length-guarded decode are trivial to express safely.

Deliberately **not** using a high-level netlink crate for the diag layer — `netlink-packet-sock-diag` and friends pin a `tcp_info` definition that lags the kernel, which is exactly the truncation failure we're avoiding. Instead, hand-roll a ~200-line netlink layer on top of `libc`.

| Crate | Purpose | License | Attribution obligation |
|---|---|---|---|
| `libc` | raw `AF_NETLINK` socket, constants, `sockaddr` | MIT/Apache-2.0 | preserve copyright notice (MIT) / LICENSE+NOTICE (Apache) |
| `clap` v4 | arg parsing (matches vamoose) | MIT/Apache-2.0 | same |
| `serde` + `serde_json` | `--json` output | MIT/Apache-2.0 | same |
| `anyhow` | error plumbing | MIT/Apache-2.0 | same |

All permissive; if vendored, preserve the copyright notices. No copyleft in the dependency set, so no source-disclosure obligation on `tcpx` itself.

> Go is viable (`vishvananda/netlink` has `SocketDiagTCPInfo`), but its `TCPInfo` struct has the same staleness problem and it pulls the work out of the existing Rust CI. Recommend Rust.

---

## 4. Architecture

```
                 ┌─────────────────────────────────────────────┐
   poll timer ──▶│ 1. netlink dump request (inet_diag_req_v2)   │
                 │    states=ESTABLISHED, proto=TCP, ext=...    │
                 └───────────────────┬─────────────────────────┘
                                     ▼
                 ┌─────────────────────────────────────────────┐
                 │ 2. read NLMSG stream, walk rtattrs           │
                 │    INET_DIAG_INFO   → TcpInfo (repr(C) copy) │
                 │    INET_DIAG_SKMEMINFO → SkMem               │
                 │    INET_DIAG_BBRINFO   → Bbr (optional)      │
                 │    base msg → 4-tuple, inode, state          │
                 └───────────────────┬─────────────────────────┘
                                     ▼
                 ┌─────────────────────────────────────────────┐
                 │ 3. filter: proto/port/host match            │
                 └───────────────────┬─────────────────────────┘
                                     ▼
                 ┌─────────────────────────────────────────────┐
                 │ 4. state store: HashMap<inode, Sample(prev)> │
                 │    diff counters, snapshot gauges,           │
                 │    compute derived (rates, %s, ratios)       │
                 └───────────────────┬─────────────────────────┘
                                     ▼
                 ┌─────────────────────────────────────────────┐
                 │ 5. render: compact table | detail | json    │
                 └─────────────────────────────────────────────┘
```

---

## 5. Data acquisition (sock_diag / inet_diag)

Open `socket(AF_NETLINK, SOCK_RAW, NETLINK_SOCK_DIAG)`. Send a dump request whose payload is `inet_diag_req_v2`:

```rust
#[repr(C)]
struct InetDiagReqV2 {
    sdiag_family:   u8,   // AF_INET | AF_INET6  (send one request each)
    sdiag_protocol: u8,   // IPPROTO_TCP
    idiag_ext:      u8,   // bitmask of requested extensions (below)
    pad:            u8,
    idiag_states:   u32,  // 1 << TCP_ESTABLISHED
    id:             InetDiagSockId, // zeroed for a dump (wildcard)
}
```

Wrap it in an `nlmsghdr` with `nlmsg_type = SOCK_DIAG_BY_FAMILY`, `nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP`.

**Requested extensions (`idiag_ext` bits):**
- `INET_DIAG_INFO` — the `tcp_info` payload (the main event).
- `INET_DIAG_MEMINFO` / `INET_DIAG_SKMEMINFO` — socket buffer occupancy + drops.
- `INET_DIAG_VEGASINFO` and `INET_DIAG_BBRINFO` — present only under those CC algos; decode opportunistically.

Read the response as a stream of `nlmsghdr`-framed `inet_diag_msg` records until `NLMSG_DONE`. From the base `inet_diag_msg`:
- `idiag_family`, `id.idiag_src`/`idiag_dst` (16 bytes each, v4 in first 4), `id.idiag_sport`/`idiag_dport` (**network byte order — ntohs**), `idiag_inode`, `idiag_state`.

Then walk the trailing `rtattr` TLVs; for each, match `rta_type` and decode the value bytes.

**Filtering:** request all ESTABLISHED sockets and filter in userspace (§8). At hundreds–low-thousands of flows this is negligible; kernel bytecode filters are a §14 optimization only.

**Privileges:** reading your own process's sockets needs nothing. Reading all sockets system-wide (the normal case for diagnosing mounts owned by other users / kernel NFS client sockets) needs `CAP_NET_ADMIN`, i.e. run as root — same as `ss`. Document this; fail with a clear message on `EACCES`.

---

## 6. Data model — field catalog & classification

Decode `INET_DIAG_INFO` into this struct. **Field order must match `uapi/linux/tcp.h` exactly** (it is append-only). Copy `min(attr_len, size_of::<TcpInfo>())` bytes into a zeroed instance.

Two packed bytes need manual masking:
- `wscale`: low nibble = `snd_wscale`, high nibble = `rcv_wscale`.
- `flags`: bit0 = `delivery_rate_app_limited`, bits1–2 = `fastopen_client_fail`.

### Classification (this drives the diff in §7)

**C = counter (monotonic, diff it). G = gauge (snapshot). F = flag.**

| Field | C/G/F | Unit | Meaning / why it matters |
|---|---|---|---|
| `state`, `ca_state` | G | enum | CA: open / disorder / cwr / recovery / loss |
| `rtt` | G | µs | smoothed RTT |
| `rttvar` | G | µs | RTT variance |
| `min_rtt` | G | µs | best RTT seen — floor of the path |
| `rcv_rtt` | G | µs | receiver's RTT estimate (autotuner input) |
| `snd_cwnd` | G | segs | congestion window |
| `snd_ssthresh` | G | segs | slow-start threshold |
| `snd_wnd` | G | bytes | peer's advertised window |
| `rcv_space` | G | bytes | receive autotuner working set |
| `rcv_ssthresh` | G | bytes | advertised rwnd clamp |
| `snd_mss`, `rcv_mss`, `advmss` | G | bytes | segment sizes |
| `pacing_rate` | G | B/s | current pacing rate |
| `max_pacing_rate` | G | B/s | pacing cap |
| `delivery_rate` | G | B/s | **measured** delivered rate (rate-sampled) |
| `delivery_rate_app_limited` | F | bool | **measurement was app-limited → delivery_rate is a floor, not a ceiling** |
| `unacked`, `sacked`, `lost`, `retrans` | G | segs | current in-flight accounting |
| `notsent_bytes` | G | bytes | queued in socket but not yet sent |
| `reordering` | G | segs | reordering metric |
| `bytes_acked` | C | bytes | peer-ACKed bytes → **send goodput** |
| `bytes_received` | C | bytes | in-order bytes to userspace → **recv goodput** |
| `bytes_sent` | C | bytes | total sent incl. retx |
| `bytes_retrans` | C | bytes | bytes retransmitted |
| `segs_out`, `segs_in` | C | segs | total segments |
| `data_segs_in`, `data_segs_out` | C | segs | data-bearing segments (kernel struct order is in-then-out) |
| `total_retrans` | C | segs | cumulative retransmits |
| `delivered` | C | segs | cumulative delivered |
| `delivered_ce` | C | segs | delivered with CE (ECN) mark |
| `dsack_dups` | C | segs | DSACK duplicate detections |
| `reord_seen` | C | count | reordering events observed |
| `busy_time` | C | µs | time with data in flight |
| `rwnd_limited` | C | µs | **time send was blocked by peer's rwnd → receive-side limit** |
| `sndbuf_limited` | C | µs | **time send was blocked by local sndbuf → send-side limit** |

### Socket memory (`INET_DIAG_SKMEMINFO`, array of u32)

| Field | C/G | Meaning |
|---|---|---|
| `rmem_alloc` | G | rcv queue bytes in use |
| `rcvbuf` | G | rcv buffer size (SO_RCVBUF) |
| `wmem_alloc` | G | snd queue bytes in transit |
| `sndbuf` | G | snd buffer size (SO_SNDBUF) |
| `fwd_alloc`, `wmem_queued`, `optmem`, `backlog` | G | forward alloc / queued / option / backlog |
| `drops` | C | socket drops (diff it) |

### BBR (`INET_DIAG_BBRINFO`, optional) — all G
`bbr_bw` (B/s), `bbr_min_rtt` (µs), `bbr_pacing_gain`, `bbr_cwnd_gain`.

---

## 7. The counter/gauge state-diff engine  *(centerpiece)*

### 7.1 Types

```rust
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey { inode: u32 }          // socket inode = stable identity

struct FourTuple {
    saddr: IpAddr, sport: u16,
    daddr: IpAddr, dport: u16,
}

struct Sample {
    t:     Instant,                    // wall clock at capture (for interval)
    tuple: FourTuple,
    state: u8,                         // TCP state
    info:  TcpInfo,                    // raw kernel values, undiffed
    skmem: SkMem,
    bbr:   Option<Bbr>,
}

// Per-flow store carried across polls.
type Store = HashMap<FlowKey, Sample>;
```

### 7.2 Algorithm (per poll tick)

```
fn poll(prev: &mut Store, cfg: &Cfg) -> Vec<FlowReport> {
    let now: Store = dump_and_decode(cfg);     // §5 + §6, already filtered
    let mut out = Vec::new();

    for (key, cur) in &now {
        match prev.get(key) {
            None => {
                // First time we've seen this socket.
                // Gauges are valid immediately; counters have no baseline.
                out.push(FlowReport::first_seen(cur));
            }
            Some(old) => {
                let dt = cur.t.duration_since(old.t);   // measured, not nominal
                out.push(FlowReport::diff(old, cur, dt));
            }
        }
    }

    // Flows that vanished since last poll → emit one CLOSED line, then forget.
    for (key, old) in prev.iter() {
        if !now.contains_key(key) {
            out.push(FlowReport::closed(old));
        }
    }

    *prev = now;          // swap baseline
    out
}
```

### 7.3 Diffing rules

For each **counter** field `c`:
```
delta_c = cur.c.saturating_sub(old.c)
```
`saturating_sub` guards the rare case where `cur < old` (counter reset / inode reuse despite our keying); such a delta renders as `—` rather than a huge bogus number. The interval is **measured wall time** `dt`, never the nominal poll period — a late tick must not inflate rates.

Rates:
```
goodput_send_bps  = delta(bytes_acked)    * 8.0 / dt.as_secs_f64()
goodput_recv_bps  = delta(bytes_received) * 8.0 / dt.as_secs_f64()
```

The three cumulative-µs fields become **percent of the interval** — the single most useful derived view for attribution:
```
let ival_us = dt.as_micros() as f64;
busy_pct           = delta(busy_time)      as f64 / ival_us * 100.0
rwnd_limited_pct   = delta(rwnd_limited)   as f64 / ival_us * 100.0
sndbuf_limited_pct = delta(sndbuf_limited) as f64 / ival_us * 100.0
```
Interpretation is left to the reader, but the arithmetic relationship is worth printing the inputs for: roughly `busy ≈ productive + rwnd_limited + sndbuf_limited`. High `rwnd_limited_pct` points at the receive path; high `sndbuf_limited_pct` at the local send path / app feed; `delivery_rate_app_limited = true` says the sample never pushed the wire hard enough to measure its ceiling.

Retransmit intensity for the interval (guard divide-by-zero → `—`):
```
retrans_pct = if delta(data_segs_out) > 0 {
    delta(total_retrans) as f64 / delta(data_segs_out) as f64 * 100.0
} else { NaN }   // render as —
```

For each **gauge** field: copy `cur` value verbatim. Plus one derived ratio:
```
rtt_inflation = rtt as f64 / max(min_rtt, 1) as f64   // queueing tell; >1 = inflated
```

### 7.4 First-seen / closed rendering
- **first_seen:** all gauges populated; every counter-derived column renders `—` (no baseline). Mark the row (e.g. trailing `*new`).
- **closed:** last known tuple + `*closed`, no fresh numbers. Emit once, then drop from store.

### 7.5 FlowReport (what the renderers consume)

```rust
struct FlowReport {
    tuple: FourTuple,
    inode: u32,
    status: Status,           // Live | New | Closed
    interval: Option<Duration>,

    // gauges (snapshot)
    rtt_us: u32, min_rtt_us: u32, rttvar_us: u32, rcv_rtt_us: u32,
    rtt_inflation: f64,
    snd_cwnd: u32, snd_ssthresh: u32, snd_wnd: u32,
    rcv_space: u32, rcv_ssthresh: u32,
    snd_mss: u32, rcv_mss: u32,
    pacing_rate_bps: u64, delivery_rate_bps: u64, app_limited: bool,
    unacked: u32, sacked: u32, lost: u32, retrans_inflight: u32,
    ca_state: u8, notsent_bytes: u32,
    skmem: SkMemSnapshot, bbr: Option<Bbr>,

    // counter deltas + derived (None when status==New)
    d_bytes_acked: Option<u64>, d_bytes_received: Option<u64>,
    d_bytes_sent: Option<u64>,  d_bytes_retrans: Option<u64>,
    d_data_segs_out: Option<u32>, d_data_segs_in: Option<u32>,
    d_total_retrans: Option<u32>, d_delivered: Option<u32>,
    d_delivered_ce: Option<u32>,  d_dsack_dups: Option<u32>,
    d_sk_drops: Option<u32>,
    goodput_send_bps: Option<f64>, goodput_recv_bps: Option<f64>,
    busy_pct: Option<f64>, rwnd_limited_pct: Option<f64>, sndbuf_limited_pct: Option<f64>,
    retrans_pct: Option<f64>,
}
```

---

## 8. Targeting & filtering

A flow matches if **all** specified filters match. Matching happens in userspace after decode.

- `--proto <nfs|s3|http|https>` — preset → remote port set:
  - `nfs` → {2049}
  - `s3` → {443, 9000, 80}  (common VAST/MinIO endpoints; override with `--port`)
  - `http` → {80}, `https` → {443}
- `--port <p>[,p...]` — explicit remote (`dport`) ports. Overrides/extends preset.
- `--local-port <p>` — match `sport` instead (server-side vantage).
- `--host <name|ip>[,...]` — resolve each name via `getaddrinfo` to **all** A/AAAA records (NFS/S3 often sit behind multiple VIPs / round-robin); a flow matches if `daddr` ∈ resolved set. Bare IPs matched directly. IPv6 supported.
- `--inode <n>` — pin a single socket (handy once you've spotted the hot flow).

Default with no filter: all established TCP. (Noisy; presets exist for a reason.)

---

## 9. CLI surface

```
tcpx [FILTERS] [MODE] [OUTPUT]

FILTERS
  --proto <nfs|s3|http|https>
  --port <p[,p...]>            remote dport(s)
  --local-port <p[,p...]>      match sport (server vantage)
  --host <name|ip[,...]>
  --inode <n>

MODE
  --watch[=SECS]               sample every SECS (default 1.0); diffs each tick   [always on]
  --count <n>                  stop after n ticks (default: run until Ctrl-C)

OUTPUT
  --compact                    high-signal column subset (default)
  --detail                     full vertical key:value block per flow
  --json                       JSON lines; raw counters + deltas + derived
  --no-color                   disable neutral dim styling
  --sort <rtt|goodput|rwnd|sndbuf|retrans|inode>   display order only
```

The tool always runs in sampling mode — there is no single-shot mode, because one sample cannot diff counters and would print `—` for every rate, which reads like "throughput is zero." The first tick establishes the baseline (gauges valid immediately, counters shown `—`/`*new`); the first real rates appear on the second tick. A socket that first appears mid-run is likewise `*new` for one tick. This is the only honest behavior: no flow is ever shown a derived rate it lacks the data to compute.

---

## 10. Output (neutral — no verdicts)

### Compact (default)
One row per flow. Units in the header; values right-aligned; **zeros optionally dimmed for scanability, never colored as good/bad.** No threshold styling anywhere.

```
PEER                    RTT/min(ms)  infl  cwnd  deliv(Mb)  good→(Mb)  good←(Mb)  busy%  rwnd%  sndbuf%  retx%  notsent(KB)  app-lim  ca
10.4.8.21:2049 #4f2a    0.42/0.31    1.35  742   18.90      18.74      0.01       91.2   88.4   0.0      0.00   1284         no       open
10.4.8.21:2049 #4f31    0.39/0.30    1.30  760   19.10      18.98      0.00       90.8   86.1   0.0      0.00   1402         no       open
10.4.8.22:2049 #5a02    0.55/0.30    1.83  128   2.10       2.08       0.00       30.1   0.2    61.4     0.04   0            yes      open
```

Reading is the operator's job. (Above: top two flows show send-side blocked on peer rwnd; third shows local sndbuf limiting and an app-limited delivery sample. `tcpx` says none of that — it just prints the columns.)

### Detail (`--detail`)
Full vertical dump per flow: every §6 field, gauges as-is, counters as both raw cumulative and interval delta, all derived values, skmem block, BBR block if present. Nothing omitted, nothing judged.

### JSON (`--json`)
One object per flow per tick. Includes: `tuple`, `inode`, `status`, `interval_s`, `raw` (all cumulative counters + gauges as the kernel gave them), `delta` (per-counter), `derived` (rates, %s, ratios). Stable schema for piping into the same kind of offline analysis as the tshark pipelines / runbooks. `app_limited`, divide-by-zero, and first-seen render as `null`, not `0`.

---

## 11. Derived metric definitions (reference card for `--help`/man)

All neutral arithmetic. No thresholds.

| Output | Formula | Note |
|---|---|---|
| `good→` | `Δbytes_acked·8 / interval` | send goodput |
| `good←` | `Δbytes_received·8 / interval` | recv goodput |
| `deliv` | `delivery_rate·8` | kernel-measured; **floor if `app-lim`** |
| `busy%` | `Δbusy_time / interval` | fraction with data in flight |
| `rwnd%` | `Δrwnd_limited / interval` | fraction blocked on peer rwnd |
| `sndbuf%` | `Δsndbuf_limited / interval` | fraction blocked on local sndbuf |
| `retx%` | `Δtotal_retrans / Δdata_segs_out` | `—` if no data segs this interval |
| `infl` | `rtt / min_rtt` | RTT inflation ratio |

---

## 12. Implementation milestones

1. **M1 — netlink plumbing.** Open diag socket; build/send `inet_diag_req_v2` for AF_INET and AF_INET6; read the NLMSG stream to `NLMSG_DONE`; extract 4-tuple, inode, state from the base message. Print raw tuples. (Validate against `ss -t`.) **Skeleton: Appendix B.**
2. **M2 — tcp_info decode.** Length-guarded `repr(C)` copy; unpack the two bitfield bytes; print µs RTT. (Validate field-by-field against `ss -ti` for the same inode.) **Skeleton: Appendix B.**
3. **M3 — skmem + BBR** extensions decode.
4. **M4 — state store + diff engine** (§7). Implement `--watch`; verify counters become sane rates and the µs-fields become correct percentages over a controlled `dd`/`elbencho` transfer.
5. **M5 — filters** (§8), host resolution, presets.
6. **M6 — renderers:** compact, detail, JSON; `--sort`.
7. **M7 — polish:** EACCES message, IPv6 formatting, `--count`, man page with §11 card.

---

## 13. Validation

- **Correctness:** for a pinned inode, every gauge must equal `ss -ti`'s value (modulo ss's ms rounding, where `tcpx` should show finer µs).
- **Diff sanity:** during a steady `elbencho`/`dd` pull, `good→`/`good←` should track observed throughput; `Δbytes_acked·8/interval` should agree with `delivery_rate·8` when **not** app-limited, and diverge (lower) when app-limited.
- **Normal-baseline check:** an idle but established mount should show ~0 rates, low stable RTT, `busy%`≈0, all limiters ≈0 — i.e. *normal must look unambiguously normal*, so a quiet connection is never mistaken for a problem.
- **nconnect fan-out:** with `nconnect=16`, expect 16 rows to the same `:2049` peer with distinct inodes; uneven `good→` across them is the per-xprt scheduling asymmetry, shown but not flagged.

---

## 14. Deferred / future (explicitly not v1)

- **eBPF event layer.** Netlink polling can't catch sub-interval events. A later `--trace` mode could attach to `tcp:tcp_retransmit_skb` / RTO tracepoints to log every loss event with tuple + timestamp, and use `bpf_iter` to walk thousands of sockets without per-dump netlink cost. Earns its place only at high socket counts or when sub-second loss timing matters.
- **RPC/request correlation.** Joining transport events to NFS RPC or S3 request boundaries belongs with nfs-top / s3slower; `tcpx` should stay L4 and be *correlated with* them, not absorb them.
- **Kernel bytecode filters** in the dump request, if userspace filtering ever becomes a cost at very large flow counts.

---

## Appendix A — `struct tcp_info` decode notes

- Field order is **append-only** in `uapi/linux/tcp.h`; define the Rust `#[repr(C)]` struct in that exact order, then `copy_nonoverlapping(min(attr_len, size_of), …)` into a zeroed instance. Older kernel → short attr → trailing fields stay zero (acceptable). Newer kernel → extra trailing bytes ignored (acceptable).
- u64 fields are 8-byte aligned inside the struct; `repr(C)` handles padding to match the kernel. Do **not** decode via manual sequential offset math — let the struct layout do it.
- Two packed u8s decoded by hand: `wscale` (snd low nibble / rcv high nibble) and the flags byte (`app_limited` bit0, `fastopen_client_fail` bits1–2).
- Ports in `inet_diag_sockid` are network byte order → `u16::from_be`.
- `idiag_src`/`idiag_dst` are 16-byte fields; for AF_INET only the first 4 bytes are the address.

---

## Appendix B — M1 + M2 reference skeleton (Rust)

A compiling starting point covering M1 (socket → dump request → NLMSG stream → base-message parse) and M2 (length-guarded `tcp_info` decode). It prints `src:port -> dst:port  inode  rtt  min_rtt  cwnd  app_limited` per established flow — exactly what you validate against `ss -ti`. No filtering, no diff yet (M4 §7), no skmem/BBR yet (M3); those slot into `parse_socket` and `main`.

`Cargo.toml`: `libc = "0.2"`. Run as root / `CAP_NET_ADMIN` to see sockets you don't own.

```rust
//! tcpx — M1 + M2 skeleton: netlink sock_diag dump → tcp_info decode.
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---- sock_diag / netlink constants (not all surfaced by libc) ----------
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300; // NLM_F_ROOT | NLM_F_MATCH
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const TCP_ESTABLISHED: u8 = 1;
const INET_DIAG_INFO: u16 = 2;
const EXT_INFO: u8 = 1 << (INET_DIAG_INFO - 1); // idiag_ext request bit for INFO

const fn align4(n: usize) -> usize { (n + 3) & !3 }
const NLMSG_HDRLEN: usize = align4(size_of::<NlMsgHdr>()); // 16

// ---- wire structs: repr(C), exact kernel layout ------------------------
#[repr(C)] #[derive(Clone, Copy)]
struct NlMsgHdr { len: u32, ty: u16, flags: u16, seq: u32, pid: u32 }

#[repr(C)] #[derive(Clone, Copy)]
struct InetDiagSockId {
    sport: u16,      // big-endian
    dport: u16,      // big-endian
    src: [u8; 16],   // network order; v4 in first 4 bytes
    dst: [u8; 16],
    iface: u32,
    cookie: [u32; 2],
}

#[repr(C)] #[derive(Clone, Copy)]
struct InetDiagReqV2 {
    family: u8, protocol: u8, ext: u8, pad: u8,
    states: u32, id: InetDiagSockId,
}

#[repr(C)] #[derive(Clone, Copy)]
struct InetDiagMsg {
    family: u8, state: u8, timer: u8, retrans: u8,
    id: InetDiagSockId,
    expires: u32, rqueue: u32, wqueue: u32, uid: u32, inode: u32,
}

#[repr(C)] #[derive(Clone, Copy)]
struct RtAttr { len: u16, ty: u16 }

// ---- M2: struct tcp_info, EXACT uapi/linux/tcp.h order -----------------
// Do NOT reorder. repr(C) reproduces the kernel layout (every u64 lands on
// an 8-byte boundary by the kernel's field ordering, so no padding diverges).
#[repr(C)] #[derive(Clone, Copy)]
struct TcpInfo {
    state: u8, ca_state: u8, retransmits: u8, probes: u8,
    backoff: u8, options: u8,
    wscale: u8, // snd_wscale:4 low nibble, rcv_wscale:4 high nibble
    flags: u8,  // app_limited:1 (bit0), fastopen_client_fail:2 (bits1-2)

    rto: u32, ato: u32, snd_mss: u32, rcv_mss: u32,
    unacked: u32, sacked: u32, lost: u32, retrans: u32, fackets: u32,
    last_data_sent: u32, last_ack_sent: u32,
    last_data_recv: u32, last_ack_recv: u32,
    pmtu: u32, rcv_ssthresh: u32, rtt: u32, rttvar: u32,
    snd_ssthresh: u32, snd_cwnd: u32, advmss: u32, reordering: u32,
    rcv_rtt: u32, rcv_space: u32, total_retrans: u32,

    pacing_rate: u64, max_pacing_rate: u64,
    bytes_acked: u64, bytes_received: u64,
    segs_out: u32, segs_in: u32,
    notsent_bytes: u32, min_rtt: u32,
    data_segs_in: u32, data_segs_out: u32, // NOTE: kernel orders these IN then OUT — the reverse of segs_out/segs_in above
    delivery_rate: u64,
    busy_time: u64, rwnd_limited: u64, sndbuf_limited: u64,
    delivered: u32, delivered_ce: u32,
    bytes_sent: u64, bytes_retrans: u64,
    dsack_dups: u32, reord_seen: u32,
    rcv_ootpkt: u32, snd_wnd: u32,
    rcv_wnd: u32, rehash: u32,
}

impl TcpInfo {
    fn app_limited(&self) -> bool { self.flags & 0x1 != 0 }
    fn snd_wscale(&self) -> u8 { self.wscale & 0x0f }
    fn rcv_wscale(&self) -> u8 { self.wscale >> 4 }
}

/// Length-guarded decode: copy min(attr_len, sizeof) into a zeroed struct.
/// Older kernel → short attr → trailing fields stay 0. Newer kernel → extra
/// bytes ignored. Never reads past the attribute.
fn decode_tcp_info(bytes: &[u8]) -> TcpInfo {
    let mut ti: TcpInfo = unsafe { zeroed() };
    let n = bytes.len().min(size_of::<TcpInfo>());
    unsafe {
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(), (&mut ti as *mut TcpInfo) as *mut u8, n);
    }
    ti
}

/// Unaligned struct read from a byte slice (netlink buffers aren't T-aligned).
unsafe fn read_at<T: Copy>(buf: &[u8], off: usize) -> T {
    let mut v: T = zeroed();
    std::ptr::copy_nonoverlapping(
        buf.as_ptr().add(off), (&mut v as *mut T) as *mut u8, size_of::<T>());
    v
}

// ---- M1: socket + dump request ----------------------------------------
fn open_diag_socket() -> io::Result<i32> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_SOCK_DIAG) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    Ok(fd)
}

fn send_dump(fd: i32, family: u8, seq: u32) -> io::Result<()> {
    let req = InetDiagReqV2 {
        family,
        protocol: libc::IPPROTO_TCP as u8,
        ext: EXT_INFO,                  // M3: |= MEMINFO/SKMEMINFO/BBRINFO bits
        pad: 0,
        states: 1u32 << TCP_ESTABLISHED,
        id: unsafe { zeroed() },        // wildcard for a dump
    };
    let hdr = NlMsgHdr {
        len: (NLMSG_HDRLEN + size_of::<InetDiagReqV2>()) as u32,
        ty: SOCK_DIAG_BY_FAMILY,
        flags: NLM_F_REQUEST | NLM_F_DUMP,
        seq, pid: 0,
    };
    let mut buf = vec![0u8; hdr.len as usize];
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&hdr as *const NlMsgHdr) as *const u8, buf.as_mut_ptr(), size_of::<NlMsgHdr>());
        std::ptr::copy_nonoverlapping(
            (&req as *const InetDiagReqV2) as *const u8,
            buf.as_mut_ptr().add(NLMSG_HDRLEN), size_of::<InetDiagReqV2>());
    }
    let mut dst: libc::sockaddr_nl = unsafe { zeroed() };
    dst.nl_family = libc::AF_NETLINK as u16; // nl_pid = 0 → kernel
    let sent = unsafe {
        libc::sendto(
            fd, buf.as_ptr() as *const libc::c_void, buf.len(), 0,
            (&dst as *const libc::sockaddr_nl) as *const libc::sockaddr,
            size_of::<libc::sockaddr_nl>() as u32)
    };
    if sent < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

// ---- M1/M2: drain the multipart dump ----------------------------------
fn read_dump(fd: i32) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = unsafe {
            libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) { continue; }
            return Err(e);
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= n {
            let h: NlMsgHdr = unsafe { read_at(&buf, off) };
            let mlen = h.len as usize;
            if mlen < NLMSG_HDRLEN || off + mlen > n { break; }
            match h.ty {
                NLMSG_DONE => return Ok(()),
                NLMSG_ERROR => {
                    let errno: i32 = unsafe { read_at(&buf, off + NLMSG_HDRLEN) };
                    if errno == 0 { return Ok(()); } // ACK
                    return Err(io::Error::from_raw_os_error(-errno));
                }
                SOCK_DIAG_BY_FAMILY => parse_socket(&buf[off + NLMSG_HDRLEN .. off + mlen]),
                _ => {}
            }
            off += align4(mlen);
        }
        // no NLMSG_DONE in this buffer → recv() again
    }
}

fn fmt_addr(family: u8, raw: &[u8; 16]) -> IpAddr {
    if family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    } else {
        let mut o = [0u8; 16]; o.copy_from_slice(raw);
        IpAddr::V6(Ipv6Addr::from(o))
    }
}

fn parse_socket(payload: &[u8]) {
    if payload.len() < size_of::<InetDiagMsg>() { return; }
    let m: InetDiagMsg = unsafe { read_at(payload, 0) };
    let sport = u16::from_be(m.id.sport);
    let dport = u16::from_be(m.id.dport);
    let saddr = fmt_addr(m.family, &m.id.src);
    let daddr = fmt_addr(m.family, &m.id.dst);

    // walk rtattrs after the fixed struct → find INET_DIAG_INFO (M2)
    let mut ti: Option<TcpInfo> = None;
    let mut a = size_of::<InetDiagMsg>();
    while a + size_of::<RtAttr>() <= payload.len() {
        let rta: RtAttr = unsafe { read_at(payload, a) };
        let rlen = rta.len as usize;
        if rlen < size_of::<RtAttr>() || a + rlen > payload.len() { break; }
        if rta.ty == INET_DIAG_INFO {
            ti = Some(decode_tcp_info(&payload[a + size_of::<RtAttr>() .. a + rlen]));
        }
        a += align4(rlen);
    }

    let left = format!("{saddr}:{sport}");
    let right = format!("{daddr}:{dport}");
    match ti {
        Some(t) => println!(
            "{left:>21} -> {right:<21} inode={:<8} rtt={:.3}ms min_rtt={:.3}ms \
             cwnd={} wscale={}/{} app_limited={}",
            m.inode, t.rtt as f64 / 1000.0, t.min_rtt as f64 / 1000.0,
            t.snd_cwnd, t.snd_wscale(), t.rcv_wscale(), t.app_limited()),
        None => println!("{left:>21} -> {right:<21} inode={:<8} (no tcp_info)", m.inode),
    }
}

fn main() -> io::Result<()> {
    let fd = open_diag_socket()?;
    // one dump per family; the real tool merges results into the §7 store
    for (i, fam) in [libc::AF_INET as u8, libc::AF_INET6 as u8].iter().enumerate() {
        send_dump(fd, *fam, (i + 1) as u32)?;
        read_dump(fd)?;
    }
    unsafe { libc::close(fd) };
    Ok(())
}
```

**Skeleton notes**
- Each family is dumped and fully drained in turn (distinct `seq`); the real tool keeps them in one `HashMap<inode, Sample>` for §7 diffing.
- `EXT_INFO` requests only `tcp_info` here. M3 ORs in the MEMINFO/SKMEMINFO/BBRINFO bits, then `parse_socket` decodes those attribute types alongside `INET_DIAG_INFO`.
- The skeleton prints `rtt`/`min_rtt` to µs precision (ms with 3 decimals) — confirm these match `ss -ti` exactly (where `ss` rounds to whole ms, `tcpx` shows the real sub-ms value).
- On `EACCES`/`EPERM` from `recv`, surface the "needs root / CAP_NET_ADMIN for sockets you don't own" message (§5).
- The `unsafe { zeroed() }` initializers are sound here because every struct is plain integer POD with no niches.
