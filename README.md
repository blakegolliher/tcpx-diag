# tcpx — per-connection TCP transport inspector

Surfaces per-flow `tcp_info` for NFS / S3 (and any TCP) connections so a human
can attribute latency or throughput problems to the client send path, the
receive path, or the network. It **displays** the kernel's numbers legibly and
renders **no judgment** — no thresholds, no colors-as-verdicts, no "this is the
bottleneck." (See `design.md` for the full rationale.)

It talks to the kernel `sock_diag` / `inet_diag` netlink interface directly,
decodes the full `struct tcp_info` (+ socket memory + BBR) with microsecond RTT,
keeps per-socket state between samples, and prints **counters as per-interval
rates** while **gauges stay snapshots**.

## Why not just `ss -tmi`

- `ss` rounds RTT to whole milliseconds on display; tcpx keeps µs fidelity.
- `ss` prints monotonic counters raw (meaningless without diffing); tcpx diffs
  every counter against the previous sample and divides by *measured* wall time.
- tcpx is built for nconnect fan-out: one clean row per socket, stable JSON.

## Build

```
cargo build --release      # target/release/tcpx
```

## Run

The tool always samples (one tick can't diff counters). The first tick is the
baseline — gauges are valid immediately, counter-derived columns show `—` and
the row is tagged `*new`; real rates appear on the second tick.

```
tcpx --proto nfs                 # all NFS (:2049) flows, 1s ticks, compact table
tcpx --proto s3 --watch 2        # S3 endpoints, 2s interval
tcpx --host filer.example --detail
tcpx --port 2049 --json | jq .   # machine-readable: raw + delta + derived
tcpx --inode 123456 --detail     # pin one socket once you've spotted it
tcpx --local-port 8099 --sort goodput --count 10
```

**Privileges:** reading your own process's sockets needs nothing. Reading all
sockets system-wide (kernel NFS client sockets, other users' mounts) needs
`CAP_NET_ADMIN` — run as root, same as `ss`. tcpx fails with a clear message on
`EACCES`/`EPERM`.

## Output

- `--compact` (default): one row per flow; units in the header; zeros optionally
  dimmed for scanability (never colored as good/bad).
- `--detail`: full vertical dump — every field, counters as both cumulative and
  interval delta, all derived values, skmem block, BBR block if present.
- `--json`: one object per flow per tick (`tuple`, `inode`, `status`,
  `interval_s`, `raw`, `delta`, `derived`). First-seen / divide-by-zero /
  app-limited render as `null`, never `0`.

Derived columns (`good→`, `good←`, `busy%`, `rwnd%`, `sndbuf%`, `retx%`, `infl`)
are plain neutral arithmetic — see `tcpx --help`. High `rwnd%` points at the
receive path; high `sndbuf%` at the local send path; tcpx says none of that, it
just prints the columns.

## Validation

Every gauge matches `ss -ti` for the same inode (at finer µs precision). During
a controlled transfer, `good→`/`good←` track observed throughput. A latent
field-order trap in the original design (`data_segs_in`/`data_segs_out` are
ordered IN-then-OUT in the kernel UAPI, the reverse of `segs_out`/`segs_in`) was
caught and fixed by cross-checking byte counters against `ss`.

## Scope

v1 is established TCP (IPv4 + IPv6), L4 only. Not in scope: eBPF event capture,
RPC/request correlation (lives in nfs-top / s3slower), UDP/QUIC, listening
sockets. See `design.md` §14 for deferred work.
