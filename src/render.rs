//! Renderers: compact table, detail block, JSON lines. Neutral formatting only
//! — alignment, units, optional dim styling for zeros. No thresholds, no
//! good/bad coloring, no verdicts anywhere. (design §2.1, §10)

use crate::cli::SortKey;
use crate::diff::{FlowReport, Status};
use crate::netlink::FourTuple;
use std::fmt::Write as _;
use std::net::IpAddr;

pub struct Renderer {
    pub color: bool,
}

const DIM: &str = "\x1b[2m";
const RST: &str = "\x1b[0m";
const DASH: &str = "—";

fn ca_state_name(s: u8) -> &'static str {
    match s {
        0 => "open",
        1 => "disorder",
        2 => "cwr",
        3 => "recovery",
        4 => "loss",
        _ => "?",
    }
}

fn fmt_peer(t: &FourTuple, inode: u32) -> String {
    match t.daddr {
        IpAddr::V4(a) => format!("{a}:{} #{inode:x}", t.dport),
        IpAddr::V6(a) => format!("[{a}]:{} #{inode:x}", t.dport),
    }
}

/// Optional f64 → fixed-precision string, or `—` when the value is absent
/// (no baseline / undefined arithmetic). (design §7.4)
fn optf(v: Option<f64>, prec: usize) -> String {
    match v {
        Some(x) => format!("{x:.*}", prec),
        None => DASH.to_string(),
    }
}

impl Renderer {
    /// Apply `--sort` (display order only; never reorders JSON). (design §9)
    pub fn sort(&self, reports: &mut [FlowReport], key: Option<SortKey>) {
        let Some(key) = key else { return };
        // Sort descending for magnitudes, ascending for inode. Missing derived
        // values sort last (treated as -inf).
        let m = |o: Option<f64>| o.unwrap_or(f64::NEG_INFINITY);
        match key {
            SortKey::Rtt => reports.sort_by(|a, b| b.cur.info.rtt.cmp(&a.cur.info.rtt)),
            SortKey::Goodput => reports.sort_by(|a, b| {
                m(b.derived.goodput_send_bps)
                    .partial_cmp(&m(a.derived.goodput_send_bps))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortKey::Rwnd => reports.sort_by(|a, b| {
                m(b.derived.rwnd_limited_pct)
                    .partial_cmp(&m(a.derived.rwnd_limited_pct))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortKey::Sndbuf => reports.sort_by(|a, b| {
                m(b.derived.sndbuf_limited_pct)
                    .partial_cmp(&m(a.derived.sndbuf_limited_pct))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortKey::Retrans => reports.sort_by(|a, b| {
                m(b.derived.retrans_pct)
                    .partial_cmp(&m(a.derived.retrans_pct))
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortKey::Inode => reports.sort_by(|a, b| a.cur.inode.cmp(&b.cur.inode)),
        }
    }

    // ---- compact table (default) -------------------------------------
    pub fn compact_header(&self) -> String {
        format!(
            "{:<28} {:>11}  {:>4}  {:>5}  {:>9}  {:>9}  {:>9}  {:>6}  {:>6}  {:>7}  {:>6}  {:>10}  {:>7}  {}",
            "PEER",
            "RTT/min(ms)",
            "infl",
            "cwnd",
            "deliv(Mb)",
            "good→(Mb)",
            "good←(Mb)",
            "busy%",
            "rwnd%",
            "sndbuf%",
            "retx%",
            "notsent(B)",
            "app-lim",
            "ca",
        )
    }

    pub fn compact_row(&self, r: &FlowReport) -> String {
        let i = &r.cur.info;
        let peer = fmt_peer(&r.cur.tuple, r.cur.inode);
        let tag = r.status.tag();

        // Closed flows have no fresh numbers: tuple + tag only.
        if r.status == Status::Closed {
            return format!("{peer:<28} {:>11}  (closed)", "");
        }

        let rttmin = format!(
            "{:.2}/{:.2}",
            i.rtt as f64 / 1000.0,
            i.min_rtt as f64 / 1000.0
        );
        let deliv = i.delivery_rate as f64 * 8.0 / 1e6;
        let good_s = r.derived.goodput_send_bps.map(|v| v / 1e6);
        let good_r = r.derived.goodput_recv_bps.map(|v| v / 1e6);

        let mut line = format!(
            "{peer:<28} {rttmin:>11}  {:>4.2}  {:>5}  {:>9.2}  {:>9}  {:>9}  {:>6}  {:>6}  {:>7}  {:>6}  {:>10}  {:>7}  {}",
            r.rtt_inflation,
            i.snd_cwnd,
            deliv,
            optf(good_s, 2),
            optf(good_r, 2),
            optf(r.derived.busy_pct, 1),
            optf(r.derived.rwnd_limited_pct, 1),
            optf(r.derived.sndbuf_limited_pct, 1),
            optf(r.derived.retrans_pct, 2),
            self.dimzero_u32(i.notsent_bytes),
            if i.app_limited() { "yes" } else { "no" },
            ca_state_name(i.ca_state),
        );
        if !tag.is_empty() {
            let _ = write!(line, "  {tag}");
        }
        line
    }

    fn dimzero_u32(&self, v: u32) -> String {
        if self.color && v == 0 {
            format!("{DIM}{v}{RST}")
        } else {
            v.to_string()
        }
    }

    // ---- detail (full vertical dump) ---------------------------------
    pub fn detail(&self, r: &FlowReport) -> String {
        let i = &r.cur.info;
        let d = &r.derived;
        let sk = &r.cur.skmem;
        let mut s = String::new();
        let peer = fmt_peer(&r.cur.tuple, r.cur.inode);
        let src = match r.cur.tuple.saddr {
            IpAddr::V4(a) => format!("{a}:{}", r.cur.tuple.sport),
            IpAddr::V6(a) => format!("[{a}]:{}", r.cur.tuple.sport),
        };
        let tag = r.status.tag();
        let ival = r
            .interval_s
            .map(|v| format!("{v:.3}s"))
            .unwrap_or_else(|| DASH.into());

        let _ = writeln!(s, "── {peer}  {tag}");
        let _ = writeln!(s, "   {src} → (inode {})  interval={ival}", r.cur.inode);

        // gauges (snapshot)
        let _ = writeln!(
            s,
            "   rtt={:.3}ms  min_rtt={:.3}ms  rttvar={:.3}ms  rcv_rtt={:.3}ms  infl={:.2}",
            i.rtt as f64 / 1000.0,
            i.min_rtt as f64 / 1000.0,
            i.rttvar as f64 / 1000.0,
            i.rcv_rtt as f64 / 1000.0,
            r.rtt_inflation,
        );
        let _ = writeln!(
            s,
            "   cwnd={}  ssthresh={}  snd_wnd={}  rcv_space={}  rcv_ssthresh={}  wscale={}/{}",
            i.snd_cwnd,
            i.snd_ssthresh,
            i.snd_wnd,
            i.rcv_space,
            i.rcv_ssthresh,
            i.snd_wscale(),
            i.rcv_wscale(),
        );
        let _ = writeln!(
            s,
            "   mss snd/rcv/adv={}/{}/{}  pacing={}B/s  max_pacing={}B/s  deliv={}B/s  app_limited={}",
            i.snd_mss, i.rcv_mss, i.advmss, i.pacing_rate, i.max_pacing_rate,
            i.delivery_rate, i.app_limited(),
        );
        let _ = writeln!(
            s,
            "   in-flight: unacked={} sacked={} lost={} retrans={}  notsent={}B  reordering={}  ca={}",
            i.unacked, i.sacked, i.lost, i.retrans, i.notsent_bytes, i.reordering,
            ca_state_name(i.ca_state),
        );

        // counters: raw cumulative + interval delta
        let _ = writeln!(
            s,
            "   bytes_acked={} (Δ{})  bytes_received={} (Δ{})  bytes_sent={} (Δ{})  bytes_retrans={} (Δ{})",
            i.bytes_acked, opt(d.d_bytes_acked),
            i.bytes_received, opt(d.d_bytes_received),
            i.bytes_sent, opt(d.d_bytes_sent),
            i.bytes_retrans, opt(d.d_bytes_retrans),
        );
        let _ = writeln!(
            s,
            "   data_segs out/in={}/{} (Δ{}/{})  total_retrans={} (Δ{})  delivered={} (Δ{})  delivered_ce={} (Δ{})",
            i.data_segs_out, i.data_segs_in,
            opt(d.d_data_segs_out), opt(d.d_data_segs_in),
            i.total_retrans, opt(d.d_total_retrans),
            i.delivered, opt(d.d_delivered),
            i.delivered_ce, opt(d.d_delivered_ce),
        );
        let _ = writeln!(
            s,
            "   dsack_dups={} (Δ{})  busy_time={}us  rwnd_limited={}us  sndbuf_limited={}us",
            i.dsack_dups,
            opt(d.d_dsack_dups),
            i.busy_time,
            i.rwnd_limited,
            i.sndbuf_limited,
        );

        // derived
        let _ = writeln!(
            s,
            "   derived: good→={}Mb  good←={}Mb  busy%={}  rwnd%={}  sndbuf%={}  retx%={}",
            mb(d.goodput_send_bps),
            mb(d.goodput_recv_bps),
            optf(d.busy_pct, 1),
            optf(d.rwnd_limited_pct, 1),
            optf(d.sndbuf_limited_pct, 1),
            optf(d.retrans_pct, 2),
        );

        // skmem
        let _ = writeln!(
            s,
            "   skmem: rmem={}/{}  wmem={}/{}  fwd={}  wq={}  optmem={}  backlog={}  drops={} (Δ{})",
            sk.rmem_alloc, sk.rcvbuf, sk.wmem_alloc, sk.sndbuf, sk.fwd_alloc,
            sk.wmem_queued, sk.optmem, sk.backlog, sk.drops, opt(d.d_sk_drops),
        );

        if let Some(b) = &r.cur.bbr {
            let _ = writeln!(
                s,
                "   bbr: bw={}B/s  min_rtt={:.3}ms  pacing_gain={}  cwnd_gain={}",
                b.bw,
                b.min_rtt as f64 / 1000.0,
                b.pacing_gain,
                b.cwnd_gain,
            );
        }
        s
    }

    // ---- JSON (one object per flow per tick) -------------------------
    // Built from three shallow sub-objects (raw / delta / derived) rather than
    // one deeply-nested literal — keeps each piece readable and avoids a macro
    // recursion-limit bump. `None`/divide-by-zero serialize as JSON `null`.
    pub fn json(&self, r: &FlowReport) -> String {
        let status = match r.status {
            Status::Live => "live",
            Status::New => "new",
            Status::Closed => "closed",
        };
        let obj = serde_json::json!({
            "tuple": {
                "saddr": r.cur.tuple.saddr.to_string(),
                "sport": r.cur.tuple.sport,
                "daddr": r.cur.tuple.daddr.to_string(),
                "dport": r.cur.tuple.dport,
            },
            "inode": r.cur.inode,
            "status": status,
            "interval_s": r.interval_s,
            "raw": self.json_raw(r),
            "delta": json_delta(&r.derived),
            "derived": json_derived(r),
        });
        obj.to_string()
    }

    fn json_raw(&self, r: &FlowReport) -> serde_json::Value {
        let i = &r.cur.info;
        let sk = &r.cur.skmem;
        let mut raw = serde_json::json!({
            "state": r.cur.state, "ca_state": i.ca_state,
            "rtt_us": i.rtt, "min_rtt_us": i.min_rtt, "rttvar_us": i.rttvar, "rcv_rtt_us": i.rcv_rtt,
            "snd_cwnd": i.snd_cwnd, "snd_ssthresh": i.snd_ssthresh,
            "snd_wnd": i.snd_wnd, "rcv_space": i.rcv_space, "rcv_ssthresh": i.rcv_ssthresh,
            "snd_mss": i.snd_mss, "rcv_mss": i.rcv_mss, "advmss": i.advmss,
            "snd_wscale": i.snd_wscale(), "rcv_wscale": i.rcv_wscale(),
            "pacing_rate": i.pacing_rate, "max_pacing_rate": i.max_pacing_rate,
            "delivery_rate": i.delivery_rate, "app_limited": i.app_limited(),
            "unacked": i.unacked, "sacked": i.sacked, "lost": i.lost, "retrans": i.retrans,
            "notsent_bytes": i.notsent_bytes, "reordering": i.reordering,
            "bytes_acked": i.bytes_acked, "bytes_received": i.bytes_received,
            "bytes_sent": i.bytes_sent, "bytes_retrans": i.bytes_retrans,
            "segs_out": i.segs_out, "segs_in": i.segs_in,
            "data_segs_out": i.data_segs_out, "data_segs_in": i.data_segs_in,
            "total_retrans": i.total_retrans, "delivered": i.delivered,
            "delivered_ce": i.delivered_ce, "dsack_dups": i.dsack_dups,
            "busy_time_us": i.busy_time, "rwnd_limited_us": i.rwnd_limited,
            "sndbuf_limited_us": i.sndbuf_limited,
            "skmem": {
                "rmem_alloc": sk.rmem_alloc, "rcvbuf": sk.rcvbuf,
                "wmem_alloc": sk.wmem_alloc, "sndbuf": sk.sndbuf,
                "fwd_alloc": sk.fwd_alloc, "wmem_queued": sk.wmem_queued,
                "optmem": sk.optmem, "backlog": sk.backlog, "drops": sk.drops,
            },
        });
        if let Some(b) = &r.cur.bbr {
            raw["bbr"] = serde_json::json!({
                "bw_bps": b.bw, "min_rtt_us": b.min_rtt,
                "pacing_gain": b.pacing_gain, "cwnd_gain": b.cwnd_gain,
            });
        }
        raw
    }
}

fn json_delta(d: &crate::diff::Derived) -> serde_json::Value {
    serde_json::json!({
        "bytes_acked": d.d_bytes_acked, "bytes_received": d.d_bytes_received,
        "bytes_sent": d.d_bytes_sent, "bytes_retrans": d.d_bytes_retrans,
        "data_segs_out": d.d_data_segs_out, "data_segs_in": d.d_data_segs_in,
        "segs_out": d.d_segs_out, "segs_in": d.d_segs_in,
        "total_retrans": d.d_total_retrans, "delivered": d.d_delivered,
        "delivered_ce": d.d_delivered_ce, "dsack_dups": d.d_dsack_dups,
        "sk_drops": d.d_sk_drops,
    })
}

fn json_derived(r: &FlowReport) -> serde_json::Value {
    let d = &r.derived;
    serde_json::json!({
        "rtt_inflation": r.rtt_inflation,
        "goodput_send_bps": d.goodput_send_bps,
        "goodput_recv_bps": d.goodput_recv_bps,
        "delivery_rate_bps": (r.cur.info.delivery_rate as f64) * 8.0,
        "busy_pct": d.busy_pct,
        "rwnd_limited_pct": d.rwnd_limited_pct,
        "sndbuf_limited_pct": d.sndbuf_limited_pct,
        "retrans_pct": d.retrans_pct,
    })
}

/// Render an optional integer delta, or `—` when absent (no baseline / reset).
fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_else(|| DASH.into())
}
fn mb(v: Option<f64>) -> String {
    match v {
        Some(x) => format!("{:.2}", x / 1e6),
        None => DASH.into(),
    }
}
