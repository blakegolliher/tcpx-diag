//! Counter/gauge state-diff engine. (design §7)
//!
//! Monotonic counters are diffed against the previous sample for the same inode
//! and turned into per-interval rates / percentages; gauges are passed through
//! as snapshots. The interval is always *measured* wall time, never the nominal
//! poll period, so a late tick can't inflate a rate.

use crate::netlink::{FlowKey, Sample};
use std::collections::HashMap;

pub type Store = HashMap<FlowKey, Sample>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    /// Seen in a prior tick — counter deltas are valid.
    Live,
    /// First tick we've seen this socket — gauges valid, counters have no baseline.
    New,
    /// Vanished since last tick — last-known tuple only.
    Closed,
}

impl Status {
    pub fn tag(self) -> &'static str {
        match self {
            Status::Live => "",
            Status::New => "*new",
            Status::Closed => "*closed",
        }
    }
}

/// Counter deltas and derived values. Every field is `None` when there is no
/// baseline (status New/Closed) or when the arithmetic is undefined (divide by
/// zero) — rendered as `—`, never as a misleading `0`. (design §7.3, §7.4)
#[derive(Clone, Copy, Default)]
pub struct Derived {
    // raw counter deltas over the interval
    pub d_bytes_acked: Option<u64>,
    pub d_bytes_received: Option<u64>,
    pub d_bytes_sent: Option<u64>,
    pub d_bytes_retrans: Option<u64>,
    pub d_data_segs_out: Option<u32>,
    pub d_data_segs_in: Option<u32>,
    pub d_segs_out: Option<u32>,
    pub d_segs_in: Option<u32>,
    pub d_total_retrans: Option<u32>,
    pub d_delivered: Option<u32>,
    pub d_delivered_ce: Option<u32>,
    pub d_dsack_dups: Option<u32>,
    pub d_sk_drops: Option<u32>,

    // derived rates / percentages / ratios
    pub goodput_send_bps: Option<f64>,
    pub goodput_recv_bps: Option<f64>,
    pub busy_pct: Option<f64>,
    pub rwnd_limited_pct: Option<f64>,
    pub sndbuf_limited_pct: Option<f64>,
    pub retrans_pct: Option<f64>,
}

/// What the renderers consume: status, the current snapshot, the measured
/// interval, and the diffed/derived block.
pub struct FlowReport {
    pub status: Status,
    pub cur: Sample,
    pub interval_s: Option<f64>,
    pub derived: Derived,
    /// RTT inflation ratio rtt/min_rtt — a gauge-derived value, valid immediately.
    pub rtt_inflation: f64,
}

/// rtt / max(min_rtt, 1). A gauge ratio (no baseline needed). >1 = queueing.
fn rtt_inflation(info: &crate::types::TcpInfo) -> f64 {
    info.rtt as f64 / info.min_rtt.max(1) as f64
}

impl FlowReport {
    fn first_seen(cur: &Sample) -> FlowReport {
        FlowReport {
            status: Status::New,
            rtt_inflation: rtt_inflation(&cur.info),
            cur: cur.clone(),
            interval_s: None,
            derived: Derived::default(),
        }
    }

    fn closed(old: &Sample) -> FlowReport {
        FlowReport {
            status: Status::Closed,
            rtt_inflation: rtt_inflation(&old.info),
            cur: old.clone(),
            interval_s: None,
            derived: Derived::default(),
        }
    }

    fn diff(old: &Sample, cur: &Sample) -> FlowReport {
        let dt = cur.t.duration_since(old.t);
        let secs = dt.as_secs_f64();
        let ival_us = dt.as_micros() as f64;

        let o = &old.info;
        let c = &cur.info;

        // checked_sub: a counter that went backwards (reset / inode reuse despite
        // our keying) yields None → renders `—`, never a huge bogus delta.
        // (design §7.3)
        macro_rules! d {
            ($f:ident) => {
                c.$f.checked_sub(o.$f)
            };
        }

        // bytes → bits/sec; a missing delta or zero interval stays None.
        let bps = |delta: Option<u64>| -> Option<f64> {
            delta.filter(|_| secs > 0.0).map(|v| v as f64 * 8.0 / secs)
        };
        // cumulative-µs counter → percent of the measured interval. (design §7.3)
        let pct_us = |delta: Option<u64>| -> Option<f64> {
            delta
                .filter(|_| ival_us > 0.0)
                .map(|v| v as f64 / ival_us * 100.0)
        };

        let d_bytes_acked = d!(bytes_acked);
        let d_bytes_received = d!(bytes_received);
        let d_data_segs_out = d!(data_segs_out);
        let d_total_retrans = d!(total_retrans);

        // Retransmit intensity is undefined when no data segments moved this tick.
        let retrans_pct = match (d_total_retrans, d_data_segs_out) {
            (Some(retr), Some(out)) if out > 0 => Some(retr as f64 / out as f64 * 100.0),
            _ => None,
        };

        let derived = Derived {
            d_bytes_acked,
            d_bytes_received,
            d_bytes_sent: d!(bytes_sent),
            d_bytes_retrans: d!(bytes_retrans),
            d_data_segs_out,
            d_data_segs_in: d!(data_segs_in),
            d_segs_out: d!(segs_out),
            d_segs_in: d!(segs_in),
            d_total_retrans,
            d_delivered: d!(delivered),
            d_delivered_ce: d!(delivered_ce),
            d_dsack_dups: d!(dsack_dups),
            d_sk_drops: cur.skmem.drops.checked_sub(old.skmem.drops),

            goodput_send_bps: bps(d_bytes_acked),
            goodput_recv_bps: bps(d_bytes_received),
            busy_pct: pct_us(d!(busy_time)),
            rwnd_limited_pct: pct_us(d!(rwnd_limited)),
            sndbuf_limited_pct: pct_us(d!(sndbuf_limited)),
            retrans_pct,
        };

        FlowReport {
            status: Status::Live,
            rtt_inflation: rtt_inflation(c),
            cur: cur.clone(),
            interval_s: Some(secs),
            derived,
        }
    }
}

/// One poll tick: decode the current set of flows, diff against `prev`, emit a
/// report per live/new flow plus one `*closed` report per vanished flow, then
/// swap the baseline. (design §7.2)
pub fn poll(prev: &mut Store, now_samples: Vec<Sample>) -> Vec<FlowReport> {
    let mut now: Store = HashMap::with_capacity(now_samples.len());
    for s in now_samples {
        now.insert(FlowKey { inode: s.inode }, s);
    }

    let mut out = Vec::with_capacity(now.len());
    for (key, cur) in &now {
        match prev.get(key) {
            None => out.push(FlowReport::first_seen(cur)),
            Some(old) => out.push(FlowReport::diff(old, cur)),
        }
    }
    // Flows that vanished since last poll → one closed line, then forgotten.
    for (key, old) in prev.iter() {
        if !now.contains_key(key) {
            out.push(FlowReport::closed(old));
        }
    }

    *prev = now;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::FourTuple;
    use crate::types::TcpInfo;
    use std::time::{Duration, Instant};

    fn tuple() -> FourTuple {
        FourTuple {
            saddr: "10.0.0.1".parse().unwrap(),
            sport: 1,
            daddr: "10.0.0.2".parse().unwrap(),
            dport: 2049,
        }
    }

    fn mk(t: Instant, f: impl FnOnce(&mut TcpInfo)) -> Sample {
        let mut info = TcpInfo::default();
        f(&mut info);
        Sample {
            t,
            tuple: tuple(),
            inode: 7,
            state: 1,
            info,
            skmem: Default::default(),
            bbr: None,
        }
    }

    #[test]
    fn first_seen_has_gauges_but_no_counters() {
        let s = mk(Instant::now(), |i| {
            i.rtt = 500;
            i.min_rtt = 250;
        });
        let r = FlowReport::first_seen(&s);
        assert_eq!(r.status, Status::New);
        assert!(r.interval_s.is_none());
        assert!(r.derived.goodput_send_bps.is_none());
        assert!(r.derived.d_bytes_acked.is_none());
        assert!((r.rtt_inflation - 2.0).abs() < 1e-9); // gauge ratio valid immediately
    }

    #[test]
    fn goodput_is_bytes_times_8_over_measured_interval() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(2);
        let old = mk(t0, |_| {});
        let cur = mk(t1, |i| {
            i.bytes_acked = 2_000_000;
            i.busy_time = 1_000_000; // 1s of a 2s interval
        });
        let r = FlowReport::diff(&old, &cur);
        assert_eq!(r.interval_s, Some(2.0));
        assert_eq!(r.derived.goodput_send_bps, Some(8_000_000.0));
        assert_eq!(r.derived.busy_pct, Some(50.0));
    }

    #[test]
    fn counter_going_backwards_renders_dash_not_huge() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let old = mk(t0, |i| i.bytes_acked = 1_000_000);
        let cur = mk(t1, |i| i.bytes_acked = 5);
        let r = FlowReport::diff(&old, &cur);
        assert!(r.derived.d_bytes_acked.is_none());
        assert!(r.derived.goodput_send_bps.is_none());
    }

    #[test]
    fn retrans_pct_undefined_without_data_segs() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let old = mk(t0, |_| {});
        let cur = mk(t1, |i| i.total_retrans = 3); // data_segs_out unchanged at 0
        assert!(FlowReport::diff(&old, &cur).derived.retrans_pct.is_none());
    }

    #[test]
    fn retrans_pct_computed_when_data_moved() {
        let t0 = Instant::now();
        let t1 = t0 + Duration::from_secs(1);
        let old = mk(t0, |_| {});
        let cur = mk(t1, |i| {
            i.total_retrans = 2;
            i.data_segs_out = 100;
        });
        assert_eq!(FlowReport::diff(&old, &cur).derived.retrans_pct, Some(2.0));
    }

    #[test]
    fn poll_lifecycle_new_then_live_then_closed() {
        let mut store = Store::new();
        let t0 = Instant::now();

        let r = poll(&mut store, vec![mk(t0, |i| i.bytes_acked = 10)]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].status, Status::New);

        let t1 = t0 + Duration::from_secs(1);
        let r = poll(&mut store, vec![mk(t1, |i| i.bytes_acked = 30)]);
        assert_eq!(r[0].status, Status::Live);
        assert_eq!(r[0].derived.d_bytes_acked, Some(20));

        // Vanished → exactly one Closed report, then forgotten.
        let r = poll(&mut store, vec![]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].status, Status::Closed);
        assert!(poll(&mut store, vec![]).is_empty());
    }
}
