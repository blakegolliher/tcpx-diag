//! Command-line surface. (design §9)

use clap::{ArgAction, Parser, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "tcpx",
    about = "Per-connection TCP transport inspector — microsecond tcp_info, \
             counters-as-rates, no verdicts.",
    long_about = None,
    after_help = DERIVED_CARD,
)]
pub struct Cli {
    // ---- FILTERS (a flow matches if ALL specified filters match) ----
    /// Protocol preset → remote port set (nfs=2049, s3=443,9000,80, http=80, https=443)
    #[arg(long, value_name = "nfs|s3|http|https")]
    pub proto: Option<String>,

    /// Remote dport(s), comma-separated. Extends any --proto preset.
    #[arg(long, value_name = "P[,P...]", value_delimiter = ',')]
    pub port: Vec<u16>,

    /// Match local sport(s) instead — server vantage. Comma-separated.
    #[arg(long, value_name = "P[,P...]", value_delimiter = ',')]
    pub local_port: Vec<u16>,

    /// Remote host name(s) or IP(s); names resolve to ALL A/AAAA records.
    #[arg(long, value_name = "NAME|IP[,...]", value_delimiter = ',')]
    pub host: Vec<String>,

    /// Pin a single socket inode.
    #[arg(long, value_name = "N")]
    pub inode: Option<u32>,

    // ---- MODE ----
    /// Sample interval in seconds (the tool always samples; first tick is the
    /// baseline, first rates appear on the second tick).
    #[arg(
        long,
        value_name = "SECS",
        num_args = 0..=1,
        default_value = "1.0",
        default_missing_value = "1.0",
    )]
    pub watch: f64,

    /// Stop after N ticks (default: run until Ctrl-C).
    #[arg(long, value_name = "N")]
    pub count: Option<u64>,

    // ---- OUTPUT ----
    /// High-signal column subset (default).
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["detail", "json"])]
    pub compact: bool,

    /// Full vertical key:value block per flow.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["compact", "json"])]
    pub detail: bool,

    /// JSON lines: raw counters + deltas + derived.
    #[arg(long, action = ArgAction::SetTrue, conflicts_with_all = ["compact", "detail"])]
    pub json: bool,

    /// Disable neutral dim styling.
    #[arg(long, action = ArgAction::SetTrue)]
    pub no_color: bool,

    /// Display order only (no effect on JSON).
    #[arg(long, value_enum, value_name = "KEY")]
    pub sort: Option<SortKey>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum SortKey {
    Rtt,
    Goodput,
    Rwnd,
    Sndbuf,
    Retrans,
    Inode,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Compact,
    Detail,
    Json,
}

impl Cli {
    pub fn output_mode(&self) -> OutputMode {
        if self.json {
            OutputMode::Json
        } else if self.detail {
            OutputMode::Detail
        } else {
            OutputMode::Compact
        }
    }
}

const DERIVED_CARD: &str = "\
DERIVED METRICS (neutral arithmetic — no thresholds, no verdicts):
  good→   Δbytes_acked·8 / interval        send goodput
  good←   Δbytes_received·8 / interval      recv goodput
  deliv   delivery_rate·8                   kernel-measured (floor if app-lim)
  busy%   Δbusy_time / interval             fraction with data in flight
  rwnd%   Δrwnd_limited / interval          fraction blocked on peer rwnd
  sndbuf% Δsndbuf_limited / interval        fraction blocked on local sndbuf
  retx%   Δtotal_retrans / Δdata_segs_out   — if no data segs this interval
  infl    rtt / min_rtt                     RTT inflation ratio

Reading the numbers is the operator's job. tcpx renders no judgment.
Run as root / CAP_NET_ADMIN to see sockets you don't own (same as `ss`).";
