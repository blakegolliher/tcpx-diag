//! tcpx — per-connection TCP transport inspector.
//!
//! Talks to the kernel sock_diag / inet_diag netlink interface, decodes the
//! full `struct tcp_info` (+ skmem, + BBR), keeps per-inode state across polls,
//! and prints counters as per-interval rates while gauges stay snapshots. It
//! displays the numbers legibly and renders no judgment. (design §1, §2)

// serde_json's json! macro recurses once per key; the wide `raw` object in the
// JSON renderer exceeds the default 128. This is serde_json's documented remedy.
#![recursion_limit = "256"]

mod cli;
mod diff;
mod filter;
mod netlink;
mod render;
mod types;

use anyhow::Result;
use clap::Parser;
use cli::{Cli, OutputMode};
use diff::{poll, Store};
use filter::Filter;
use netlink::DiagSocket;
use render::Renderer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn on_sigint(_sig: i32) {
    RUNNING.store(false, Ordering::SeqCst);
}

fn install_sigint() {
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as libc::sighandler_t);
    }
}

fn build_filter(cli: &Cli) -> Result<Filter> {
    let mut f = Filter::new();
    if let Some(proto) = &cli.proto {
        f.add_dports(filter::preset_ports(proto)?.iter().copied());
    }
    if !cli.port.is_empty() {
        f.add_dports(cli.port.iter().copied());
    }
    if !cli.local_port.is_empty() {
        f.add_sports(cli.local_port.iter().copied());
    }
    for h in &cli.host {
        f.add_host(h)?;
    }
    if let Some(ino) = cli.inode {
        f.set_inode(ino);
    }
    Ok(f)
}

fn isatty_stdout() -> bool {
    unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mode = cli.output_mode();
    let filter = build_filter(&cli)?;
    let interval = Duration::from_secs_f64(cli.watch.max(0.05));

    let tty = isatty_stdout();
    let renderer = Renderer {
        color: !cli.no_color && tty,
    };

    install_sigint();
    let sock = DiagSocket::open()?;
    let mut store: Store = Store::new();

    let mut tick: u64 = 0;
    while RUNNING.load(Ordering::SeqCst) {
        let samples: Vec<_> = sock
            .dump_established()?
            .into_iter()
            .filter(|s| filter.matches(s))
            .collect();

        let mut reports = poll(&mut store, samples);
        renderer.sort(&mut reports, cli.sort);

        match mode {
            OutputMode::Json => {
                for r in &reports {
                    println!("{}", renderer.json(r));
                }
            }
            OutputMode::Compact => {
                if tty {
                    print!("\x1b[2J\x1b[H");
                }
                let live = reports
                    .iter()
                    .filter(|r| r.status != diff::Status::Closed)
                    .count();
                println!(
                    "tcpx  tick {}  interval {:.2}s  flows {}{}",
                    tick + 1,
                    cli.watch,
                    live,
                    if filter.is_empty() {
                        "  (no filter — all established)"
                    } else {
                        ""
                    },
                );
                println!("{}", renderer.compact_header());
                for r in &reports {
                    println!("{}", renderer.compact_row(r));
                }
            }
            OutputMode::Detail => {
                if tty {
                    print!("\x1b[2J\x1b[H");
                }
                println!("tcpx  tick {}  interval {:.2}s", tick + 1, cli.watch);
                for r in &reports {
                    print!("{}", renderer.detail(r));
                }
            }
        }
        use std::io::Write;
        let _ = std::io::stdout().flush();

        tick += 1;
        if let Some(n) = cli.count {
            if tick >= n {
                break;
            }
        }

        // Interruptible sleep so Ctrl-C is responsive even at long intervals.
        let mut slept = Duration::ZERO;
        let step = Duration::from_millis(50).min(interval);
        while slept < interval && RUNNING.load(Ordering::SeqCst) {
            std::thread::sleep(step);
            slept += step;
        }
    }
    Ok(())
}
