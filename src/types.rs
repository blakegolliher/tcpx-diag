//! Wire-format structs (repr(C), exact kernel layout) and length-guarded decoders.
//!
//! Everything here mirrors `uapi/linux/{tcp,inet_diag,sock_diag}.h`. The kernel
//! ABI is append-only, so we decode by copying `min(attr_len, sizeof(ours))`
//! bytes into a zeroed struct: an older kernel leaves trailing fields zero, a
//! newer kernel's extra bytes are ignored. We never trust a crate's struct
//! definition to be current. (design §2.4, §6, Appendix A)

use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---- sock_diag / netlink constants (not all surfaced by libc) ----------
pub const NETLINK_SOCK_DIAG: i32 = 4;
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;
pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_DUMP: u16 = 0x300; // NLM_F_ROOT | NLM_F_MATCH
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;

pub const TCP_ESTABLISHED: u8 = 1;

// inet_diag extension attribute types (rta_type values in the response).
pub const INET_DIAG_INFO: u16 = 2;
pub const INET_DIAG_SKMEMINFO: u16 = 7;
pub const INET_DIAG_BBRINFO: u16 = 16;

// idiag_ext request bits = 1 << (INET_DIAG_X - 1). idiag_ext is a u8, so only
// extensions 1..=8 are directly requestable. CC-specific info (BBR/Vegas/DCTCP)
// is emitted by the kernel for free whenever the INFO bit is set, so we never
// need a bit beyond SKMEMINFO. (design §5)
pub const EXT_INFO: u8 = 1 << (INET_DIAG_INFO - 1); // bit 1
pub const EXT_SKMEMINFO: u8 = 1 << (INET_DIAG_SKMEMINFO - 1); // bit 6
pub const EXT_REQUEST: u8 = EXT_INFO | EXT_SKMEMINFO;

pub const fn align4(n: usize) -> usize {
    (n + 3) & !3
}
pub const NLMSG_HDRLEN: usize = align4(size_of::<NlMsgHdr>()); // 16

// ---- netlink / inet_diag wire structs ----------------------------------
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NlMsgHdr {
    pub len: u32,
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagSockId {
    pub sport: u16,    // big-endian
    pub dport: u16,    // big-endian
    pub src: [u8; 16], // network order; v4 in first 4 bytes
    pub dst: [u8; 16],
    pub iface: u32,
    pub cookie: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagReqV2 {
    pub family: u8,
    pub protocol: u8,
    pub ext: u8,
    pub pad: u8,
    pub states: u32,
    pub id: InetDiagSockId,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InetDiagMsg {
    pub family: u8,
    pub state: u8,
    pub timer: u8,
    pub retrans: u8,
    pub id: InetDiagSockId,
    pub expires: u32,
    pub rqueue: u32,
    pub wqueue: u32,
    pub uid: u32,
    pub inode: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtAttr {
    pub len: u16,
    pub ty: u16,
}

// ---- struct tcp_info, EXACT uapi/linux/tcp.h order ---------------------
// Do NOT reorder. repr(C) reproduces the kernel layout (every u64 lands on an
// 8-byte boundary, identical to the kernel's natural alignment). Fields past
// what a given kernel emits stay zero via the length-guarded copy. (design §6)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TcpInfo {
    pub state: u8,
    pub ca_state: u8,
    pub retransmits: u8,
    pub probes: u8,
    pub backoff: u8,
    pub options: u8,
    pub wscale: u8, // snd_wscale:4 (low nibble), rcv_wscale:4 (high nibble)
    pub flags: u8,  // app_limited:1 (bit0), fastopen_client_fail:2 (bits1-2)

    pub rto: u32,
    pub ato: u32,
    pub snd_mss: u32,
    pub rcv_mss: u32,
    pub unacked: u32,
    pub sacked: u32,
    pub lost: u32,
    pub retrans: u32,
    pub fackets: u32,
    pub last_data_sent: u32,
    pub last_ack_sent: u32,
    pub last_data_recv: u32,
    pub last_ack_recv: u32,
    pub pmtu: u32,
    pub rcv_ssthresh: u32,
    pub rtt: u32,
    pub rttvar: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub advmss: u32,
    pub reordering: u32,
    pub rcv_rtt: u32,
    pub rcv_space: u32,
    pub total_retrans: u32,

    pub pacing_rate: u64,
    pub max_pacing_rate: u64,
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub segs_out: u32,
    pub segs_in: u32,
    pub notsent_bytes: u32,
    pub min_rtt: u32,
    // NOTE: kernel uapi orders these IN then OUT — the reverse of segs_out/segs_in
    // just above. The design doc's Appendix B had them swapped; validated against
    // `ss -ti` + byte counters (a 3.9 MB upload must have the large data_segs_out).
    pub data_segs_in: u32,
    pub data_segs_out: u32,
    pub delivery_rate: u64,
    pub busy_time: u64,
    pub rwnd_limited: u64,
    pub sndbuf_limited: u64,
    pub delivered: u32,
    pub delivered_ce: u32,
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub dsack_dups: u32,
    pub reord_seen: u32,
    pub rcv_ootpkt: u32,
    pub snd_wnd: u32,
    pub rcv_wnd: u32,
    pub rehash: u32,
}

impl TcpInfo {
    pub fn app_limited(&self) -> bool {
        self.flags & 0x1 != 0
    }
    pub fn snd_wscale(&self) -> u8 {
        self.wscale & 0x0f
    }
    pub fn rcv_wscale(&self) -> u8 {
        self.wscale >> 4
    }
}

/// Socket memory (`INET_DIAG_SKMEMINFO`): a flat array of u32, fixed index
/// order per `enum` `SK_MEMINFO_*`. (design §6)
#[derive(Clone, Copy, Default)]
pub struct SkMem {
    pub rmem_alloc: u32,
    pub rcvbuf: u32,
    pub wmem_alloc: u32,
    pub sndbuf: u32,
    pub fwd_alloc: u32,
    pub wmem_queued: u32,
    pub optmem: u32,
    pub backlog: u32,
    pub drops: u32, // counter
}

/// BBR congestion-control info (`INET_DIAG_BBRINFO`), present only under BBR.
#[derive(Clone, Copy, Default)]
pub struct Bbr {
    pub bw: u64, // bytes/sec (bw_hi:32 << 32 | bw_lo:32)
    pub min_rtt: u32,
    pub pacing_gain: u32,
    pub cwnd_gain: u32,
}

// ---- decoders ----------------------------------------------------------

/// Unaligned struct read from a byte slice (netlink buffers aren't T-aligned).
///
/// # Safety
/// `off + size_of::<T>()` must be within `buf`. T must be plain-old-data
/// (integers / arrays of integers) with no invalid bit patterns.
pub unsafe fn read_at<T: Copy>(buf: &[u8], off: usize) -> T {
    debug_assert!(off + size_of::<T>() <= buf.len());
    let mut v: T = zeroed();
    std::ptr::copy_nonoverlapping(
        buf.as_ptr().add(off),
        (&mut v as *mut T) as *mut u8,
        size_of::<T>(),
    );
    v
}

/// Length-guarded `tcp_info` decode: copy `min(attr_len, sizeof)` into a zeroed
/// struct. Older kernel → short attr → trailing fields stay 0. Newer kernel →
/// extra bytes ignored. Never reads past the attribute. (design §2.4)
pub fn decode_tcp_info(bytes: &[u8]) -> TcpInfo {
    let mut ti = TcpInfo::default();
    let n = bytes.len().min(size_of::<TcpInfo>());
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), (&mut ti as *mut TcpInfo) as *mut u8, n);
    }
    ti
}

/// Read the `idx`-th host-order u32 from a netlink u32-array attribute, or 0 if
/// the attribute is shorter than the kernel that wrote it (length-guard for
/// `SKMEMINFO`/`BBRINFO`, the same robustness as `decode_tcp_info`).
fn u32_at(bytes: &[u8], idx: usize) -> u32 {
    let off = idx * 4;
    bytes
        .get(off..off + 4)
        .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
        .unwrap_or(0)
}

/// Decode `INET_DIAG_SKMEMINFO` (array of u32 in fixed `SK_MEMINFO_*` order).
pub fn decode_skmem(bytes: &[u8]) -> SkMem {
    SkMem {
        rmem_alloc: u32_at(bytes, 0),
        rcvbuf: u32_at(bytes, 1),
        wmem_alloc: u32_at(bytes, 2),
        sndbuf: u32_at(bytes, 3),
        fwd_alloc: u32_at(bytes, 4),
        wmem_queued: u32_at(bytes, 5),
        optmem: u32_at(bytes, 6),
        backlog: u32_at(bytes, 7),
        drops: u32_at(bytes, 8),
    }
}

/// Decode `INET_DIAG_BBRINFO` (struct tcp_bbr_info: 5 x u32; bw is lo|hi).
pub fn decode_bbr(bytes: &[u8]) -> Bbr {
    Bbr {
        bw: (u32_at(bytes, 1) as u64) << 32 | u32_at(bytes, 0) as u64,
        min_rtt: u32_at(bytes, 2),
        pacing_gain: u32_at(bytes, 3),
        cwnd_gain: u32_at(bytes, 4),
    }
}

/// Format a 16-byte inet_diag address field as an IpAddr. For AF_INET only the
/// first 4 bytes are meaningful. (design Appendix A)
pub fn fmt_addr(family: u8, raw: &[u8; 16]) -> IpAddr {
    if family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    } else {
        IpAddr::V6(Ipv6Addr::from(*raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    // Regression guard for the field-order trap we hit: the kernel orders
    // data_segs IN-then-OUT, the reverse of segs_out/segs_in. If anyone
    // "fixes" the struct back to the design doc's order, this fails loudly
    // instead of silently swapping two live values. (design §6, Appendix A)
    #[test]
    fn data_segs_in_precedes_out() {
        assert!(offset_of!(TcpInfo, data_segs_in) < offset_of!(TcpInfo, data_segs_out));
        assert_eq!(
            offset_of!(TcpInfo, min_rtt) + 4,
            offset_of!(TcpInfo, data_segs_in)
        );
        assert_eq!(
            offset_of!(TcpInfo, data_segs_in) + 4,
            offset_of!(TcpInfo, data_segs_out)
        );
        // segs_out/segs_in keep the OPPOSITE (out-then-in) order — the trap.
        assert!(offset_of!(TcpInfo, segs_out) < offset_of!(TcpInfo, segs_in));
    }

    // Every u64 must land on an 8-byte boundary, identical to the kernel's
    // natural alignment, or repr(C) would diverge from the wire layout.
    #[test]
    fn u64_fields_are_8_aligned() {
        for off in [
            offset_of!(TcpInfo, pacing_rate),
            offset_of!(TcpInfo, bytes_acked),
            offset_of!(TcpInfo, delivery_rate),
            offset_of!(TcpInfo, busy_time),
            offset_of!(TcpInfo, bytes_sent),
        ] {
            assert_eq!(off % 8, 0, "u64 at offset {off} not 8-aligned");
        }
    }

    #[test]
    fn decode_truncated_leaves_trailing_zero() {
        // An older kernel sends a short attribute: only the first few bytes.
        let mut short = vec![0u8; 8];
        short[0] = 1; // state = ESTABLISHED
        short[1] = 3; // ca_state = recovery
        let ti = decode_tcp_info(&short);
        assert_eq!(ti.state, 1);
        assert_eq!(ti.ca_state, 3);
        assert_eq!(ti.rtt, 0); // beyond the 8 bytes → stays zero
        assert_eq!(ti.bytes_acked, 0);
    }

    #[test]
    fn decode_oversized_is_ignored_not_panicking() {
        // A newer kernel sends extra trailing bytes; we must ignore them.
        let big = vec![0xABu8; size_of::<TcpInfo>() + 64];
        let ti = decode_tcp_info(&big);
        assert_eq!(ti.state, 0xAB);
    }

    #[test]
    fn decode_reads_data_segs_out_at_correct_offset() {
        let mut buf = vec![0u8; size_of::<TcpInfo>()];
        let off = offset_of!(TcpInfo, data_segs_out);
        buf[off..off + 4].copy_from_slice(&1435u32.to_ne_bytes());
        let ti = decode_tcp_info(&buf);
        assert_eq!(ti.data_segs_out, 1435);
        assert_eq!(ti.data_segs_in, 0);
    }

    #[test]
    fn wscale_and_flags_unpack() {
        let ti = TcpInfo {
            wscale: 0x7D, // rcv=7 (high), snd=13 (low)
            flags: 0b0000_0001,
            ..TcpInfo::default()
        };
        assert_eq!(ti.snd_wscale(), 13);
        assert_eq!(ti.rcv_wscale(), 7);
        assert!(ti.app_limited());
    }

    #[test]
    fn skmem_length_guard() {
        // Only 4 u32s present; the rest read as 0 without panic.
        let mut bytes = Vec::new();
        for v in [100u32, 200, 300, 400] {
            bytes.extend_from_slice(&v.to_ne_bytes());
        }
        let sk = decode_skmem(&bytes);
        assert_eq!(sk.rmem_alloc, 100);
        assert_eq!(sk.sndbuf, 400);
        assert_eq!(sk.drops, 0); // index 8 absent
    }

    #[test]
    fn bbr_bw_is_lo_hi_combined() {
        let mut bytes = Vec::new();
        for v in [0x1111_1111u32, 0x0000_0002, 50, 256, 512] {
            bytes.extend_from_slice(&v.to_ne_bytes());
        }
        let b = decode_bbr(&bytes);
        assert_eq!(b.bw, (2u64 << 32) | 0x1111_1111);
        assert_eq!(b.min_rtt, 50);
    }
}
