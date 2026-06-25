//! Netlink sock_diag transport: open the diag socket, send a per-family dump
//! request, drain the multipart NLMSG stream, and decode each socket into a
//! `Sample`. (design §5, Appendix B)

use crate::types::*;
use anyhow::{bail, Context, Result};
use std::mem::size_of;
use std::net::IpAddr;
use std::time::Instant;

/// Stable per-connection identity: the socket inode, not the 4-tuple. A
/// close+reopen that reuses a tuple within a poll interval keeps a distinct
/// inode, so we never smear two connections together. (design §2.5)
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FlowKey {
    pub inode: u32,
}

#[derive(Clone, Copy)]
pub struct FourTuple {
    pub saddr: IpAddr,
    pub sport: u16,
    pub daddr: IpAddr,
    pub dport: u16,
}

/// One decoded socket at one instant — raw kernel values, undiffed.
#[derive(Clone)]
pub struct Sample {
    pub t: Instant,
    pub tuple: FourTuple,
    pub inode: u32,
    pub state: u8,
    pub info: TcpInfo,
    pub skmem: SkMem,
    pub bbr: Option<Bbr>,
}

/// Owns the netlink file descriptor for the lifetime of the run.
pub struct DiagSocket {
    fd: i32,
}

impl DiagSocket {
    pub fn open() -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_SOCK_DIAG) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("socket(AF_NETLINK, SOCK_DIAG)");
        }
        Ok(DiagSocket { fd })
    }

    /// Dump all ESTABLISHED TCP sockets for both address families into one
    /// vector, stamping every sample with a single capture instant so the
    /// diff interval is consistent across families. (design §5, §7)
    pub fn dump_established(&self) -> Result<Vec<Sample>> {
        let t = Instant::now();
        let mut out = Vec::new();
        for (i, fam) in [libc::AF_INET as u8, libc::AF_INET6 as u8]
            .iter()
            .enumerate()
        {
            self.send_dump(*fam, (i + 1) as u32)?;
            self.read_dump(t, &mut out)?;
        }
        Ok(out)
    }

    fn send_dump(&self, family: u8, seq: u32) -> Result<()> {
        let req = InetDiagReqV2 {
            family,
            protocol: libc::IPPROTO_TCP as u8,
            ext: EXT_REQUEST,
            pad: 0,
            states: 1u32 << TCP_ESTABLISHED,
            id: unsafe { std::mem::zeroed() }, // wildcard for a dump
        };
        let total = NLMSG_HDRLEN + size_of::<InetDiagReqV2>();
        let hdr = NlMsgHdr {
            len: total as u32,
            ty: SOCK_DIAG_BY_FAMILY,
            flags: NLM_F_REQUEST | NLM_F_DUMP,
            seq,
            pid: 0,
        };
        let mut buf = vec![0u8; total];
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&hdr as *const NlMsgHdr) as *const u8,
                buf.as_mut_ptr(),
                size_of::<NlMsgHdr>(),
            );
            std::ptr::copy_nonoverlapping(
                (&req as *const InetDiagReqV2) as *const u8,
                buf.as_mut_ptr().add(NLMSG_HDRLEN),
                size_of::<InetDiagReqV2>(),
            );
        }

        let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        dst.nl_family = libc::AF_NETLINK as u16; // nl_pid = 0 → kernel
        let sent = unsafe {
            libc::sendto(
                self.fd,
                buf.as_ptr() as *const libc::c_void,
                buf.len(),
                0,
                (&dst as *const libc::sockaddr_nl) as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as u32,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error()).context("sendto(netlink dump request)");
        }
        Ok(())
    }

    fn read_dump(&self, t: Instant, out: &mut Vec<Sample>) -> Result<()> {
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n =
                unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EACCES) | Some(libc::EPERM) => {
                        bail!(
                            "permission denied reading sockets. tcpx needs CAP_NET_ADMIN \
                             (run as root) to see sockets owned by other users / the kernel \
                             NFS client — same as `ss`."
                        );
                    }
                    _ => return Err(e).context("recv(netlink)"),
                }
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + NLMSG_HDRLEN <= n {
                let h: NlMsgHdr = unsafe { read_at(&buf, off) };
                let mlen = h.len as usize;
                if mlen < NLMSG_HDRLEN || off + mlen > n {
                    break;
                }
                match h.ty {
                    NLMSG_DONE => return Ok(()),
                    NLMSG_ERROR => {
                        let errno: i32 = unsafe { read_at(&buf, off + NLMSG_HDRLEN) };
                        if errno == 0 {
                            return Ok(()); // bare ACK
                        }
                        if errno == -libc::EACCES || errno == -libc::EPERM {
                            bail!(
                                "permission denied reading sockets. tcpx needs CAP_NET_ADMIN \
                                 (run as root) — same as `ss`."
                            );
                        }
                        return Err(std::io::Error::from_raw_os_error(-errno))
                            .context("netlink NLMSG_ERROR");
                    }
                    SOCK_DIAG_BY_FAMILY => {
                        if let Some(s) = parse_socket(t, &buf[off + NLMSG_HDRLEN..off + mlen]) {
                            out.push(s);
                        }
                    }
                    _ => {}
                }
                off += align4(mlen);
            }
            // No NLMSG_DONE in this datagram → recv() again for the next chunk.
        }
    }
}

impl Drop for DiagSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

/// Parse one `inet_diag_msg` + its trailing rtattr TLVs into a `Sample`.
fn parse_socket(t: Instant, payload: &[u8]) -> Option<Sample> {
    if payload.len() < size_of::<InetDiagMsg>() {
        return None;
    }
    let m: InetDiagMsg = unsafe { read_at(payload, 0) };
    let tuple = FourTuple {
        saddr: fmt_addr(m.family, &m.id.src),
        sport: u16::from_be(m.id.sport),
        daddr: fmt_addr(m.family, &m.id.dst),
        dport: u16::from_be(m.id.dport),
    };

    let mut info: Option<TcpInfo> = None;
    let mut skmem = SkMem::default();
    let mut bbr: Option<Bbr> = None;

    let mut a = size_of::<InetDiagMsg>();
    while a + size_of::<RtAttr>() <= payload.len() {
        let rta: RtAttr = unsafe { read_at(payload, a) };
        let rlen = rta.len as usize;
        if rlen < size_of::<RtAttr>() || a + rlen > payload.len() {
            break;
        }
        let val = &payload[a + size_of::<RtAttr>()..a + rlen];
        match rta.ty {
            INET_DIAG_INFO => info = Some(decode_tcp_info(val)),
            INET_DIAG_SKMEMINFO => skmem = decode_skmem(val),
            INET_DIAG_BBRINFO => bbr = Some(decode_bbr(val)),
            _ => {}
        }
        a += align4(rlen);
    }

    // A socket without tcp_info is not useful for this tool; skip it.
    let info = info?;
    Some(Sample {
        t,
        tuple,
        inode: m.inode,
        state: m.state,
        info,
        skmem,
        bbr,
    })
}
