//! Deterministic eBPF/XDP L3/L4 Edge Packet Filter Simulator (XDP_PASS / XDP_DROP / XDP_ABORTED)

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XdpVerdict {
    XdpPass,
    XdpDrop,
    XdpRateLimited,
}

#[derive(Clone, Copy, Debug)]
pub struct PacketDescriptor {
    pub src_ipv4: u32,
    pub dst_port: u16,
    pub tcp_syn: bool,
    pub tcp_ack: bool,
    pub payload_len: u16,
    pub recent_syn_rate: u32,
}

#[derive(Clone, Debug)]
pub struct EbpfXdpFilter {
    pub syn_flood_limit: u32,
    pub blocked_ips: Vec<u32>,
    pub dropped_count: u64,
}

impl Default for EbpfXdpFilter {
    fn default() -> Self {
        Self::new(250)
    }
}

impl EbpfXdpFilter {
    pub fn new(syn_flood_limit: u32) -> Self {
        Self {
            syn_flood_limit,
            blocked_ips: Vec::new(),
            dropped_count: 0,
        }
    }

    pub fn inspect_packet(&mut self, pkt: PacketDescriptor) -> XdpVerdict {
        if self.blocked_ips.contains(&pkt.src_ipv4) {
            self.dropped_count += 1;
            return XdpVerdict::XdpDrop;
        }
        // Invalid Xmas/SYN+payload oversize or SYN-flood detection
        if pkt.tcp_syn && !pkt.tcp_ack && (pkt.recent_syn_rate > self.syn_flood_limit || pkt.payload_len > 128) {
            self.blocked_ips.push(pkt.src_ipv4);
            self.dropped_count += 1;
            return XdpVerdict::XdpRateLimited;
        }
        if pkt.dst_port == 0 {
            self.dropped_count += 1;
            return XdpVerdict::XdpDrop;
        }
        XdpVerdict::XdpPass
    }
}
