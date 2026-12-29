// SPDX-License-Identifier: GPL-2.0
/*
 * EvoCrypt v2.0 Hardened eBPF / XDP Wire-Speed Packet Guard
 * Compile: clang -O2 -g -target bpf -c evocrypt_ebpf_xdp.c -o evocrypt_ebpf_xdp.o
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define EVOCRYPT_UDP_PORT 9329

struct evocrypt_wire_hdr {
    __be64 epoch_id;
    __be64 wire_mac_64;
    __be32 nonce_salt;
    __be32 flags;
} __attribute__((packed));

struct evocrypt_epoch_state {
    __u64 min_valid_epoch;
    __u64 sip_k0;
    __u64 sip_k1;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct evocrypt_epoch_state);
} evocrypt_epoch_map SEC(".maps");

static __always_inline __u64 rotl64(__u64 x, __u32 b) {
    return (x << b) | (x >> (64 - b));
}

#define SIPROUND(v0, v1, v2, v3) do { \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

static __always_inline __u64 siphash24_16bytes(__u64 k0, __u64 k1, __u64 m0, __u64 m1) {
    __u64 v0 = 0x736f6d6570736575ULL ^ k0;
    __u64 v1 = 0x646f72616e646f6dULL ^ k1;
    __u64 v2 = 0x6c7967656e657261ULL ^ k0;
    __u64 v3 = 0x7465646279746573ULL ^ k1;

    v3 ^= m0; SIPROUND(v0, v1, v2, v3); SIPROUND(v0, v1, v2, v3); v0 ^= m0;
    v3 ^= m1; SIPROUND(v0, v1, v2, v3); SIPROUND(v0, v1, v2, v3); v0 ^= m1;
    __u64 b = 16ULL << 56;
    v3 ^= b;  SIPROUND(v0, v1, v2, v3); SIPROUND(v0, v1, v2, v3); v0 ^= b;
    v2 ^= 0xff;
    SIPROUND(v0, v1, v2, v3); SIPROUND(v0, v1, v2, v3);
    SIPROUND(v0, v1, v2, v3); SIPROUND(v0, v1, v2, v3);
    return v0 ^ v1 ^ v2 ^ v3;
}

SEC("xdp")
int evocrypt_xdp_symplectic_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return XDP_DROP;
    if (iph->protocol != IPPROTO_UDP) return XDP_PASS;

    __u32 ihl_bytes = (__u32)iph->ihl * 4;
    if (ihl_bytes < sizeof(struct iphdr) || ihl_bytes > 60) return XDP_DROP;

    struct udphdr *udph = (void *)iph + ihl_bytes;
    if ((void *)(udph + 1) > data_end) return XDP_DROP;
    if (udph->dest != bpf_htons(EVOCRYPT_UDP_PORT)) return XDP_PASS;

    struct evocrypt_wire_hdr *evh = (void *)(udph + 1);
    if ((void *)(evh + 1) > data_end) return XDP_DROP;

    __u32 key = 0;
    struct evocrypt_epoch_state *st = bpf_map_lookup_elem(&evocrypt_epoch_map, &key);
    if (!st || (st->sip_k0 == 0 && st->sip_k1 == 0)) return XDP_DROP;

    __u64 pkt_epoch = bpf_be64_to_cpu(evh->epoch_id);
    if (pkt_epoch == 0 || pkt_epoch < st->min_valid_epoch) return XDP_DROP;

    __u64 m1 = ((__u64)bpf_be32_to_cpu(evh->nonce_salt) << 32) | bpf_be32_to_cpu(evh->flags);
    __u64 expected_mac = siphash24_16bytes(st->sip_k0, st->sip_k1, pkt_epoch, m1);
    __u64 got_mac = bpf_be64_to_cpu(evh->wire_mac_64);

    if ((expected_mac ^ got_mac) != 0) return XDP_DROP;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";

3.8 Hardened Command Center, SDK & Universal Client (evocrypt_dashboard_server.py + evocrypt_client.ts)
