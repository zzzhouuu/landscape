#ifndef __LD_LAN_DNS_GUARD_H__
#define __LD_LAN_DNS_GUARD_H__

#include <vmlinux.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "base/landscape.h"
#include "base/mark.h"
#include "route/route_common.h"
#include "route/route4_context.h"
#include "route/route6_context.h"
#include "route/route4_lan.h"
#include "route/route6_lan.h"

// Keeps LAN devices on the DNS service of this host. Runs before the route
// cache, whose entries may ignore ports.

#define DNS_GUARD_REDIRECT_PLAIN 1U
#define DNS_GUARD_BLOCK_ENCRYPTED 2U

// Matched by the policy route that delivers the packet to this host. Must
// equal LOCAL_DNS_MARK in landscape-common.
#define LOCAL_DNS_MARK ((u32)MARK_TYPE_LOCAL_DNS << 24)

enum dns_guard_action {
    DNS_GUARD_NONE = 0,
    DNS_GUARD_LOCAL,
    DNS_GUARD_DROP,
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, u32);
    __type(value, u32);
    __uint(max_entries, 1);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} dns_guard_map SEC(".maps");

struct dns_guard_mac {
    u8 addr[6];
};

// Devices the guard leaves alone, such as a DNS server on the LAN.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct dns_guard_mac);
    __type(value, u8);
    __uint(max_entries, 1024);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} dns_guard_exempt_map SEC(".maps");

static __always_inline bool dns_guard_exempt(const void *data, const void *data_end) {
    const struct ethhdr *eth = data;
    if ((const void *)(eth + 1) > data_end) return false;
    struct dns_guard_mac key;
    __builtin_memcpy(key.addr, eth->h_source, sizeof(key.addr));
    return bpf_map_lookup_elem(&dns_guard_exempt_map, &key) != NULL;
}

static __always_inline u32 dns_guard_flags(void) {
    u32 key = 0;
    const u32 *flags = bpf_map_lookup_elem(&dns_guard_map, &key);
    return flags ? *flags : 0;
}

#define IP4(a, b, c, d) (((u32)(a) << 24) | ((u32)(b) << 16) | ((u32)(c) << 8) | (u32)(d))

// Private DNS servers, for example behind a VPN, are left alone.
static __always_inline bool dns_guard_public4(u32 ip) {
    return !((ip >> 24) == 10 || (ip >> 24) == 127 || (ip >> 20) == (IP4(172, 16, 0, 0) >> 20) ||
             (ip >> 16) == (IP4(192, 168, 0, 0) >> 16) ||
             (ip >> 16) == (IP4(169, 254, 0, 0) >> 16) || (ip >> 22) == (IP4(100, 64, 0, 0) >> 22));
}

// Public resolvers that also serve DoH on 443. Their hostnames are listed in
// landscape-dns/src/resolve/local/encrypted.rs.
static __always_inline bool dns_guard_resolver4(u32 ip) {
    switch (ip) {
    case IP4(8, 8, 8, 8):  // Google
    case IP4(8, 8, 4, 4):
    case IP4(1, 1, 1, 1):  // Cloudflare
    case IP4(1, 0, 0, 1):
    case IP4(1, 1, 1, 2):
    case IP4(1, 0, 0, 2):
    case IP4(1, 1, 1, 3):
    case IP4(1, 0, 0, 3):
    case IP4(9, 9, 9, 9):  // Quad9
    case IP4(149, 112, 112, 112):
    case IP4(208, 67, 222, 222):  // OpenDNS
    case IP4(208, 67, 220, 220):
    case IP4(94, 140, 14, 14):  // AdGuard
    case IP4(94, 140, 15, 15):
    case IP4(223, 5, 5, 5):  // AliDNS
    case IP4(223, 6, 6, 6):
    case IP4(1, 12, 12, 12):  // DNSPod
    case IP4(120, 53, 53, 53):
    case IP4(119, 29, 29, 29):
        return true;
    default:
        return false;
    }
}

static __always_inline bool dns_guard_resolver6(const struct in6_addr *ip) {
    u32 a = bpf_ntohl(ip->in6_u.u6_addr32[0]), b = bpf_ntohl(ip->in6_u.u6_addr32[1]);
    u32 c = bpf_ntohl(ip->in6_u.u6_addr32[2]), d = bpf_ntohl(ip->in6_u.u6_addr32[3]);

    switch (a) {
    case 0x20014860:  // Google
        return b == 0x48600000 && c == 0 && (d == 0x8888 || d == 0x8844);
    case 0x26064700:  // Cloudflare
        return b == 0x47000000 && c == 0 &&
               (d == 0x1111 || d == 0x1001 || d == 0x1112 || d == 0x1002 || d == 0x1113 ||
                d == 0x1003);
    case 0x262000fe:  // Quad9
        return b == 0 && c == 0 && (d == 0xfe || d == 0x9);
    case 0x26200119:  // OpenDNS
        return (b == 0x00350000 || b == 0x00530000) && c == 0 && (d == 0x35 || d == 0x53);
    case 0x2a1050c0:  // AdGuard
        return b == 0 && c == 0 && (d == 0x0ad100ff || d == 0x0ad200ff);
    case 0x24003200:  // AliDNS
        return (b == 0 || b == 0xbaba0000) && c == 0 && d == 1;
    default:
        return false;
    }
}

static __always_inline enum dns_guard_action dns_guard_port(u32 flags, u8 l4_protocol, u16 port) {
    if (l4_protocol != IPPROTO_TCP && l4_protocol != IPPROTO_UDP) return DNS_GUARD_NONE;
    if (port == 53) return flags & DNS_GUARD_REDIRECT_PLAIN ? DNS_GUARD_LOCAL : DNS_GUARD_NONE;
    if (!(flags & DNS_GUARD_BLOCK_ENCRYPTED)) return DNS_GUARD_NONE;
    // DoT and DoQ share this port.
    return port == 853 ? DNS_GUARD_DROP : DNS_GUARD_NONE;
}

static __always_inline bool dns_guard_web_port(u32 flags, u8 l4_protocol, u16 port) {
    return (flags & DNS_GUARD_BLOCK_ENCRYPTED) && port == 443 &&
           (l4_protocol == IPPROTO_TCP || l4_protocol == IPPROTO_UDP);
}

static __noinline int dns_guard4(u32 flags, const struct route4_context *context) {
    if (!context) return DNS_GUARD_NONE;
    u32 ip = bpf_ntohl(context->daddr);
    u16 port = bpf_ntohs(context->dport);

    if (dns_guard_web_port(flags, context->l4_protocol, port))
        return dns_guard_resolver4(ip) ? DNS_GUARD_DROP : DNS_GUARD_NONE;
    enum dns_guard_action action = dns_guard_port(flags, context->l4_protocol, port);
    if (action == DNS_GUARD_NONE || !dns_guard_public4(ip)) return DNS_GUARD_NONE;

    // This host and routed LANs may use public addresses.
    struct route4_lan_key key = {.prefixlen = 32, .addr = context->daddr};
    const struct route4_lan_info *lan = bpf_map_lookup_elem(&rt4_lan_map, &key);
    if (lan && (lan->route_type != ROUTE_TYPE_WAN || lan->addr == context->daddr))
        return DNS_GUARD_NONE;
    return action;
}

static __noinline int dns_guard6(u32 flags, const struct route6_context *context) {
    if (!context) return DNS_GUARD_NONE;
    u16 port = bpf_ntohs(context->dport);

    if (dns_guard_web_port(flags, context->l4_protocol, port))
        return dns_guard_resolver6(&context->daddr) ? DNS_GUARD_DROP : DNS_GUARD_NONE;
    enum dns_guard_action action = dns_guard_port(flags, context->l4_protocol, port);
    // Only 2000::/3 is public.
    if (action == DNS_GUARD_NONE || (context->daddr.in6_u.u6_addr8[0] & 0xe0) != 0x20)
        return DNS_GUARD_NONE;

    struct route6_lan_key key = {.prefixlen = 128};
    COPY_ADDR_FROM(key.addr.in6_u.u6_addr8, context->daddr.in6_u.u6_addr8);
    const struct route6_lan_info *lan = bpf_map_lookup_elem(&rt6_lan_map, &key);
    if (lan &&
        (lan->route_type != ROUTE_TYPE_WAN || ip_addr_equal_in6(&lan->addr, &context->daddr)))
        return DNS_GUARD_NONE;
    return action;
}

// `flags` comes from dns_guard_flags() and is not zero.
static __always_inline int dns_guard_check4(u32 flags, const struct route4_context *context,
                                            const void *data, const void *data_end) {
    int action = dns_guard4(flags, context);
    return action != DNS_GUARD_NONE && dns_guard_exempt(data, data_end) ? DNS_GUARD_NONE : action;
}

static __always_inline int dns_guard_check6(u32 flags, const struct route6_context *context,
                                            const void *data, const void *data_end) {
    int action = dns_guard6(flags, context);
    return action != DNS_GUARD_NONE && dns_guard_exempt(data, data_end) ? DNS_GUARD_NONE : action;
}

#undef IP4

#endif /* __LD_LAN_DNS_GUARD_H__ */
