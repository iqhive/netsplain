/* SPDX-License-Identifier: MIT */
/* The kernel types, helpers and CO-RE macros probes.c needs, and no more.
 * Struct fields are relocated against the running kernel's BTF when the
 * program is loaded, so only names and nesting matter here, not layout. */
#ifndef NETSPLAIN_KERNEL_H
#define NETSPLAIN_KERNEL_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef __u16 __be16;
typedef __u32 __be32;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_htons(x) ((__be16)__builtin_bswap16((__u16)(x)))
#else
#define bpf_htons(x) ((__be16)(x))
#endif

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_PERCPU_HASH 5
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_ANY 0
#define BPF_NOEXIST 1

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)2;
static long (*const bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static __u64 (*const bpf_ktime_get_ns)(void) = (void *)5;
static long (*const bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;

#define core_addr(expr) ((const void *)__builtin_preserve_access_index(&(expr)))

/* READ returns p->field, or zero when the address cannot be read. */
#define READ(p, field)                                                       \
	({                                                                   \
		typeof((p)->field) __v = {};                                      \
		bpf_probe_read_kernel(&__v, sizeof(__v), core_addr((p)->field)); \
		__v;                                                         \
	})

/* enum bpf_field_info_kind, for __builtin_preserve_field_info. */
enum { FIELD_BYTE_OFFSET = 0, FIELD_BYTE_SIZE = 1, FIELD_LSHIFT_U64 = 4, FIELD_RSHIFT_U64 = 5 };

/* READ_BITS is READ for a bit field, whose place differs between kernels. */
#define READ_BITS(p, field)                                                               \
	({                                                                                \
		__u32 __off = __builtin_preserve_field_info((p)->field, FIELD_BYTE_OFFSET); \
		__u32 __size = __builtin_preserve_field_info((p)->field, FIELD_BYTE_SIZE);  \
		__u64 __v = 0;                                                            \
		if (__size <= sizeof(__v))                                                \
			bpf_probe_read_kernel((void *)&__v + BITS_PAD(__size), __size,    \
					      (const void *)(p) + __off);                 \
		__v <<= __builtin_preserve_field_info((p)->field, FIELD_LSHIFT_U64);      \
		__v >>= __builtin_preserve_field_info((p)->field, FIELD_RSHIFT_U64);      \
		__v;                                                                      \
	})
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define BITS_PAD(size) 0
#else
#define BITS_PAD(size) (8 - (size))
#endif

struct bpf_raw_tracepoint_args {
	__u64 args[0];
};

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};
#define XDP_PASS 2

/* Wire formats: fixed by the protocols, so not relocated. */
struct ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__be16 h_proto;
};

struct vlan_hdr {
	__be16 tci;
	__be16 proto;
};

struct iphdr {
	__u8 version_ihl;
	__u8 tos;
	__be16 tot_len;
	__be16 id;
	__be16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__be32 saddr;
	__be32 daddr;
};

struct ipv6hdr {
	__be32 flow;
	__be16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__be32 saddr[4];
	__be32 daddr[4];
};

struct frag_hdr {
	__u8 nexthdr;
	__u8 reserved;
	__be16 frag_off;
	__be32 identification;
};

struct ports {
	__be16 source;
	__be16 dest;
};

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_FRAGMENT 44
#define AF_INET 2
#define AF_INET6 10
#define TCP_SYN_SENT 2
#define TCP_CA_Recovery 3
#define TCP_CA_Loss 4

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)

struct ns_common {
	unsigned int inum;
};

struct net {
	struct ns_common ns;
};

typedef struct {
	struct net *net;
} possible_net_t;

struct in6_addr {
	union {
		__be32 u6_addr32[4];
	} in6_u;
};

struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	unsigned char skc_state;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
};

struct sock {
	struct sock_common __sk_common;
};

struct inet_connection_sock {
	__u8 icsk_ca_state : 5;
};

struct tcp_sock {
	__u32 srtt_us;
	__u32 mdev_us;
};

struct net_device {
	int ifindex;
	possible_net_t nd_net;
};

struct sk_buff {
	struct sk_buff *next;
	struct net_device *dev;
	struct sock *sk;
	char cb[48];
	int skb_iif;
	__u8 nohdr : 1;
	__be16 protocol;
	__u16 network_header;
	unsigned int tail;
	unsigned int end;
	unsigned char *head;
};

struct skb_shared_info {
	unsigned short gso_segs;
};

struct tcp_skb_cb {
	__u16 tcp_gso_segs;
};

#pragma clang attribute pop

#endif
