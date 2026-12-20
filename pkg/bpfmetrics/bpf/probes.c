/* SPDX-License-Identifier: MIT */
/* In-kernel collectors for --use-bpf. Every program keeps only the flows
 * between this host and one server address on the run's test ports, in the
 * network namespace netsplain runs in, and only adds to bounded maps. */
#include "kernel.h"

/* Set by the loader before the programs are loaded; the verifier then
 * treats them as constants and drops the branches they rule out. */
const volatile __be32 server_addr[4]; /* IPv4 as ::ffff:a.b.c.d */
const volatile __u16 server_family;
const volatile __u32 netns_inum; /* 0: the kernel has no network namespaces */
const volatile __u8 retransmit_has_err;
const volatile __u8 drop_has_reason;
const volatile __u8 drop_has_rx_sk;
const volatile __u32 drop_reason_consumed;
const volatile __u8 xdp_no_eth;

#define HIST_SLOTS 32

struct hist {
	__u64 count;
	__u64 sum_ns;
	__u64 min_ns;
	__u64 max_ns;
	__u64 slots[HIST_SLOTS];
};

struct queue_stats {
	__u64 queued;
	struct hist delay;
};

struct retransmits {
	__u64 syn;
	__u64 fast_recovery;
	__u64 loss_recovery;
	__u64 other;
};

struct queued_buffer {
	__u64 at;
	__u64 segs;
};

struct port_key {
	__be16 port;
	__u16 proto;
};

/* port_seen is what showed up on a test port. Connections whose packets
 * never did have them translated or encrypted on the way. */
struct port_seen {
	__u8 answered; /* a TCP socket of this host got a packet from the server */
	__u8 queued;   /* a packet to the server was handed to an interface */
	__u8 xdp;      /* a frame from the server reached the XDP program */
};

struct flow_key {
	__be16 server_port;
	__be16 local_port;
	__u32 proto;
};

struct flow_state {
	__u32 srtt_us;
	__u32 mdev_us;
};

struct drop_key {
	__u32 reason;
	__u16 proto;
	__u16 to_server;
};

struct drop_stats {
	__u64 events;
	__u64 packets;
};

struct drop_misses {
	__u64 unattributed;
	__u64 untracked;
};

struct xdp_stats {
	__u64 packets;
	__u64 bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16);
	__type(key, struct port_key);
	__type(value, struct port_seen);
} test_ports SEC(".maps");

/* flows holds flows seen on a socket or device of this namespace. A
 * packet whose own namespace can no longer be read is attributed by it. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct flow_key);
	__type(value, struct flow_state);
} flows SEC(".maps");

/* pending holds when each packet buffer was handed to a queue discipline,
 * by the buffer's address. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct queued_buffer);
} pending SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct hist);
} rtt SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct retransmits);
} retrans SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 16);
	__type(key, __u32); /* ifindex */
	__type(value, struct queue_stats);
} queues SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 256);
	__type(key, struct drop_key);
	__type(value, struct drop_stats);
} drops SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct drop_misses);
} drop_miss SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_stats);
} xdp_rx SEC(".maps");

static const struct queue_stats zero_queue;

/* An interrupt can run the same program on the same CPU halfway through an
 * update, so even per-CPU counters are added to atomically. */
static __always_inline void add(__u64 *counter, __u64 n)
{
	__sync_fetch_and_add(counter, n);
}

static __always_inline __u32 log2_u64(__u64 v)
{
	__u32 r = 0;

	if (v >> 32) { v >>= 32; r += 32; }
	if (v >> 16) { v >>= 16; r += 16; }
	if (v >> 8) { v >>= 8; r += 8; }
	if (v >> 4) { v >>= 4; r += 4; }
	if (v >> 2) { v >>= 2; r += 2; }
	if (v >> 1) r += 1;
	return r;
}

/* Slot 0 counts values under 1 us, slot n those from 2^(n-1) us up to
 * 2^n us, and the last slot everything above. */
static __always_inline void observe(struct hist *h, __u64 ns)
{
	__u64 us = ns / 1000;
	__u32 slot = us ? log2_u64(us) + 1 : 0;

	if (slot >= HIST_SLOTS)
		slot = HIST_SLOTS - 1;
	if (!h->count || ns < h->min_ns)
		h->min_ns = ns;
	if (ns > h->max_ns)
		h->max_ns = ns;
	add(&h->slots[slot], 1);
	add(&h->sum_ns, ns);
	add(&h->count, 1);
}

static __always_inline int is_server(const __be32 *addr)
{
	return addr[0] == server_addr[0] && addr[1] == server_addr[1] &&
	       addr[2] == server_addr[2] && addr[3] == server_addr[3];
}

/* test_port returns the port's entry, or 0 when it is not a test port. */
static __always_inline struct port_seen *test_port(__be16 port, __u32 proto)
{
	struct port_key key = { .port = port, .proto = proto };

	return bpf_map_lookup_elem(&test_ports, &key);
}

static __always_inline __u32 sock_netns(struct sock *sk)
{
	struct net *net;

	if (!netns_inum)
		return 0;
	net = READ(sk, __sk_common.skc_net.net);
	return net ? READ(net, ns.inum) : 0;
}

static __always_inline __u32 dev_netns(struct net_device *dev)
{
	struct net *net;

	if (!netns_inum)
		return 0;
	net = READ(dev, nd_net.net);
	return net ? READ(net, ns.inum) : 0;
}

/* tcp_flow reports whether sk is this end of a test connection. The
 * server's own socket, on a loopback run, has the server as its source and
 * does not match. */
static __always_inline int tcp_flow(struct sock *sk, struct flow_key *f)
{
	__u16 family = READ(sk, __sk_common.skc_family);

	if (family == AF_INET) {
		if (server_family != AF_INET || READ(sk, __sk_common.skc_daddr) != server_addr[3])
			return 0;
	} else if (family == AF_INET6) {
		struct in6_addr daddr = READ(sk, __sk_common.skc_v6_daddr);

		if (!is_server(daddr.in6_u.u6_addr32))
			return 0;
	} else {
		return 0;
	}
	f->server_port = READ(sk, __sk_common.skc_dport);
	f->local_port = bpf_htons(READ(sk, __sk_common.skc_num));
	f->proto = IPPROTO_TCP;
	return test_port(f->server_port, IPPROTO_TCP) && sock_netns(sk) == netns_inum;
}

SEC("raw_tp/tcp_probe")
int netsplain_rtt(struct bpf_raw_tracepoint_args *ctx)
{
	struct sock *sk = (struct sock *)ctx->args[0];
	struct tcp_sock *tp = (struct tcp_sock *)sk;
	struct flow_key f = {};
	struct flow_state now = {}, *last;
	struct port_seen *port;
	struct hist *h;
	__u32 zero = 0;

	if (!tcp_flow(sk, &f))
		return 0;
	port = test_port(f.server_port, IPPROTO_TCP);
	if (port)
		port->answered = 1;
	now.srtt_us = READ(tp, srtt_us);
	now.mdev_us = READ(tp, mdev_us);
	if (!now.srtt_us)
		return 0;
	/* A receiver's segments carry no new RTT sample: without this a
	 * download would repeat the upload's last estimate per segment. */
	last = bpf_map_lookup_elem(&flows, &f);
	if (last && last->srtt_us == now.srtt_us && last->mdev_us == now.mdev_us)
		return 0;
	bpf_map_update_elem(&flows, &f, &now, BPF_ANY);
	h = bpf_map_lookup_elem(&rtt, &zero);
	if (h)
		observe(h, (__u64)now.srtt_us * 125); /* the kernel keeps 8 x srtt */
	return 0;
}

SEC("raw_tp/tcp_retransmit_skb")
int netsplain_retransmit(struct bpf_raw_tracepoint_args *ctx)
{
	struct sock *sk = (struct sock *)ctx->args[0];
	struct sk_buff *skb = (struct sk_buff *)ctx->args[1];
	struct tcp_skb_cb *cb = (void *)core_addr(skb->cb);
	struct flow_key f = {};
	struct retransmits *r;
	__u32 zero = 0, state;
	__u64 segs;

	/* Newer kernels also report attempts that were never sent. */
	if (retransmit_has_err && (int)ctx->args[2])
		return 0;
	if (!tcp_flow(sk, &f))
		return 0;
	r = bpf_map_lookup_elem(&retrans, &zero);
	if (!r)
		return 0;
	segs = READ(cb, tcp_gso_segs);
	if (!segs)
		segs = 1;
	if (READ(sk, __sk_common.skc_state) == TCP_SYN_SENT) {
		add(&r->syn, segs);
		return 0;
	}
	state = READ_BITS((struct inet_connection_sock *)sk, icsk_ca_state);
	if (state == TCP_CA_Recovery)
		add(&r->fast_recovery, segs);
	else if (state == TCP_CA_Loss)
		add(&r->loss_recovery, segs);
	else
		add(&r->other, segs);
	return 0;
}

struct packet {
	struct flow_key flow;
	__u32 to_server;
};

/* match_packet fills p when the addresses and ports are a test flow's. */
static __always_inline int match_packet(struct packet *p, const __be32 *saddr, const __be32 *daddr,
					__u32 proto, const struct ports *ports)
{
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return 0;
	p->flow.proto = proto;
	if (is_server(daddr) && test_port(ports->dest, proto)) {
		p->to_server = 1;
		p->flow.server_port = ports->dest;
		p->flow.local_port = ports->source;
		return 1;
	}
	if (is_server(saddr) && test_port(ports->source, proto)) {
		p->to_server = 0;
		p->flow.server_port = ports->source;
		p->flow.local_port = ports->dest;
		return 1;
	}
	return 0;
}

static __always_inline int skb_packet(struct sk_buff *skb, struct packet *p)
{
	unsigned char *head = READ(skb, head);
	__u32 nh = READ(skb, network_header);
	__u32 tail = READ(skb, tail);
	__be16 protocol = READ(skb, protocol);
	__be32 saddr[4] = {}, daddr[4] = {};
	struct ports ports = {};
	__u32 proto, th;

	/* 0 and 0xffff: no network header has been set. */
	if (!nh || nh == 0xffff)
		return 0;
	if (protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr ip = {};

		if (server_family != AF_INET || nh + sizeof(ip) > tail ||
		    bpf_probe_read_kernel(&ip, sizeof(ip), head + nh))
			return 0;
		/* Only the first fragment carries the ports. */
		if (ip.version_ihl >> 4 != 4 || (ip.frag_off & bpf_htons(0x1fff)))
			return 0;
		saddr[2] = daddr[2] = server_addr[2];
		saddr[3] = ip.saddr;
		daddr[3] = ip.daddr;
		proto = ip.protocol;
		th = nh + (ip.version_ihl & 0xf) * 4;
	} else if (protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr ip6 = {};

		if (server_family != AF_INET6 || nh + sizeof(ip6) > tail ||
		    bpf_probe_read_kernel(&ip6, sizeof(ip6), head + nh))
			return 0;
		if ((*(__u8 *)&ip6) >> 4 != 6)
			return 0;
		__builtin_memcpy(saddr, ip6.saddr, sizeof(saddr));
		__builtin_memcpy(daddr, ip6.daddr, sizeof(daddr));
		proto = ip6.nexthdr;
		th = nh + sizeof(ip6);
		if (proto == IPPROTO_FRAGMENT) {
			struct frag_hdr frag = {};

			if (th + sizeof(frag) > tail || bpf_probe_read_kernel(&frag, sizeof(frag), head + th))
				return 0;
			if (frag.frag_off & bpf_htons(0xfff8))
				return 0;
			proto = frag.nexthdr;
			th += sizeof(frag);
		}
	} else {
		return 0;
	}
	if (!is_server(saddr) && !is_server(daddr))
		return 0;
	if (th + sizeof(ports) > tail || bpf_probe_read_kernel(&ports, sizeof(ports), head + th))
		return 0;
	return match_packet(p, saddr, daddr, proto, &ports);
}

static __always_inline __u64 skb_segs(struct sk_buff *skb)
{
	struct skb_shared_info *shinfo = (struct skb_shared_info *)(READ(skb, head) + READ(skb, end));

	return READ(shinfo, gso_segs);
}

static __always_inline void leave_queue(struct sk_buff *skb, __u64 now)
{
	__u64 key = (__u64)skb, delay;
	struct queued_buffer *queued;
	struct packet p = {};
	struct queue_stats *q;
	struct net_device *dev;
	__u32 ifindex;
	int same;

	queued = bpf_map_lookup_elem(&pending, &key);
	if (!queued)
		return;
	/* The kernel frees a buffer it segments in software without a word to
	 * any of these tracepoints, so its entry stays. One of the segments,
	 * which were never queued themselves, can then get its address, but
	 * not its segment count. */
	same = queued->segs == skb_segs(skb);
	delay = now > queued->at ? now - queued->at : 0;
	bpf_map_delete_elem(&pending, &key);
	if (!same)
		return;
	/* The address can also come back as another flow's packet, or as the
	 * server's own in another namespace, where interface numbers start
	 * again. */
	if (!skb_packet(skb, &p))
		return;
	dev = READ(skb, dev);
	if (!dev || dev_netns(dev) != netns_inum)
		return;
	ifindex = READ(dev, ifindex);
	q = bpf_map_lookup_elem(&queues, &ifindex);
	if (q)
		observe(&q->delay, delay);
}

SEC("raw_tp/net_dev_queue")
int netsplain_queue(struct bpf_raw_tracepoint_args *ctx)
{
	struct sk_buff *skb = (struct sk_buff *)ctx->args[0];
	struct packet p = {};
	struct queue_stats *q;
	struct net_device *dev;
	struct flow_state seen = {};
	struct queued_buffer queued = {};
	struct port_seen *port;
	__u64 key = (__u64)skb;
	__u32 ifindex;

	if (!skb_packet(skb, &p))
		return 0;
	dev = READ(skb, dev);
	if (!dev || dev_netns(dev) != netns_inum)
		return 0;
	port = test_port(p.flow.server_port, p.flow.proto);
	if (port && p.to_server)
		port->queued = 1;
	if (!bpf_map_lookup_elem(&flows, &p.flow))
		bpf_map_update_elem(&flows, &p.flow, &seen, BPF_NOEXIST);
	ifindex = READ(dev, ifindex);
	q = bpf_map_lookup_elem(&queues, &ifindex);
	if (!q) {
		bpf_map_update_elem(&queues, &ifindex, &zero_queue, BPF_NOEXIST);
		q = bpf_map_lookup_elem(&queues, &ifindex);
		if (!q)
			return 0;
	}
	add(&q->queued, 1);
	queued.segs = skb_segs(skb);
	queued.at = bpf_ktime_get_ns();
	bpf_map_update_elem(&pending, &key, &queued, BPF_ANY);
	return 0;
}

/* A buffer segmented in software after it leaves the queue reaches the
 * driver as new buffers, so the queue's own exit is timed too. */
SEC("raw_tp/qdisc_dequeue")
int netsplain_dequeue(struct bpf_raw_tracepoint_args *ctx)
{
	struct sk_buff *skb = (struct sk_buff *)ctx->args[3];
	__u64 now = bpf_ktime_get_ns();
	int i;

	for (i = 0; i < 64 && skb; i++) {
		leave_queue(skb, now);
		skb = READ(skb, next);
	}
	return 0;
}

SEC("raw_tp/net_dev_start_xmit")
int netsplain_xmit(struct bpf_raw_tracepoint_args *ctx)
{
	leave_queue((struct sk_buff *)ctx->args[0], bpf_ktime_get_ns());
	return 0;
}

/* skb_netns returns the packet's namespace, or 0 when nothing left on the
 * buffer says. TCP and UDP reuse skb->dev while they queue a received
 * packet, so on that side it only counts when it is the device the packet
 * arrived on. */
static __always_inline __u32 skb_netns(struct sk_buff *skb, struct sock *rx_sk, int to_server)
{
	struct net_device *dev;
	struct sock *sk = rx_sk;

	if (!sk)
		sk = READ(skb, sk);
	if (sk)
		return sock_netns(sk);
	dev = READ(skb, dev);
	if (!dev || (!to_server && READ(dev, ifindex) != READ(skb, skb_iif)))
		return 0;
	return dev_netns(dev);
}

SEC("raw_tp/kfree_skb")
int netsplain_drop(struct bpf_raw_tracepoint_args *ctx)
{
	struct sk_buff *skb = (struct sk_buff *)ctx->args[0];
	struct sock *rx_sk = 0;
	struct drop_key key = {};
	struct drop_stats *d, none = {};
	struct drop_misses *miss;
	struct packet p = {};
	__u32 zero = 0, netns;
	__u64 address = (__u64)skb, segs;

	if (drop_has_reason) {
		key.reason = (__u32)ctx->args[2];
		if (drop_reason_consumed && key.reason == drop_reason_consumed)
			return 0;
	}
	if (drop_has_rx_sk)
		rx_sk = (struct sock *)ctx->args[3];
	if (!skb_packet(skb, &p))
		return 0;
	/* Dropped in the queue: the address is about to be used again. */
	bpf_map_delete_elem(&pending, &address);
	/* GRO chains received packets to the first one's buffer and marks them
	 * nohdr. They are freed after it: as drops, on kernels before 6.2, even
	 * when their data was delivered, and with its reason when it was
	 * dropped, though its segment count includes them. What this host
	 * sends is a clone, which never has the mark. */
	if (READ_BITS(skb, nohdr))
		return 0;
	miss = bpf_map_lookup_elem(&drop_miss, &zero);
	if (!miss)
		return 0;
	segs = skb_segs(skb);
	if (!segs)
		segs = 1;
	if (netns_inum) {
		netns = skb_netns(skb, rx_sk, p.to_server);
		if (netns && netns != netns_inum)
			return 0;
		/* What we send still names its device or socket, so a packet to
		 * the server without either was received by a server on this
		 * host, whose namespace may be another one. */
		if (!netns && (p.to_server || !bpf_map_lookup_elem(&flows, &p.flow))) {
			add(&miss->unattributed, segs);
			return 0;
		}
	}
	key.proto = p.flow.proto;
	key.to_server = p.to_server;
	d = bpf_map_lookup_elem(&drops, &key);
	if (!d) {
		bpf_map_update_elem(&drops, &key, &none, BPF_NOEXIST);
		d = bpf_map_lookup_elem(&drops, &key);
		if (!d) {
			add(&miss->untracked, segs);
			return 0;
		}
	}
	add(&d->events, 1);
	add(&d->packets, segs);
	return 0;
}

/* xdp_from_server returns the test port a frame came from, or 0. */
static __always_inline struct port_seen *xdp_from_server(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
	__be16 protocol;
	__u32 proto;
	void *th;

	if (xdp_no_eth) {
		if (data + 1 > end)
			return 0;
		protocol = *(__u8 *)data >> 4 == 4 ? bpf_htons(ETH_P_IP) : bpf_htons(ETH_P_IPV6);
	} else {
		struct ethhdr *eth = data;

		if ((void *)(eth + 1) > end)
			return 0;
		protocol = eth->h_proto;
		data = eth + 1;
		if (protocol == bpf_htons(ETH_P_8021Q)) {
			struct vlan_hdr *vlan = data;

			if ((void *)(vlan + 1) > end)
				return 0;
			protocol = vlan->proto;
			data = vlan + 1;
		}
	}
	if (protocol == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = data;

		if (server_family != AF_INET || (void *)(ip + 1) > end || ip->version_ihl >> 4 != 4 ||
		    ip->saddr != server_addr[3] || (ip->frag_off & bpf_htons(0x1fff)))
			return 0;
		proto = ip->protocol;
		th = data + (ip->version_ihl & 0xf) * 4;
	} else if (protocol == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = data;

		if (server_family != AF_INET6 || (void *)(ip6 + 1) > end || !is_server(ip6->saddr))
			return 0;
		proto = ip6->nexthdr;
		th = ip6 + 1;
		if (proto == IPPROTO_FRAGMENT) {
			struct frag_hdr *frag = th;

			if ((void *)(frag + 1) > end || (frag->frag_off & bpf_htons(0xfff8)))
				return 0;
			proto = frag->nexthdr;
			th = frag + 1;
		}
	} else {
		return 0;
	}
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP)
		return 0;
	if (th + sizeof(struct ports) > end)
		return 0;
	return test_port(((struct ports *)th)->source, proto);
}

SEC("xdp")
int netsplain_xdp(struct xdp_md *ctx)
{
	struct port_seen *port = xdp_from_server(ctx);
	struct xdp_stats *s;
	__u32 zero = 0;

	if (port) {
		port->xdp = 1;
		s = bpf_map_lookup_elem(&xdp_rx, &zero);
		if (s) {
			add(&s->packets, 1);
			add(&s->bytes, ctx->data_end - ctx->data);
		}
	}
	return XDP_PASS;
}

/* The source is MIT. The kernel offers its tracing helpers only to programs
 * that declare a GPL-compatible licence, and MIT code may be passed on under
 * the GPL, so the loaded object declares both. */
char _license[] SEC("license") = "Dual MIT/GPL";
