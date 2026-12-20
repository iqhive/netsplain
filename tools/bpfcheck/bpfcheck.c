/* SPDX-License-Identifier: Apache-2.0 */
/*
 * bpfcheck says whether this host can run netsplain's eBPF kernel tests
 * (pkg/bpfmetrics, NETSPLAIN_REQUIRE_BPF=1). It asks the kernel for what
 * the collectors use, and nothing more: the bpf() syscall, kernel BTF for
 * CO-RE, their map types, a raw tracepoint program that calls
 * bpf_probe_read_kernel, each tracepoint the collectors attach to, and an
 * XDP program attached through a BPF link. The XDP check runs on the
 * loopback interface of a network namespace of its own, so no interface of
 * the host is touched. Everything it loads goes away when it exits.
 *
 * Build: cc -O2 -Wall -Wextra -o bpfcheck bpfcheck.c (or make bpfcheck)
 * Run as the tests run, usually as root: sudo ./bpfcheck
 *
 * Exit status: 0 when every check passed, 1 when one failed (eBPF is not
 * usable here: the tests should be skipped), 2 when it was called wrongly.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A GPL-compatible licence string, as probes.c declares: the kernel offers
 * bpf_probe_read_kernel to such programs only. */
#define LICENSE "Dual MIT/GPL"

static char verifier_log[16384];
static int failed;

static void report(int ok, const char *check, const char *detail)
{
	printf("%-5s %s%s%s\n", ok ? "ok" : "FAIL", check, detail[0] ? ": " : "", detail);
	if (!ok)
		failed = 1;
}

/* fail reports a refused call with the reason the kernel gave. */
static void fail(const char *check, int err)
{
	char detail[256];
	const char *hint = "";

	if (err == EPERM || err == EACCES)
		hint = " (run as root, or with CAP_BPF, CAP_PERFMON and CAP_NET_ADMIN)";
	else if (err == ENOSYS)
		hint = " (this kernel has no bpf() syscall)";
	snprintf(detail, sizeof(detail), "%s%s", strerror(err), hint);
	report(0, check, detail);
}

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr)
{
	return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

#define INSN(c, d, s, o, i) ((struct bpf_insn){ .code = (c), .dst_reg = (d), .src_reg = (s), .off = (o), .imm = (i) })
#define MOV_IMM(d, i) INSN(BPF_ALU64 | BPF_MOV | BPF_K, d, 0, 0, i)
#define MOV_REG(d, s) INSN(BPF_ALU64 | BPF_MOV | BPF_X, d, s, 0, 0)
#define ADD_IMM(d, i) INSN(BPF_ALU64 | BPF_ADD | BPF_K, d, 0, 0, i)
#define CALL(f) INSN(BPF_JMP | BPF_CALL, 0, 0, 0, f)
#define EXIT() INSN(BPF_JMP | BPF_EXIT, 0, 0, 0, 0)

/* load loads a program and returns its descriptor, or -1 with errno set.
 * A refused program is loaded again with the verifier's log, which goes to
 * stderr. */
static int load(enum bpf_prog_type type, const struct bpf_insn *insns, size_t n)
{
	union bpf_attr attr;
	int fd, err;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = type;
	attr.insns = (uint64_t)(uintptr_t)insns;
	attr.insn_cnt = (uint32_t)n;
	attr.license = (uint64_t)(uintptr_t)LICENSE;
	fd = sys_bpf(BPF_PROG_LOAD, &attr);
	if (fd >= 0)
		return fd;
	err = errno;
	attr.log_buf = (uint64_t)(uintptr_t)verifier_log;
	attr.log_size = sizeof(verifier_log);
	attr.log_level = 1;
	verifier_log[0] = '\0';
	fd = sys_bpf(BPF_PROG_LOAD, &attr);
	if (fd >= 0) {
		close(fd);
	} else if (verifier_log[0] != '\0') {
		fprintf(stderr, "verifier log:\n%s\n", verifier_log);
	}
	errno = err;
	return -1;
}

/* check_syscall loads the smallest program there is. When this fails,
 * nothing else can work. */
static int check_syscall(void)
{
	const struct bpf_insn prog[] = { MOV_IMM(BPF_REG_0, 0), EXIT() };
	int fd = load(BPF_PROG_TYPE_SOCKET_FILTER, prog, sizeof(prog) / sizeof(prog[0]));

	if (fd < 0) {
		fail("bpf() loads a program", errno);
		return 0;
	}
	close(fd);
	report(1, "bpf() loads a program", "");
	return 1;
}

/* check_btf looks for the kernel's own type information, which CO-RE
 * relocates the collectors' field reads against. */
static void check_btf(void)
{
	const char *path = "/sys/kernel/btf/vmlinux";
	unsigned char magic[2];
	int fd = open(path, O_RDONLY);

	if (fd < 0) {
		char detail[256];
		snprintf(detail, sizeof(detail), "%s: %s (the kernel needs CONFIG_DEBUG_INFO_BTF)", path, strerror(errno));
		report(0, "kernel BTF", detail);
		return;
	}
	if (read(fd, magic, sizeof(magic)) != (ssize_t)sizeof(magic) ||
	    !((magic[0] == 0x9f && magic[1] == 0xeb) || (magic[0] == 0xeb && magic[1] == 0x9f)))
		report(0, "kernel BTF", "/sys/kernel/btf/vmlinux is not BTF");
	else
		report(1, "kernel BTF", path);
	close(fd);
}

static void check_map(const char *name, enum bpf_map_type type, uint32_t key, uint32_t value)
{
	union bpf_attr attr;
	char check[64];
	int fd;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = type;
	attr.key_size = key;
	attr.value_size = value;
	attr.max_entries = 1;
	snprintf(check, sizeof(check), "%s map", name);
	fd = sys_bpf(BPF_MAP_CREATE, &attr);
	if (fd < 0) {
		fail(check, errno);
		return;
	}
	close(fd);
	report(1, check, "");
}

/* The tracepoints probes.c attaches to. */
static const char *const tracepoints[] = {
	"tcp_probe", "tcp_retransmit_skb", "net_dev_queue",
	"qdisc_dequeue", "net_dev_start_xmit", "kfree_skb",
};

/* check_tracepoints loads a raw tracepoint program that reads kernel
 * memory, as the collectors do, and attaches it to each of their
 * tracepoints in turn. */
static void check_tracepoints(void)
{
	const struct bpf_insn prog[] = {
		MOV_REG(BPF_REG_1, BPF_REG_10),
		ADD_IMM(BPF_REG_1, -8),
		MOV_IMM(BPF_REG_2, 8),
		MOV_IMM(BPF_REG_3, 0),
		CALL(BPF_FUNC_probe_read_kernel),
		MOV_IMM(BPF_REG_0, 0),
		EXIT(),
	};
	int fd = load(BPF_PROG_TYPE_RAW_TRACEPOINT, prog, sizeof(prog) / sizeof(prog[0]));
	size_t i;

	if (fd < 0) {
		int err = errno;
		if (err == EINVAL)
			report(0, "raw tracepoint program with bpf_probe_read_kernel", "refused (it needs Linux 5.5 or later)");
		else
			fail("raw tracepoint program with bpf_probe_read_kernel", err);
		return;
	}
	report(1, "raw tracepoint program with bpf_probe_read_kernel", "");
	for (i = 0; i < sizeof(tracepoints) / sizeof(tracepoints[0]); i++) {
		union bpf_attr attr;
		char check[96];
		int link;

		memset(&attr, 0, sizeof(attr));
		attr.raw_tracepoint.name = (uint64_t)(uintptr_t)tracepoints[i];
		attr.raw_tracepoint.prog_fd = (uint32_t)fd;
		snprintf(check, sizeof(check), "tracepoint %s", tracepoints[i]);
		link = sys_bpf(BPF_RAW_TRACEPOINT_OPEN, &attr);
		if (link < 0) {
			fail(check, errno);
			continue;
		}
		close(link);
		report(1, check, "");
	}
	close(fd);
}

/* check_xdp attaches an XDP program that passes every packet, in generic
 * mode through a BPF link as the collector does, to the loopback interface
 * of a new network namespace. It leaves this process in that namespace, so
 * it runs last. */
static void check_xdp(void)
{
	const struct bpf_insn prog[] = { MOV_IMM(BPF_REG_0, XDP_PASS), EXIT() };
	union bpf_attr attr;
	unsigned int ifindex;
	int fd, link;

	if (unshare(CLONE_NEWNET) != 0) {
		fail("XDP link (in a new network namespace)", errno);
		return;
	}
	ifindex = if_nametoindex("lo");
	if (ifindex == 0) {
		fail("XDP link (finding lo)", errno);
		return;
	}
	fd = load(BPF_PROG_TYPE_XDP, prog, sizeof(prog) / sizeof(prog[0]));
	if (fd < 0) {
		fail("XDP program", errno);
		return;
	}
	memset(&attr, 0, sizeof(attr));
	attr.link_create.prog_fd = (uint32_t)fd;
	attr.link_create.target_ifindex = ifindex;
	attr.link_create.attach_type = BPF_XDP;
	attr.link_create.flags = XDP_FLAGS_SKB_MODE;
	link = sys_bpf(BPF_LINK_CREATE, &attr);
	if (link < 0) {
		int err = errno;
		if (err == EINVAL)
			report(0, "XDP link", "refused (XDP links need Linux 5.9 or later)");
		else
			fail("XDP link", err);
	} else {
		report(1, "XDP link", "generic mode, on lo of a new network namespace");
		close(link);
	}
	close(fd);
}

int main(int argc, char **argv)
{
	if (argc > 1) {
		fprintf(stderr, "usage: %s\n"
				"Checks that this host can run netsplain's eBPF kernel tests.\n"
				"Exit status 0: it can; 1: it cannot (the reasons are printed).\n",
			argv[0]);
		return 2;
	}
	if (check_syscall()) {
		check_btf();
		/* The map types probes.c declares; an array also holds its
		 * global variables. */
		check_map("array", BPF_MAP_TYPE_ARRAY, 4, 8);
		check_map("hash", BPF_MAP_TYPE_HASH, 8, 8);
		check_map("LRU hash", BPF_MAP_TYPE_LRU_HASH, 8, 8);
		check_map("per-CPU hash", BPF_MAP_TYPE_PERCPU_HASH, 8, 8);
		check_map("per-CPU array", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8);
		check_tracepoints();
		check_xdp();
	}
	printf("eBPF %s\n", failed ? "is not usable here" : "is usable here");
	return failed;
}
