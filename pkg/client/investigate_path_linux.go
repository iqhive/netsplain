//go:build linux

package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/iqhive/netsplain/pkg/common"
)

var (
	// tfoWalkMaxTTL is the highest TTL probed.
	tfoWalkMaxTTL = 30
	// tfoWalkProbeTimeout is the wait per probe: below the kernel's 1 s
	// initial SYN retransmission timeout, so no probe is retransmitted
	// (and the TFO cookie cache never records a SYN loss for it).
	tfoWalkProbeTimeout = 900 * time.Millisecond
	// tfoWalkSilentStop ends the walk after this many consecutive silent
	// TTLs past the last answer.
	tfoWalkSilentStop = 3
)

// Walk probe variants (common.HopProbe.Variant).
const (
	walkPlainSYN       = "plain-syn"
	walkTFOSYN         = "tfo-syn"
	walkTFONoCookieSYN = "tfo-nocookie-syn"
)

var synWalkVariants = []string{walkPlainSYN, walkTFOSYN, walkTFONoCookieSYN}

// walkSupported reports whether this build can run the SYN walk.
func walkSupported() bool { return true }

// walkProbe is one probe's outcome plus what the hop table needs beyond
// common.HopProbe.
type walkProbe struct {
	common.HopProbe
	replyTTL int
	// sentData is the SYN payload length the kernel sent (0 for a plain
	// SYN or a TFO cookie request).
	sentData int
	fromDst  bool
	// dstTimeExceeded: a Time Exceeded came from the destination's
	// address. The destination host itself never sends one (a packet for
	// it is delivered, not forwarded), so this is a router that owns the
	// server's public address: a NAT port-forward in front of the server.
	dstTimeExceeded bool
}

// runSYNWalk walks TTL 1..tfoWalkMaxTTL towards dst:port with the three
// probe variants per TTL (in parallel, each on its own socket), until the
// destination answers, tfoWalkSilentStop TTLs in a row stay silent after
// the last answer, or ctx ends. It returns the hops and the bytes sent.
func runSYNWalk(ctx context.Context, dst net.IP, port int, payload []byte) ([]common.PathHop, int64, error) {
	if dst == nil {
		return nil, 0, errors.New("no destination address")
	}
	var hops []common.PathHop
	var traffic int64
	lastAnswer := 0
	for ttl := 1; ttl <= tfoWalkMaxTTL; ttl++ {
		if err := ctx.Err(); err != nil {
			return hops, traffic, err
		}
		probes := make([]walkProbe, len(synWalkVariants))
		var wg sync.WaitGroup
		for i, v := range synWalkVariants {
			wg.Add(1)
			go func(i int, v string) {
				defer wg.Done()
				probes[i] = synTTLProbe(ctx, dst, port, ttl, v, payload, tfoWalkProbeTimeout)
			}(i, v)
		}
		wg.Wait()
		for _, p := range probes {
			traffic += 60 + int64(p.sentData)
		}
		hop := assembleHop(ttl, dst, probes)
		hops = append(hops, hop)
		if hop.Destination {
			break
		}
		if hop.Addr != "" {
			lastAnswer = ttl
		}
		if ttl-lastAnswer >= tfoWalkSilentStop {
			break
		}
	}
	return hops, traffic, nil
}

// synTTLProbe sends one TTL-limited SYN of the given variant and waits for
// the SYN-ACK/RST of the destination or a router's ICMP error.
func synTTLProbe(ctx context.Context, dst net.IP, port, ttl int, variant string, payload []byte, timeout time.Duration) walkProbe {
	p := walkProbe{HopProbe: common.HopProbe{Variant: variant}}
	errOut := func(err error) walkProbe {
		p.Outcome, p.Error = "error", err.Error()
		return p
	}
	v6 := dst.To4() == nil
	family := unix.AF_INET
	if v6 {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return errOut(fmt.Errorf("socket: %w", err))
	}
	defer unix.Close(fd)

	var serr error
	set := func(level, opt, v int, what string) {
		if serr == nil {
			if err := unix.SetsockoptInt(fd, level, opt, v); err != nil {
				serr = fmt.Errorf("%s: %w", what, err)
			}
		}
	}
	switch {
	case v6:
		set(unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl, "IPV6_UNICAST_HOPS")
		set(unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1, "IPV6_RECVERR")
		set(unix.IPPROTO_IPV6, unix.IPV6_RECVHOPLIMIT, 1, "IPV6_RECVHOPLIMIT")

	default:
		set(unix.IPPROTO_IP, unix.IP_TTL, ttl, "IP_TTL")
		set(unix.IPPROTO_IP, unix.IP_RECVERR, 1, "IP_RECVERR")
		set(unix.IPPROTO_IP, unix.IP_RECVTTL, 1, "IP_RECVTTL")
	}
	if variant != walkPlainSYN {
		set(unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 1, "TCP_FASTOPEN_CONNECT")
	}
	if variant == walkTFONoCookieSYN {
		set(unix.IPPROTO_TCP, unix.TCP_FASTOPEN_NO_COOKIE, 1, "TCP_FASTOPEN_NO_COOKIE")
	}
	if serr != nil {
		return errOut(serr)
	}

	var sa unix.Sockaddr
	switch {
	case v6:
		s := &unix.SockaddrInet6{Port: port}
		copy(s.Addr[:], dst.To16())
		sa = s

	default:
		s := &unix.SockaddrInet4{Port: port}
		copy(s.Addr[:], dst.To4())
		sa = s
	}
	start := time.Now()
	cerr := unix.Connect(fd, sa)
	switch {
	case cerr == nil:

		if variant != walkPlainSYN {
			n, werr := unix.Write(fd, payload)
			if werr != nil && !errors.Is(werr, unix.EINPROGRESS) && !errors.Is(werr, unix.EAGAIN) {
				return errOut(fmt.Errorf("write: %w", werr))
			}
			p.sentData = max(n, 0)
		}
	case errors.Is(cerr, unix.EINPROGRESS):

	default:
		return errOut(fmt.Errorf("connect: %w", cerr))
	}

	deadline := start.Add(timeout)
	for {
		left := time.Until(deadline)
		if left <= 0 || ctx.Err() != nil {
			p.Outcome = "silent"
			return p
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		_, perr := unix.Poll(pfd, int(min(left, 100*time.Millisecond)/time.Millisecond)+1)
		if perr != nil && !errors.Is(perr, unix.EINTR) {
			return errOut(fmt.Errorf("poll: %w", perr))
		}
		rtt := millis(time.Since(start))
		if pfd[0].Revents&unix.POLLERR != 0 {
			if rep, quote, ok := readSYNProbeErrQueue(fd); ok {
				p.RTTMs = rtt
				p.applyErrQueue(rep, quote, dst)
				return p
			}
			soerr, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			p.RTTMs = rtt
			if unix.Errno(soerr) == unix.ECONNREFUSED {
				p.Outcome, p.Addr, p.fromDst = "rst", dst.String(), true
				return p
			}
			if soerr != 0 {
				return errOut(unix.Errno(soerr))
			}
		}
		if pfd[0].Revents&(unix.POLLOUT|unix.POLLHUP) != 0 {
			soerr, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
			if soerr == 0 && pfd[0].Revents&unix.POLLOUT != 0 {
				p.Outcome, p.Addr, p.RTTMs, p.fromDst = "synack", dst.String(), rtt, true

				_ = unix.SetsockoptLinger(fd, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1, Linger: 0})
				return p
			}
			if soerr != 0 {
				if unix.Errno(soerr) == unix.ECONNREFUSED {
					p.Outcome, p.Addr, p.RTTMs, p.fromDst = "rst", dst.String(), rtt, true
					return p
				}
				return errOut(unix.Errno(soerr))
			}
		}
	}
}

// errQueueReport is one MSG_ERRQUEUE message's control data.
type errQueueReport struct {
	ok       bool
	origin   uint8
	icmpType uint8
	icmpCode uint8
	errno    uint32
	offender net.IP
	// replyTTL is the TTL / hop limit the ICMP error arrived with.
	replyTTL int
}

// readSYNProbeErrQueue drains one error-queue message: its control data
// and the quoted bytes (which start at the quoted TCP header).
func readSYNProbeErrQueue(fd int) (errQueueReport, []byte, bool) {
	buf := make([]byte, 2048)
	oob := make([]byte, 512)
	n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if err != nil {
		return errQueueReport{}, nil, false
	}
	cmsgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return errQueueReport{}, nil, false
	}
	rep := parseErrQueueCmsgs(cmsgs)
	return rep, buf[:n], rep.ok
}

// sockExtendedErrLen is sizeof(struct sock_extended_err); the offender's
// sockaddr follows it (SO_EE_OFFENDER).
const sockExtendedErrLen = int(unsafe.Sizeof(unix.SockExtendedErr{}))

// parseErrQueueCmsgs decodes the IP_RECVERR / IPV6_RECVERR extended error
// (origin, ICMP type and code, offender address) and the IP_TTL /
// IPV6_HOPLIMIT of the ICMP error from an error-queue message's control
// messages.
func parseErrQueueCmsgs(cmsgs []unix.SocketControlMessage) errQueueReport {
	var rep errQueueReport
	for _, c := range cmsgs {
		switch {
		case (c.Header.Level == unix.SOL_IP && c.Header.Type == unix.IP_RECVERR) ||
			(c.Header.Level == unix.SOL_IPV6 && c.Header.Type == unix.IPV6_RECVERR):
			if len(c.Data) < sockExtendedErrLen {
				continue
			}
			rep.ok = true
			rep.errno = binary.NativeEndian.Uint32(c.Data[0:4])
			rep.origin = c.Data[4]
			rep.icmpType = c.Data[5]
			rep.icmpCode = c.Data[6]
			off := c.Data[sockExtendedErrLen:]
			if len(off) >= 2 {
				switch binary.NativeEndian.Uint16(off[0:2]) {
				case unix.AF_INET:
					if len(off) >= 8 {
						rep.offender = net.IP(append([]byte(nil), off[4:8]...))
					}
				case unix.AF_INET6:
					if len(off) >= 24 {
						rep.offender = net.IP(append([]byte(nil), off[8:24]...))
					}
				}
			}
		case (c.Header.Level == unix.SOL_IP && c.Header.Type == unix.IP_TTL) ||
			(c.Header.Level == unix.SOL_IPV6 && c.Header.Type == unix.IPV6_HOPLIMIT):
			if len(c.Data) >= 4 {
				rep.replyTTL = int(int32(binary.NativeEndian.Uint32(c.Data[0:4])))
			}
		}
	}
	return rep
}

// applyErrQueue fills the probe from an error-queue report and the quote.
func (p *walkProbe) applyErrQueue(rep errQueueReport, quote []byte, dst net.IP) {
	p.Outcome = "icmp"
	p.replyTTL = rep.replyTTL
	timeExceeded := (rep.origin == unix.SO_EE_ORIGIN_ICMP && rep.icmpType == 11) ||
		(rep.origin == unix.SO_EE_ORIGIN_ICMP6 && rep.icmpType == 3)
	if rep.offender != nil {
		p.Addr = rep.offender.String()

		p.fromDst = rep.offender.Equal(dst) && !timeExceeded
		p.dstTimeExceeded = rep.offender.Equal(dst) && timeExceeded
	}
	if rep.origin != unix.SO_EE_ORIGIN_ICMP && rep.origin != unix.SO_EE_ORIGIN_ICMP6 {
		p.Outcome = "error"
		p.Error = fmt.Sprintf("local error (origin %d): %v", rep.origin, unix.Errno(rep.errno))
		return
	}
	if !timeExceeded {
		p.Error = fmt.Sprintf("icmp type %d code %d (%v)", rep.icmpType, rep.icmpCode, unix.Errno(rep.errno))
	}
	p.QuoteLen = len(quote)
	if h, err := common.ParseTCPHeader(quote); err == nil {
		if h.PayloadLen > p.sentData {
			h.PayloadLen = p.sentData
		}
		p.Quoted = &h
		if h.Options != nil {
			fo := h.Options.FastOpen
			p.FastOpenOption = &fo
		}
	}
}

// assembleHop merges one TTL's probes into a hop: the answering address,
// the fastest RTT, the ICMP arrival TTL and notes on what the quotes show.
func assembleHop(ttl int, dst net.IP, probes []walkProbe) common.PathHop {
	hop := common.PathHop{TTL: ttl}
	addrs := map[string]bool{}
	var notes []string
	answered := map[string]bool{}
	shortQuote, natHop := false, false
	for _, p := range probes {
		hop.Probes = append(hop.Probes, p.HopProbe)
		switch p.Outcome {
		case "icmp", "synack", "rst":
		default:
			continue
		}
		answered[p.Variant] = true
		if p.fromDst {
			hop.Destination = true
		}
		if p.dstTimeExceeded {
			natHop = true
		}
		switch {
		case p.Variant != walkPlainSYN && rejectedByICMP(&p.HopProbe):

			notes = append(notes, fmt.Sprintf("%s rejected by %s (%s)", p.Variant, p.Addr, p.Error))
			if hop.Addr == "" {
				hop.Addr = p.Addr
			}

		case p.Addr != "":
			addrs[p.Addr] = true
			if hop.Addr == "" || p.Variant == walkPlainSYN {
				hop.Addr = p.Addr
			}
		}
		if p.RTTMs > 0 && (hop.RTTMs == 0 || p.RTTMs < hop.RTTMs) {
			hop.RTTMs = p.RTTMs
		}
		if p.replyTTL > 0 && (hop.ReplyTTL == 0 || p.Variant == walkPlainSYN) {
			hop.ReplyTTL = p.replyTTL
		}
		if p.Outcome == "icmp" && p.Quoted != nil && p.Quoted.Options == nil {
			shortQuote = true
		}
		if p.Outcome == "icmp" && p.Variant != walkPlainSYN && p.Quoted != nil && p.Quoted.Options != nil {
			if p.Variant == walkTFOSYN && !p.Quoted.Options.FastOpen {
				notes = append(notes, "TFO option missing from the quoted SYN")
			}
			if p.sentData > 0 && p.QuoteLen < fullQuoteLen && p.Quoted.PayloadLen >= 0 && p.Quoted.PayloadLen < p.sentData {
				notes = append(notes, fmt.Sprintf("SYN data truncated (%s quoted %d of %d bytes)", p.Variant, p.Quoted.PayloadLen, p.sentData))
			}
		}
	}
	if natHop && !hop.Destination {
		notes = append(notes, "answers with the server's address (NAT/port-forward in front of the server)")
	}
	if shortQuote {
		notes = append(notes, "8-byte quote")
	}
	if answered[walkPlainSYN] && len(answered) > 0 {
		for _, v := range []string{walkTFOSYN, walkTFONoCookieSYN} {
			if !answered[v] {
				for _, p := range probes {
					if p.Variant == v && p.Outcome == "silent" {
						notes = append(notes, v+" unanswered")
					}
				}
			}
		}
	}
	if len(addrs) > 1 {
		notes = append(notes, "probes answered from different addresses (per-flow paths)")
	}
	if hop.Destination && hop.Addr == "" {
		hop.Addr = dst.String()
	}
	for i, n := range notes {
		switch {
		case i == 0:
			hop.Note = n

		default:
			hop.Note += "; " + n
		}
	}
	return hop
}
