package client

import (
	"errors"
	"testing"
	"time"
)

// Only an IPv6 literal failing with an IPv6-connectivity error is the
// expected, suppressible case; the same errno on an IPv4 target is real.
func TestIsExpectedIPv6Failure(t *testing.T) {
	unreachable := errors.New("dial udp: connect: network is unreachable")
	if !isExpectedIPv6Failure("2001:db8::1", unreachable) {
		t.Fatal("IPv6 literal + unreachable must be the expected case")
	}
	if isExpectedIPv6Failure("10.9.9.9", unreachable) {
		t.Fatal("an IPv4 routing failure must not be suppressed")
	}
	if isExpectedIPv6Failure("example.com", unreachable) {
		t.Fatal("a hostname failure must not be suppressed")
	}
}

func TestDNSQueryNameIsRootedForExplicitServer(t *testing.T) {
	if got := dnsQueryName("8.8.8.8", "www.example.com"); got != "www.example.com." {
		t.Fatalf("got %q, want the rooted name", got)
	}
	if got := dnsQueryName("", "www.example.com"); got != "www.example.com" {
		t.Fatalf("system resolver: got %q, want the name unchanged", got)
	}
	if got := dnsQueryName("8.8.8.8", "www.example.com."); got != "www.example.com." {
		t.Fatalf("already rooted: got %q", got)
	}
}

func TestAdaptiveProbeTimeoutBounds(t *testing.T) {
	if got := adaptiveProbeTimeout(time.Millisecond); got != minAdaptiveProbeTimeout {
		t.Fatalf("1ms RTT -> %v, want the %v floor", got, minAdaptiveProbeTimeout)
	}
	if got := adaptiveProbeTimeout(100 * time.Millisecond); got != 400*time.Millisecond {
		t.Fatalf("100ms RTT -> %v, want 400ms", got)
	}
	if got := adaptiveProbeTimeout(time.Second); got != mtuProbeTimeout {
		t.Fatalf("1s RTT -> %v, want the %v cap", got, mtuProbeTimeout)
	}
}

// A non-timeout probe error must abort the search with the real cause
// rather than shrink the range as if the size were too large.
func TestSearchPathMTUSurfacesRealErrors(t *testing.T) {
	refused := errors.New("read: connection refused")
	probe := func(mtu int) (bool, error) { return false, refused }
	if _, err := searchPathMTU(probe, 576, 1500, 1500); !errors.Is(err, refused) {
		t.Fatalf("got %v, want the connection-refused error", err)
	}
}
