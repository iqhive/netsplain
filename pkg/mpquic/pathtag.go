package mpquic

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"time"
)

// tagTokenLen is the length of a connection's random token.
const tagTokenLen = 16

// tagFirstByte has the QUIC fixed bit and the long-header bit clear (see
// above); tagMagic and tagVersion follow it.
const (
	tagFirstByte = 0x0e
	tagVersion   = 1
)

var tagMagic = []byte("nsptag")

// tagHeaderLen is the fixed part: first byte, magic, version, token and the
// address length byte.
var tagHeaderLen = 1 + len(tagMagic) + 1 + tagTokenLen + 1

// pathToken is a connection's tag token.
type pathToken [tagTokenLen]byte

// newPathToken returns a random token.
func newPathToken() pathToken {
	var t pathToken
	_, _ = rand.Read(t[:])
	return t
}

// String is the token as the init line carries it (lower-case hex).
func (t pathToken) String() string { return hex.EncodeToString(t[:]) }

// parsePathToken parses String's form.
func parsePathToken(s string) (pathToken, bool) {
	var t pathToken
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != tagTokenLen {
		return t, false
	}
	copy(t[:], b)
	return t, t != pathToken{}
}

// marshalPathTag builds the tag datagram for token and the client's local
// tuple.
func marshalPathTag(token pathToken, local netip.AddrPort) []byte {
	addr := local.String()
	b := make([]byte, 0, tagHeaderLen+len(addr))
	b = append(b, tagFirstByte)
	b = append(b, tagMagic...)
	b = append(b, tagVersion)
	b = append(b, token[:]...)
	b = append(b, byte(len(addr)))
	return append(b, addr...)
}

// isPathTag reports whether b looks like a tag (first byte and magic), the
// cheap test run on every datagram a listener reads.
func isPathTag(b []byte) bool {
	return len(b) > len(tagMagic) && b[0] == tagFirstByte && bytes.Equal(b[1:1+len(tagMagic)], tagMagic)
}

// parsePathTag decodes a tag; ok is false for anything malformed or of
// another version.
func parsePathTag(b []byte) (token pathToken, local netip.AddrPort, ok bool) {
	if len(b) < tagHeaderLen || !isPathTag(b) || b[1+len(tagMagic)] != tagVersion {
		return token, local, false
	}
	p := 1 + len(tagMagic) + 1
	copy(token[:], b[p:p+tagTokenLen])
	p += tagTokenLen
	n := int(b[p])
	p++
	if len(b) != p+n {
		return token, local, false
	}
	ap, err := netip.ParseAddrPort(string(b[p:]))
	if err != nil || token == (pathToken{}) {
		return token, local, false
	}
	return token, unmapAP(ap), true
}

// tagKey is one tag's connection token and the tuple it arrived from.
type tagKey struct {
	token  pathToken
	remote netip.AddrPort
}

// tagEntry is what a tag said: the client's local tuple, and when it last
// arrived (Unix nanoseconds, for sweeping).
type tagEntry struct {
	local netip.AddrPort
	at    int64
}

// takeTag records b when it is a tag received from addr and reports
// whether it was one (a listener only; the caller then drops the datagram
// so mp-quic-go never sees it). A malformed tag is dropped too: the magic
// already marks it as netsplain's, and the Transport would drop it anyway.
func (s *socket) takeTag(b []byte, addr net.Addr) bool {
	if !s.tagSink || !isPathTag(b) {
		return false
	}
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return true
	}
	token, local, ok := parsePathTag(b)
	if !ok {
		return true
	}
	k := tagKey{token: token, remote: unmapAP(ua.AddrPort())}
	e := &tagEntry{local: local, at: time.Now().UnixNano()}
	if _, loaded := s.tags.Load(k); loaded {
		s.tags.Store(k, e)
		return true
	}
	if s.ntags.Load() >= maxFlows {
		s.makeTagRoom()
	}
	if _, loaded := s.tags.LoadOrStore(k, e); !loaded {
		s.ntags.Add(1)
	}
	return true
}

// makeTagRoom makes room in a full table of tags. A tag is a client's when
// its token is too: one with a made-up token can come from any address.
func (s *socket) makeTagRoom() {
	clients := map[tagKey]bool{}
	for _, c := range s.clients() {
		clients[c] = true
	}
	s.makeRoom(&s.tags, &s.ntags,
		func(k any) bool { return clients[k.(tagKey)] },
		func(v any) int64 { return v.(*tagEntry).at })
}

// tagged returns the client tuples the tags of token named, by the remote
// tuple they arrived from.
func (s *socket) tagged(token pathToken) map[netip.AddrPort]netip.AddrPort {
	out := map[netip.AddrPort]netip.AddrPort{}
	s.tags.Range(func(k, v any) bool {
		if key := k.(tagKey); key.token == token {
			out[key.remote] = v.(*tagEntry).local
		}
		return true
	})
	return out
}

// forgetTags drops token's tags (its connection is over).
func (s *socket) forgetTags(token pathToken) {
	s.tags.Range(func(k, v any) bool {
		if k.(tagKey).token == token && s.tags.CompareAndDelete(k, v) {
			s.ntags.Add(-1)
		}
		return true
	})
}

// sweepTags drops tags older than flowIdleTimeout whose connection never
// claimed them (a client that sent no init, or a stray tag).
func (s *socket) sweepTags(now time.Time) {
	cutoff := now.Add(-flowIdleTimeout).UnixNano()
	s.tags.Range(func(k, v any) bool {
		if v.(*tagEntry).at < cutoff && s.tags.CompareAndDelete(k, v) {
			s.ntags.Add(-1)
		}
		return true
	})
}

// sendPathTags sends one tag from every local address of a client socket
// to server, through WriteMsgUDP like the connection's own packets: with
// several addresses the source is chosen by packet info, otherwise the
// socket is bound to the one address. Errors are ignored: a tag that is
// not delivered only leaves its path to the exact-tuple match.
func (s *socket) sendPathTags(token pathToken, server netip.AddrPort) {
	dst := net.UDPAddrFromAddrPort(server)
	locals := s.locals
	if len(locals) == 0 {
		locals = []netip.Addr{s.bound}
	}
	for _, a := range locals {
		if !a.IsValid() || a.IsUnspecified() {
			continue
		}
		var oob []byte
		if len(s.locals) > 1 {
			oob = appendSource(nil, a)
		}
		_, _, _ = s.WriteMsgUDP(marshalPathTag(token, netip.AddrPortFrom(a, s.port)), oob, dst)
	}
}
