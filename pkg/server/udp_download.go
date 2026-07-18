package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"bitbucket.org/iqhive/iqlog/v3"
	"github.com/iqhive/netsplain/pkg/common"
)

// udpChallengeTTL is how long an issued download token stays redeemable. A
// client sends its Go within a few seconds of the challenge, so anything
// older is a stale or leaked token and must not be able to start a stream.
const udpChallengeTTL = 10 * time.Second

// udpDownloadDoneWait bounds how long the packet loop waits for a running
// sender to publish its End record after a Done. The loop holds the session
// lock meanwhile, so this must stay short; the sender notices a cancel
// within one pacing tick, far inside the bound.
const udpDownloadDoneWait = time.Second

// udpDownloadPhase is where a session's download stands. There is no
// "finished" phase: the sender publishes its End record by closing ended,
// which is the one hand-off from the sender back to the packet loop.
type udpDownloadPhase int

const (
	udpDownloadChallenged udpDownloadPhase = iota
	udpDownloadRunning
)

// errUDPDownloadCancelled is the cancel cause for a download ended by a Done
// or by the session going away, as opposed to the server stopping.
var errUDPDownloadCancelled = errors.New("udp download cancelled")

// udpDownloadState is the download leg attached to one UDP session. The
// packet loop owns it under sessionsMu; the sender goroutine only ever reads
// the grant, updates nothing but its own counters, and shares its outcome
// through the atomics and channel below, so it never needs the lock.
type udpDownloadState struct {
	phase udpDownloadPhase
	token uint64
	nonce uint64
	// secret is token||nonce in wire form so a Go, keepalive or Done is
	// checked with a single constant-time compare.
	secret [16]byte

	bandwidthMbps int
	packetSize    int
	durationSec   int
	issuedAt      time.Time
	// release returns the download slot; idempotent. It is nil while the
	// download is only challenged: a slot is an admission resource, so it
	// is taken at the Go, once the source has proved it can receive at the
	// address it claims, never at the request, whose source is unverified.
	release func()

	// lastKeepalive (UnixNano) is stored by the packet loop on every valid
	// keepalive and polled by the sender, which stops once it goes stale.
	lastKeepalive atomic.Int64
	ctx           context.Context
	cancel        context.CancelCauseFunc
	// end is written by the sender before it closes ended and read by the
	// packet loop only after ended, which orders the two without a lock.
	ended chan struct{}
	end   []byte
}

func (dl *udpDownloadState) matches(token, nonce uint64) bool {
	var got [16]byte
	binary.BigEndian.PutUint64(got[0:8], token)
	binary.BigEndian.PutUint64(got[8:16], nonce)
	return subtle.ConstantTimeCompare(got[:], dl.secret[:]) == 1
}

// expired reports whether an unredeemed challenge has outlived its TTL.
func (dl *udpDownloadState) expired(now time.Time) bool {
	return dl.phase == udpDownloadChallenged && now.Sub(dl.issuedAt) > udpChallengeTTL
}

func (dl *udpDownloadState) challenge() common.UDPDownloadChallenge {
	return common.UDPDownloadChallenge{
		Token:                  dl.token,
		Nonce:                  dl.nonce,
		GrantedBandwidthMbps:   uint32(dl.bandwidthMbps),
		GrantedDurationSeconds: uint32(dl.durationSec),
	}
}

// abandon ends a download whose session is going away. A running sender is
// cancelled and returns its slot itself on exit; an unredeemed challenge is
// only a token and holds nothing that needs returning.
func (dl *udpDownloadState) abandon() {
	if dl.cancel != nil {
		dl.cancel(errUDPDownloadCancelled)
	}
}

// dropUDPSession removes a session from the table, ending any download
// attached to it so no sender outlives the session that authorised it.
func dropUDPSession(sessions map[netip.AddrPort]*udpSession, id netip.AddrPort) {
	if session := sessions[id]; session != nil && session.dl != nil {
		session.dl.abandon()
	}
	delete(sessions, id)
}

// evictUDPSession makes room for a new session when the table is full. It
// inspects a handful of entries (map iteration order is arbitrary), drops a
// finished one if it finds one and otherwise the first one seen, so the cost
// stays constant under a source-address flood. A session with a running
// download is never the victim: under the very flood eviction exists for,
// the table is all fresh sessions and the fallback would otherwise land on
// the one live measurement sooner or later, ending another client's leg.
// Downloads are capped far below the table size, so a sample that is all
// running senders is practically unreachable; the table then grows by one.
func evictUDPSession(sessions map[netip.AddrPort]*udpSession) {
	var victim netip.AddrPort
	found := false
	checked := 0
	for id, session := range sessions {
		if session.dl != nil && session.dl.phase == udpDownloadRunning {
			continue
		}
		if session.finalResult != nil {
			dropUDPSession(sessions, id)
			return
		}
		if !found {
			victim, found = id, true
		}
		checked++
		if checked >= 8 {
			break
		}
	}
	if found {
		dropUDPSession(sessions, victim)
	}
}

// dropAllUDPSessions ends every session when the packet loop exits: a
// running sender is already cancelled by Stop, but dropping the table here
// keeps the invariant that no download state outlives the loop that owns it.
func dropAllUDPSessions(sessions map[netip.AddrPort]*udpSession) {
	for id := range sessions {
		dropUDPSession(sessions, id)
	}
}

// handleUDPDownloadControl handles one datagram of the download handshake:
// M1 request, M3 Go, M4a keepalive or M6 Done. It runs under sessionsMu and
// is dispatched before any upload bookkeeping, so none of these datagrams
// can be counted as received data, create a data session or reach the
// upload control path. Every reply it sends is smaller than the datagram
// that elicited it, and nothing bulk starts until the token has come back
// from the very AddrPort it was sent to.
func (s *Server) handleUDPDownloadControl(dlCtx context.Context, conn *net.UDPConn, sessions map[netip.AddrPort]*udpSession, addr netip.AddrPort, flags uint32, pkt []byte, now time.Time) {
	session := sessions[addr]

	switch {
	case flags&common.FlagUDPDownloadRequest != 0:

		if len(pkt) < common.MinUnsolicitedControlLen {
			return
		}
		req, ok := common.ParseUDPDownloadRequest(pkt)
		if !ok {
			return
		}
		if session == nil {
			if len(sessions) >= maxUDPSessions {
				evictUDPSession(sessions)
			}
			session = &udpSession{addr: addr, startTime: now, lastPacketTime: now}
			sessions[addr] = session
		}
		session.lastPacketTime = now
		s.challengeUDPDownload(conn, session, req, now)

	case flags&common.FlagUDPDownloadGo != 0:
		if len(pkt) < common.MinUnsolicitedControlLen || session == nil || session.dl == nil {
			return
		}
		token, nonce, ok := common.ParseUDPDownloadGo(pkt)
		dl := session.dl
		if !ok || !dl.matches(token, nonce) {
			return
		}
		session.lastPacketTime = now
		if dl.phase != udpDownloadChallenged {
			return
		}
		if dl.expired(now) {
			session.dl = nil
			return
		}

		release, ok := s.acquireDownloadSlot(addr.Addr())
		if !ok {
			iqlog.Debugf("UDP download from %s refused: no slot", addr)
			busy := common.BuildUDPDownloadEnd(common.UDPDownloadEnd{Status: common.UDPDownloadStatusRefusedBusy, Token: dl.token})
			if _, err := conn.WriteToUDPAddrPort(busy, addr); err != nil {
				iqlog.Debugf("UDP download refusal to %s failed: %v", addr, err)
			}
			return
		}

		s.mu.Lock()
		stopping := dlCtx.Err() != nil
		if !stopping {
			s.udpSenders.Add(1)
		}
		s.mu.Unlock()
		if stopping {
			release()
			return
		}
		dl.phase = udpDownloadRunning
		dl.release = release
		dl.lastKeepalive.Store(now.UnixNano())
		dl.ctx, dl.cancel = context.WithCancelCause(dlCtx)
		go s.runUDPDownloadSender(dlCtx, conn, addr, dl)

	case flags&common.FlagUDPDownloadKeepalive != 0:
		if session == nil || session.dl == nil {
			return
		}
		_, token, nonce, ok := common.ParseUDPDownloadKeepalive(pkt)
		if !ok || !session.dl.matches(token, nonce) {
			return
		}
		session.dl.lastKeepalive.Store(now.UnixNano())
		session.lastPacketTime = now

	case flags&common.FlagUDPDownloadDone != 0:
		if len(pkt) < common.MinUnsolicitedControlLen || session == nil || session.dl == nil {
			return
		}
		_, token, nonce, ok := common.ParseUDPDownloadDone(pkt)
		dl := session.dl
		if !ok || !dl.matches(token, nonce) {
			return
		}
		session.lastPacketTime = now
		if dl.phase != udpDownloadRunning {
			return
		}

		dl.cancel(errUDPDownloadCancelled)
		wait := time.NewTimer(udpDownloadDoneWait)
		defer wait.Stop()
		select {
		case <-dl.ended:
		case <-wait.C:
			iqlog.Debugf("UDP download to %s: sender did not stop within %v of Done", addr, udpDownloadDoneWait)
			return
		}
		if _, err := conn.WriteToUDPAddrPort(dl.end, addr); err != nil {
			iqlog.Debugf("UDP download end record to %s failed: %v", addr, err)
		}

	}
}

// challengeUDPDownload answers M1. The reply is 32 bytes whether it grants
// or refuses, so it can never be worth reflecting. A refusal is a zero
// bandwidth grant; the client then sends no Go. A grant reserves nothing:
// it is a token whose echo will be the moment of admission.
func (s *Server) challengeUDPDownload(conn *net.UDPConn, session *udpSession, req common.UDPDownloadRequest, now time.Time) {
	reply := func(c common.UDPDownloadChallenge) {
		c.Nonce = req.Nonce
		if _, err := conn.WriteToUDPAddrPort(common.BuildUDPDownloadChallenge(c), session.addr); err != nil {
			iqlog.Debugf("UDP download challenge to %s failed: %v", session.addr, err)
		}
	}

	if dl := session.dl; dl != nil {
		switch {
		case dl.phase != udpDownloadChallenged:
			return
		case dl.nonce == req.Nonce && !dl.expired(now):

			reply(dl.challenge())
			return
		default:

			session.dl = nil
		}
	}

	if session.isQoSTest || session.burstSeen {
		reply(common.UDPDownloadChallenge{})
		return
	}

	var tok [8]byte
	_, _ = rand.Read(tok[:])
	dl := &udpDownloadState{
		token:         binary.BigEndian.Uint64(tok[:]),
		nonce:         req.Nonce,
		bandwidthMbps: clampInt(int(req.BandwidthMbps), 1, common.MaxUDPDownloadBandwidthMbps),
		packetSize:    common.ClampUDPPacketSize(int(req.PayloadSize)),
		durationSec:   clampInt(int(req.DurationSeconds), 1, maxTestDurationSeconds),
		issuedAt:      now,
		ended:         make(chan struct{}),
	}
	binary.BigEndian.PutUint64(dl.secret[0:8], dl.token)
	binary.BigEndian.PutUint64(dl.secret[8:16], dl.nonce)
	session.dl = dl
	iqlog.Debugf("UDP download from %s challenged: %d Mbps, %d-byte datagrams, %ds", session.addr,
		dl.bandwidthMbps, dl.packetSize, dl.durationSec)
	reply(dl.challenge())
}

// runUDPDownloadSender streams paced data to addr until the granted duration
// has elapsed, the client's keepalives stop, or the download is cancelled
// (Done, session eviction, server Stop). It then publishes the End record
// for the Done reply and repeats it on the wire. It writes to the shared
// listening socket, so Stop waits for it through udpSenders.
func (s *Server) runUDPDownloadSender(dlCtx context.Context, conn *net.UDPConn, addr netip.AddrPort, dl *udpDownloadState) {
	defer s.udpSenders.Done()
	defer dl.release()

	pkt := make([]byte, dl.packetSize)

	_, _ = rand.Read(pkt[common.UDPDataHeaderLen:])
	delay := common.UDPPacketDelay(dl.bandwidthMbps, dl.packetSize)
	ticker := time.NewTicker(delay)
	defer ticker.Stop()

	var (
		seq       uint32
		bytesSent uint64
		status    = common.UDPDownloadStatusOK
	)
	start := time.Now()
	deadline := start.Add(time.Duration(dl.durationSec) * time.Second)
send:
	for {
		select {
		case <-dl.ctx.Done():
			status = common.UDPDownloadStatusCancelled
			break send
		case <-ticker.C:
		}
		now := time.Now()
		if !now.Before(deadline) {
			break send
		}
		if now.UnixNano()-dl.lastKeepalive.Load() > int64(common.UDPDownloadLivenessTimeout) {
			status = common.UDPDownloadStatusLivenessStopped
			break send
		}

		due := common.UDPPacketsDue(now.Sub(start), delay, seq)
		for i := 0; i < due; i++ {
			common.StampUDPDataPacket(pkt, seq)
			if _, err := conn.WriteToUDPAddrPort(pkt, addr); err != nil {
				if common.IsUDPSendBackpressure(err) {
					time.Sleep(common.UDPSendBackoff)
					break
				}
				if !errors.Is(err, net.ErrClosed) {
					iqlog.Debugf("UDP download to %s: send failed: %v", addr, err)
				}
				status = common.UDPDownloadStatusCancelled
				break send
			}
			seq++
			bytesSent += uint64(len(pkt))
		}
	}
	end := time.Now()

	dl.end = common.BuildUDPDownloadEnd(common.UDPDownloadEnd{
		PacketsSent: seq,
		Status:      status,
		BytesSent:   bytesSent,
		WindowNanos: uint64(end.Sub(start)),
		Token:       dl.token,
	})
	close(dl.ended)
	iqlog.Debugf("UDP download to %s ended (status %d): %d packets, %d bytes in %.2fs", addr, status, seq, bytesSent,
		end.Sub(start).Seconds())

	for i := 0; i < common.UDPDownloadEndRepeats; i++ {
		if i > 0 {
			gap := time.NewTimer(common.UDPDownloadEndRepeatGap)
			select {
			case <-dlCtx.Done():
				gap.Stop()
				return
			case <-gap.C:
			}
		}
		if _, err := conn.WriteToUDPAddrPort(dl.end, addr); err != nil {
			return
		}
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
