package handshake

import (
	"net/netip"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
	"github.com/iqhive/netsplain/pkg/pcap/analyze"
)

// Name is the analyzer's name in reports.
const Name = "handshake"

// Factory pairs the handshake report name with its per-capture constructor.
var Factory = analyze.Factory{Name: Name, New: New}

// New returns a fresh analyzer for one capture.
func New() analyze.Analyzer {
	return &Analyzer{cur: make(map[*analyze.Flow]*attempt)}
}

// answerGrace is how long the capture must go on after an attempt's last
// SYN before a missing answer counts as none: a SYN-ACK is due within a
// round trip, and a capture that ends right after a SYN has simply not seen
// it yet.
const answerGrace = time.Second

// Analyzer follows each connection attempt from its client SYN to the
// client's first ACK of the SYN-ACK (or a refusal).
type Analyzer struct {
	// cur is each flow's current attempt; attempts lists them all in
	// capture order.
	cur      map[*analyze.Flow]*attempt
	attempts []*attempt
}

// Name is the analyzer's name.
func (a *Analyzer) Name() string { return Name }

// attempt is one connection attempt: the client SYNs with one ISN and the
// server's answers.
type attempt struct {
	flow *analyze.Flow
	isn  uint32

	syns             int
	firstSYN         time.Time
	lastSYN          time.Time
	synTTL           uint8
	synOpts          common.TCPOptions
	synData          int // the first SYN's payload
	lastSynData      int // the latest SYN's payload
	maxSynData       int
	retxGap          time.Duration // first SYN to its first retransmission
	synackBeforeRetx bool          // a SYN-ACK arrived before the first retransmission

	synacks      int
	synackSeen   bool
	synackOpts   common.TCPOptions
	synackAt     time.Time
	answeredData int // payload of the last SYN before the first SYN-ACK
	acked        int // SYN data the first SYN-ACK acknowledged
	synackRetx   int // SYN-ACKs that followed a SYN-ACK with no SYN between
	ackThenRetx  bool
	lastSynack   bool

	completed bool
	rtt       time.Duration
	rttOK     bool
	refused   bool
}

// Observe follows the handshake packets; data packets only complete an
// attempt.
func (a *Analyzer) Observe(p *analyze.Packet) {
	t := p.TCP
	if t == nil {
		return
	}
	f := p.Flow
	if t.SYN && !t.ACK {
		if p.FromClient {
			a.syn(p)
		}
		return
	}
	c := a.cur[f]
	if c == nil {
		return
	}
	switch {
	case t.SYN && !p.FromClient:
		a.synack(c, p)
	case t.RST && !p.FromClient:
		if !c.synackSeen && !c.completed {
			c.refused = true
		}
	case p.FromClient && t.ACK && !t.SYN && !t.RST:
		if c.synackSeen && !c.completed {
			c.completed = true

			if c.synacks == 1 {
				c.rtt, c.rttOK = p.Timestamp.Sub(c.lastSYN), true
			}
		}
	}
}

func (a *Analyzer) syn(p *analyze.Packet) {
	f, t := p.Flow, p.TCP
	c := a.cur[f]
	if c != nil && c.isn == t.Seq {
		c.syns++
		if c.syns == 2 {
			c.synackBeforeRetx = c.synackSeen
			c.retxGap = p.Timestamp.Sub(c.firstSYN)
		}
		c.lastSYN, c.lastSynData = p.Timestamp, p.PayloadLen
		c.maxSynData = max(c.maxSynData, p.PayloadLen)
		c.lastSynack = false
		return
	}
	c = &attempt{
		flow: f, isn: t.Seq, syns: 1,
		firstSYN: p.Timestamp, lastSYN: p.Timestamp, synTTL: p.TTL,
		synOpts: p.TCPOptions(),
		synData: p.PayloadLen, lastSynData: p.PayloadLen, maxSynData: p.PayloadLen,
	}
	a.cur[f] = c
	a.attempts = append(a.attempts, c)
}

func (a *Analyzer) synack(c *attempt, p *analyze.Packet) {
	d := p.TCP.Ack - c.isn - 1
	if d > uint32(c.maxSynData) {
		return
	}
	if c.synackSeen && c.lastSynack {
		c.synackRetx++
		if c.completed {
			c.ackThenRetx = true
		}
	}
	c.synacks++
	c.lastSynack = true
	if c.synackSeen {
		return
	}
	c.synackSeen, c.synackAt = true, p.Timestamp
	c.synackOpts = p.TCPOptions()
	c.answeredData, c.acked = c.lastSynData, int(d)
}

// outcome is how an attempt ended.
func (c *attempt) outcome(env *analyze.Env) string {
	switch {
	case c.completed:
		return outcomeCompleted
	case c.refused:
		return outcomeRefused
	case c.synackSeen:
		return outcomeNoACK
	case c.syns == 1 && env.Last.Sub(c.lastSYN) < answerGrace:

		return outcomeCaptureEnded
	}
	return outcomeUnanswered
}

// Outcomes in the detail. no-ack is a SYN-ACK the client never
// acknowledged in the capture; capture-ended an attempt whose last SYN came
// too close to the capture's end to call it unanswered.
const (
	outcomeCompleted    = "completed"
	outcomeRefused      = "refused"
	outcomeUnanswered   = "unanswered"
	outcomeNoACK        = "no-ack"
	outcomeCaptureEnded = "capture-ended"
)

// dataJudged reports whether the SYN-ACK answered a SYN that carried data,
// so how much of it was acknowledged says something. A SYN-ACK answering a
// plain retransmission (Linux resends a timed-out data SYN without its
// data) acknowledges no data by design.
func (c *attempt) dataJudged() bool {
	return c.synackSeen && (c.answeredData > 0 || c.acked > 0)
}

// groupKey groups attempts per server endpoint and the client's side of
// the capture: whether this host connected, accepted, or which end captured
// is unknown.
type groupKey struct {
	server netip.AddrPort
	client analyze.Locality
}

// Finish judges every attempt and builds the findings and the detail.
func (a *Analyzer) Finish(env *analyze.Env) analyze.Result {
	det := detail{Servers: []serverDetail{}, Connections: []connDetail{}, Excluded: map[string]int{}}
	var all, counted []*attempt
	for _, c := range a.attempts {
		switch why := env.Excluded(c.flow); why {
		case "TTL-limited probe":
			det.Probes++
			continue
		case "":
			counted = append(counted, c)
		default:
			det.Excluded[why]++
		}
		all = append(all, c)
	}

	detailGroups, order := aggregate(env, all)
	for _, k := range order {
		det.Servers = append(det.Servers, detailGroups[k].detail())
	}
	det.Connections = connections(env, all)
	groups, gorder := aggregate(env, counted)
	findings := findingsFor(env, groups, gorder, counted)
	return analyze.Result{
		Summary:  summary(env, groups, gorder, det),
		Findings: findings,
		Detail:   det,
	}
}

// group is the aggregate of one server endpoint's attempts.
type group struct {
	key      groupKey
	attempts []*attempt

	completed, refused, unanswered, noACK int
	unansweredSYNs                        int
	synRetx, synackRetx                   int
	investigation                         int
	rtt                                   analyze.Samples
	mssSent, mssRecv                      map[int]int
	wsSent, wsRecv                        map[int]int
	opts                                  map[string]*optionCount

	cookieRequests, cookiesGranted, cookieNotGranted int
	dataSYNs, plainSYNs                              int
	dataFull, dataPartial, dataNone                  int
	partialAcked, partialSent                        int
	dataBytes                                        map[int]int
	dataRetx, plainRetx                              int
}

// optionCount is how often a SYN offered an option and how often the
// SYN-ACK of such a SYN answered it.
type optionCount struct {
	Offered  int `json:"offered"`
	Answered int `json:"answered"`
	// answeredOf counts the offering SYNs that got a SYN-ACK at all.
	answeredOf int
}

// Option names in the detail.
const (
	optSACK       = "sack"
	optWScale     = "wscale"
	optTimestamps = "timestamps"
	optTFO        = "tfo"
)

var optionNames = []string{optSACK, optWScale, optTimestamps, optTFO}

func offers(o common.TCPOptions, name string) bool {
	switch name {
	case optSACK:
		return o.SACKPermitted
	case optWScale:
		return o.WScale >= 0
	case optTimestamps:
		return o.Timestamps
	case optTFO:
		return o.FastOpen
	}
	return false
}

func aggregate(env *analyze.Env, attempts []*attempt) (map[groupKey]*group, []groupKey) {
	groups := map[groupKey]*group{}
	var order []groupKey
	for _, c := range attempts {
		k := groupKey{server: c.flow.Server, client: env.SenderLocality(c.flow, true)}
		g := groups[k]
		if g == nil {
			g = &group{key: k, mssSent: map[int]int{}, mssRecv: map[int]int{}, wsSent: map[int]int{}, wsRecv: map[int]int{},
				opts: map[string]*optionCount{}, dataBytes: map[int]int{}}
			for _, n := range optionNames {
				g.opts[n] = &optionCount{}
			}
			groups[k] = g
			order = append(order, k)
		}
		g.add(env, c)
	}
	return groups, order
}

func (g *group) add(env *analyze.Env, c *attempt) {
	g.attempts = append(g.attempts, c)
	if env.Excluded(c.flow) != "" {
		g.investigation++
	}
	switch c.outcome(env) {
	case outcomeCompleted:
		g.completed++
	case outcomeRefused:
		g.refused++
	case outcomeUnanswered:
		g.unanswered++
		g.unansweredSYNs += c.syns
	case outcomeNoACK:
		g.noACK++
	}
	if c.syns > 1 {
		g.synRetx++
	}
	if c.synackRetx > 0 {
		g.synackRetx++
	}
	if c.rttOK {
		g.rtt.Add(float64(c.rtt) / float64(time.Millisecond))
	}
	if c.synOpts.MSS > 0 {
		g.mssSent[c.synOpts.MSS]++
	}
	if c.synOpts.WScale >= 0 {
		g.wsSent[c.synOpts.WScale]++
	}
	if c.synackSeen {
		if c.synackOpts.MSS > 0 {
			g.mssRecv[c.synackOpts.MSS]++
		}
		if c.synackOpts.WScale >= 0 {
			g.wsRecv[c.synackOpts.WScale]++
		}
	}
	for _, n := range optionNames {
		if !offers(c.synOpts, n) {
			continue
		}
		oc := g.opts[n]
		oc.Offered++
		if c.synackSeen {
			oc.answeredOf++
			if offers(c.synackOpts, n) {
				oc.Answered++
			}
		}
	}

	if c.synOpts.FastOpen && c.synOpts.FastOpenCookieLen == 0 {
		g.cookieRequests++
		if c.synackSeen {
			switch {
			case c.synackOpts.FastOpen && c.synackOpts.FastOpenCookieLen > 0:
				g.cookiesGranted++

			default:
				g.cookieNotGranted++
			}
		}
	}
	switch {
	case c.synData > 0:
		g.dataSYNs++
		g.dataBytes[c.synData]++
		if c.syns > 1 {
			g.dataRetx++
		}

	default:
		g.plainSYNs++
		if c.syns > 1 {
			g.plainRetx++
		}
	}
	if c.dataJudged() {
		switch sent := max(c.answeredData, c.maxSynData); {
		case c.acked >= sent:
			g.dataFull++
		case c.acked > 0:
			g.dataPartial++
			g.partialAcked += c.acked
			g.partialSent += sent
		default:
			g.dataNone++
		}
	}
}
