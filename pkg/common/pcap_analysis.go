package common

import (
	"encoding/json"
	"time"
)

// PCAPAnalysis is the post-processing report of one capture (a file, a
// rotating capture's set, or the run's own capture of one address pass),
// built by pkg/pcap/analyze. It reads packets that were already captured
// and sends nothing.
type PCAPAnalysis struct {
	// Label names the capture: "IPv4 client capture", "capture", "peer
	// capture".
	Label string `json:"label"`
	// Address is the server address of the pass (post-run analysis).
	Address string `json:"address,omitempty"`
	// Source is what was analyzed: the index, file or directory entry path,
	// or the segments' glob.
	Source string `json:"source"`
	// Files are the files read, in order.
	Files []string `json:"files,omitempty"`
	// From/To is the time window asked for (zero = unbounded).
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
	// FirstPacket/LastPacket are the first and last records inside it.
	FirstPacket time.Time `json:"first_packet,omitzero"`
	LastPacket  time.Time `json:"last_packet,omitzero"`
	// Packets counts the records inside the window; Decoded the IPv4/IPv6
	// TCP or UDP packets among them that the analyzers saw.
	Packets int64 `json:"packets"`
	Decoded int64 `json:"decoded"`
	// Bytes is how many file bytes were read.
	Bytes int64 `json:"bytes"`
	// SnapLen is the capture's snapshot length; HeadersOnly is set when it
	// cannot hold a full-size packet, so payload sizes come from each
	// record's original length.
	SnapLen     int  `json:"snap_len,omitempty"`
	HeadersOnly bool `json:"headers_only,omitempty"`
	Flows       int  `json:"flows"`
	// LocalAddrs are the addresses of the host that captured; LocalBy says
	// how they were found: "configured", "host-interfaces", "ttl" or
	// "unknown".
	LocalAddrs []string `json:"local_addrs,omitempty"`
	LocalBy    string   `json:"local_by"`
	// Incomplete is set when the analysis stopped early (read cap,
	// interrupt), so later packets were not analyzed.
	Incomplete bool     `json:"incomplete,omitempty"`
	Notes      []string `json:"notes,omitempty"`
	// Findings are every analyzer's findings, most severe first.
	Findings  []PCAPFinding        `json:"findings,omitempty"`
	Analyzers []PCAPAnalyzerReport `json:"analyzers"`
	// AnalysisMs is how long the analysis took (reading included).
	AnalysisMs float64 `json:"analysis_ms"`
}

// PCAPFinding is one thing an analyzer found in a capture.
type PCAPFinding struct {
	Analyzer string `json:"analyzer"`
	// Kind is a stable kebab-case id, e.g. "tcp-upstream-loss".
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	// Summary is one actionable line.
	Summary  string           `json:"summary"`
	Evidence []string         `json:"evidence,omitempty"`
	Counts   map[string]int64 `json:"counts,omitempty"`
	// Peer is the remote endpoint the finding is about.
	Peer string `json:"peer,omitempty"`
	// Flows are flow ids (at most 10, most affected first) keyed into the
	// analyzer's detail.
	Flows   []string `json:"flows,omitempty"`
	FixHint string   `json:"fix_hint,omitempty"`
}

// PCAPAnalyzerReport is one analyzer's summary and per-flow detail. Detail
// is the analyzer's own JSON document: a RawMessage keeps this package free
// of the analyzers' types and survives a round trip through an export file.
type PCAPAnalyzerReport struct {
	Name    string          `json:"name"`
	Summary string          `json:"summary,omitempty"`
	Detail  json.RawMessage `json:"detail,omitempty"`
}

// Rank orders severities for sorting: critical 3, warning 2, info 1, and 0
// for anything else.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityWarning:
		return 2
	case SeverityInfo:
		return 1
	}
	return 0
}

// Notable returns the findings of warning severity or worse, in report
// order: what the post-run console section shows and what pins a capture.
func (a *PCAPAnalysis) Notable() []PCAPFinding {
	if a == nil {
		return nil
	}
	var out []PCAPFinding
	for _, f := range a.Findings {
		if f.Severity.Rank() >= SeverityWarning.Rank() {
			out = append(out, f)
		}
	}
	return out
}

type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)
