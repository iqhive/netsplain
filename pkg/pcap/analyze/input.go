package analyze

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/iqhive/netsplain/pkg/pcap"
)

// File is one capture file of an Input. First and Last are its first and
// last packet times when an index says so (zero when unknown); Bytes its
// size when known.
type File struct {
	Path        string
	First, Last time.Time
	Bytes       int64
}

// Input is one capture to analyze: a file, or the segments of a rotating
// capture's set, read in order as one capture.
type Input struct {
	Label, Source string
	Files         []File
	// Evicted is how many of the capture's earliest segments are gone
	// (rotated out of the ring), read from the first segment's sequence
	// number: its packets start later than the capture did.
	Evicted int
	// Notes are what resolving the input found (missing segments).
	Notes []string
}

// FileInput is an Input of the given files, read in order.
func FileInput(label string, paths ...string) Input {
	in := Input{Label: label}
	for _, p := range paths {
		in.Files = append(in.Files, File{Path: p})
	}
	switch len(paths) {
	case 0:
	case 1:
		in.Source = paths[0]
	default:
		in.Source = filepath.Dir(paths[0])
	}
	if len(paths) > 0 {
		if _, seq, ok := splitSegmentName(filepath.Base(paths[0])); ok && seq > 1 {
			in.Evicted = seq - 1
		}
	}
	return in
}

const (
	indexSuffix = ".index.json"
	// segmentSlack widens an index segment's packet times when matching a
	// window, as the ring's pins do.
	segmentSlack = 2 * time.Second
)

// ResolveInputs turns --analyze-pcap's argument into the captures to
// analyze:
//
//   - a rotating capture's <set>.index.json (or a file that parses as one):
//     one Input of the set's segments overlapping [from, to], plus any
//     segment of the set the index does not list yet (a live set's newest
//     segment can postdate its last index rewrite), in sequence order;
//   - any other file: one Input (pcap or pcapng, told apart by its magic
//     when read);
//   - a directory: one Input per capture set (by start time, skipped when
//     none of its segments overlaps the window), then one per loose
//     capture file (*.pcap, *.pcapng, *.cap), by name. Segments of a set
//     whose index is gone are grouped into one Input.
//
// Zero from or to leave that side of the window open.
func ResolveInputs(path string, from, to time.Time) ([]Input, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return resolveDir(path, from, to)
	}
	idx, err := readIndex(path)
	if idx != nil {
		in, err := indexInput(path, idx, from, to)
		if err != nil {
			return nil, err
		}
		return []Input{in}, nil
	}
	if strings.HasSuffix(path, indexSuffix) {
		if err != nil {
			return nil, fmt.Errorf("%s: the capture index could not be read: %s", path, readFailure(err))
		}
		return nil, fmt.Errorf("%s: not a capture index", path)
	}
	return []Input{{Label: "capture", Source: path, Files: []File{{Path: path, Bytes: st.Size()}}}}, nil
}

// readIndex reads path as a ring index. It returns nil when the file is
// not one, with the error when it could not be opened or a file that
// starts like JSON does not parse. Only a file that starts like JSON is
// tried, so a capture is not parsed as JSON first.
func readIndex(path string) (*pcap.RingIndex, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 1)
	n, _ := f.Read(head)
	f.Close()
	if n == 0 || head[0] != '{' {
		return nil, nil
	}
	idx, err := pcap.ReadRingIndex(path)
	if err != nil {
		return nil, err
	}
	if idx.Set == "" {
		return nil, nil
	}
	return idx, nil
}

// readFailure words why a file could not be read without repeating its
// path, and says how to read it when permission is denied.
func readFailure(err error) string {
	msg := readError(err)
	if errors.Is(err, fs.ErrPermission) {
		msg += " (" + permissionHint + ")"
	}
	return msg
}

// permissionHint says why netsplain's own captures may be unreadable: it
// writes its capture segments and index (0600) as the user it ran as,
// root under sudo.
const permissionHint = "netsplain writes its captures readable only by the user it ran as: analyze a capture from a run under sudo with sudo too"

// readError is err without the path an *fs.PathError repeats.
func readError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return err.Error()
}

// segmentSeq parses <set>_<seq>.pcap (seq at least six digits); ok is
// false for any other name.
func segmentSeq(name, set string) (seq int, ok bool) {
	if !strings.HasPrefix(name, set+"_") || !strings.HasSuffix(name, ".pcap") {
		return 0, false
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(name, set+"_"), ".pcap")
	if len(digits) < 6 || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	return n, err == nil
}

// splitSegmentName splits a rotating capture's segment name,
// <prefix><20060102T150405Z>-<random>_<seq>.pcap; ok is false for any
// other name, so a user's capture_20250101.pcap is not taken for one.
func splitSegmentName(name string) (set string, seq int, ok bool) {
	base := strings.TrimSuffix(name, ".pcap")
	i := strings.LastIndexByte(base, '_')
	if base == name || i <= 0 || !ringSetName(base[:i]) {
		return "", 0, false
	}
	seq, ok = segmentSeq(name, base[:i])
	return base[:i], seq, ok
}

// ringSetName reports whether set ends in a ring's start stamp and random
// suffix (20060102T150405Z-<digits>).
func ringSetName(set string) bool {
	dash := strings.LastIndexByte(set, '-')
	if dash < 16 || dash == len(set)-1 || strings.Trim(set[dash+1:], "0123456789") != "" {
		return false
	}
	_, err := time.Parse("20060102T150405Z", set[dash-16:dash])
	return err == nil
}

// overlaps reports whether a segment with packets in [first, last] may hold
// packets in [from, to]; unknown times always may.
func overlaps(first, last, from, to time.Time) bool {
	if first.IsZero() && last.IsZero() {
		return true
	}
	if !to.IsZero() && !first.IsZero() && first.Add(-segmentSlack).After(to) {
		return false
	}
	if !from.IsZero() && !last.IsZero() && last.Add(segmentSlack).Before(from) {
		return false
	}
	return true
}

func indexInput(path string, idx *pcap.RingIndex, from, to time.Time) (Input, error) {
	dir := filepath.Dir(path)
	in := Input{Label: "capture set " + idx.Set, Source: path}
	type cand struct {
		seq int
		f   File
	}
	var cands []cand
	listed := make(map[string]bool)
	for _, s := range idx.Segments {
		name := filepath.Base(s.File)
		listed[name] = true
		last := s.LastPacket
		if s.Open {
			last = time.Time{} // it can have grown since the index was written
		}
		if !overlaps(s.FirstPacket, last, from, to) {
			continue
		}
		p := filepath.Join(dir, name)
		st, err := os.Stat(p)
		if err != nil {
			in.Notes = append(in.Notes, fmt.Sprintf("segment %s listed in the index is missing (rotated out or removed since the index was written)", name))
			continue
		}
		cands = append(cands, cand{s.Seq, File{Path: p, First: s.FirstPacket, Last: s.LastPacket, Bytes: st.Size()}})
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return in, err
	}
	for _, e := range entries {
		if listed[e.Name()] || !e.Type().IsRegular() {
			continue
		}
		if seq, ok := segmentSeq(e.Name(), idx.Set); ok {
			var size int64
			if info, err := e.Info(); err == nil {
				size = info.Size()
			}
			cands = append(cands, cand{seq, File{Path: filepath.Join(dir, e.Name()), Bytes: size}})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].seq < cands[j].seq })

	if len(idx.Segments) > 0 {
		first := idx.Segments[0].Seq
		for _, s := range idx.Segments {
			first = min(first, s.Seq)
		}
		in.Evicted = max(first-1, 0)
	}
	for _, c := range cands {
		in.Files = append(in.Files, c.f)
	}
	return in, nil
}

func resolveDir(dir string, from, to time.Time) ([]Input, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type set struct {
		idx  *pcap.RingIndex
		path string
	}
	var sets []set
	known := make(map[string]bool)
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), indexSuffix) {
			continue
		}
		p := filepath.Join(dir, e.Name())

		if idx, _ := readIndex(p); idx != nil {
			sets = append(sets, set{idx, p})
			known[idx.Set] = true
		}
	}
	sort.SliceStable(sets, func(i, j int) bool { return sets[i].idx.Started.Before(sets[j].idx.Started) })

	var inputs []Input
	for _, s := range sets {
		in, err := indexInput(s.path, s.idx, from, to)
		if err != nil {
			return nil, err
		}
		if len(in.Files) > 0 {
			inputs = append(inputs, in)
		}
	}

	var loose []Input
	orphans := make(map[string]int)
	type orphanSeg struct {
		seq int
		f   File
	}
	orphanSegs := make(map[string][]orphanSeg)
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(name))
		if ext != ".pcap" && ext != ".pcapng" && ext != ".cap" {
			continue
		}
		var size int64
		if info, err := e.Info(); err == nil {
			size = info.Size()
		}
		f := File{Path: filepath.Join(dir, name), Bytes: size}
		if setName, seq, ok := splitSegmentName(name); ok {
			if known[setName] {
				continue
			}
			if _, ok := orphans[setName]; !ok {
				orphans[setName] = len(loose)
				loose = append(loose, Input{Label: "capture set " + setName + " (no index)", Source: filepath.Join(dir, setName+"_*.pcap")})
			}
			orphanSegs[setName] = append(orphanSegs[setName], orphanSeg{seq, f})
			continue
		}
		loose = append(loose, Input{Label: "capture " + name, Source: f.Path, Files: []File{f}})
	}
	for setName, segs := range orphanSegs {
		sort.Slice(segs, func(i, j int) bool { return segs[i].seq < segs[j].seq })
		in := &loose[orphans[setName]]
		for _, s := range segs {
			in.Files = append(in.Files, s.f)
		}
	}
	sort.SliceStable(loose, func(i, j int) bool { return loose[i].Source < loose[j].Source })
	inputs = append(inputs, loose...)
	if len(inputs) == 0 {
		if len(sets) > 0 {
			return nil, fmt.Errorf("%s: no capture segment overlaps the window", dir)
		}
		return nil, fmt.Errorf("%s: no capture (.pcap, .pcapng, .cap) or capture index (%s) to analyze", dir, indexSuffix)
	}
	return inputs, nil
}

// packetSource is what pcapgo's two readers have in common.
type packetSource interface {
	ZeroCopyReadPacketData() ([]byte, gopacket.CaptureInfo, error)
}

// countingReader counts the bytes read from a file.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// errStop ends the pass early (interrupt, read cap).
var errStop = errors.New("analysis stopped")

// readFile feeds one capture file's records to the pass. It returns
// errStop when the pass must not go on to the next file; problems with
// the file itself become notes.
func (p *pass) readFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		p.note("%s could not be read: %s", path, readError(err))
		p.denied = p.denied || errors.Is(err, fs.ErrPermission)
		return nil
	}
	defer f.Close()
	cr := &countingReader{r: f}
	defer func() { p.stats.bytes += cr.n }()
	br := bufio.NewReaderSize(cr, 256<<10)
	magic, err := br.Peek(4)
	if err != nil {
		switch {
		case len(magic) == 0:
			p.note("%s is empty", path)

		default:
			p.note("%s is too short to be a capture", path)
		}
		return nil
	}

	var src packetSource
	var link func(ci gopacket.CaptureInfo) uint32
	severalInterfaces := func() bool { return false }
	switch {
	case magic[0] == 0x0a && magic[1] == 0x0d && magic[2] == 0x0d && magic[3] == 0x0a:
		ng, err := pcapgo.NewNgReader(br, pcapgo.NgReaderOptions{WantMixedLinkType: true})
		if err != nil {
			p.note("%s is not a readable pcapng file: %v", path, err)
			return nil
		}
		src = ng
		link = func(ci gopacket.CaptureInfo) uint32 {
			lt := ng.LinkType()
			if len(ci.AncillaryData) > 0 {
				if v, ok := ci.AncillaryData[0].(layers.LinkType); ok {
					lt = v
				}
			}
			if lt == layers.LinkType(LinkTypeLinuxSLL2&0xff) {
				return LinkTypeLinuxSLL2
			}
			return uint32(lt)
		}
		severalInterfaces = func() bool { return ng.NInterfaces() > 1 }
		defer func() {
			for i := 0; i < ng.NInterfaces(); i++ {
				if ifc, err := ng.Interface(i); err == nil {
					p.noteSnapLen(int(ifc.SnapLength))
				}
			}
		}()
	case isPcapMagic(magic):
		// The link type is read from the header here: pcapgo keeps only
		// its low 8 bits. It has 16; the field's upper half can say how
		// long a frame check sequence each packet ends with.
		var lt uint32
		var rawLink bool
		if hdr, err := br.Peek(24); err == nil && magic[0] != 0x1f {
			rawLink = true

			switch {
			case magic[0] == 0xa1:
				lt = binary.BigEndian.Uint32(hdr[20:24])

			default:
				lt = binary.LittleEndian.Uint32(hdr[20:24])
			}
			lt &= 0xffff
		}
		r, err := pcapgo.NewReader(br)
		if err != nil {
			p.note("%s is not a readable pcap file: %v", path, err)
			return nil
		}
		p.noteSnapLen(int(r.Snaplen()))
		if r.Snaplen() == 0 {
			r.SetSnaplen(pcap.FullSnapLen * 4)
		}
		if !rawLink {
			lt = uint32(r.LinkType())
		}
		src = r
		link = func(gopacket.CaptureInfo) uint32 { return lt }
	default:
		p.note("%s is not a pcap or pcapng file", path)
		return nil
	}
	p.files = append(p.files, path)

	for records := int64(0); ; records++ {
		data, ci, err := src.ZeroCopyReadPacketData()
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return nil
		case errors.Is(err, io.ErrUnexpectedEOF):
			p.note("%s ends in a partial record (a killed capture); analysis stops at the last whole record", path)
			return nil
		default:
			p.note("%s: read error after %d records (%v); the rest of the file was skipped", path, records, err)
			return nil
		}
		if records%4096 == 4095 {
			if p.ctx.Err() != nil {
				p.incomplete = true
				p.note("analysis interrupted; packets after %s were not analyzed", ci.Timestamp.Format(time.RFC3339))
				return errStop
			}
			if max := p.opts.MaxBytes; max > 0 && p.stats.bytes+cr.n > max {
				p.capReached()
				return errStop
			}
		}
		p.stats.records++
		if !p.opts.From.IsZero() && ci.Timestamp.Before(p.opts.From) {
			continue
		}
		if !p.opts.To.IsZero() && ci.Timestamp.After(p.opts.To) {
			continue
		}
		if severalInterfaces() {
			p.order.add(data, ci, link(ci))
			continue
		}
		p.order.flush()
		p.packet(data, ci, link(ci))
	}
}

func isPcapMagic(m []byte) bool {
	if m[0] == 0x1f && m[1] == 0x8b {
		return true
	}
	switch string(m[:4]) {
	case "\xa1\xb2\xc3\xd4", "\xd4\xc3\xb2\xa1", "\xa1\xb2\x3c\x4d", "\x4d\x3c\xb2\xa1":
		return true
	}
	return false
}
