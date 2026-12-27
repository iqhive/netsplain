package client

import (
	"sort"
	"time"

	"github.com/iqhive/netsplain/pkg/common"
)

// aggregateTCPStreams combines one leg of a parallel TCP run. Upload
// results and nested Download objects are aggregated independently.
// Rate is the receiver-measured stream rates put together (combinedRate),
// falling back to bytes over the client-clock window when unavailable.
// Min/Median/Max use the aggregate interval series, or equal the mean when
// there is no series.
// requestSize supplies the payload unit; zero uses the first stream's size.
func aggregateTCPStreams(streams []common.TestResult, intervals []common.IntervalMetric, d common.Direction, testType common.TestType, size common.TestSize, parallel int, requestSize int64) common.TestResult {
	var total common.TestResult
	var latencies []float64
	var ttfbs []float64
	var ccs []*common.CongestionControl
	var pressure []common.CapturePressure
	receiverKnown := true

	for i := range streams {
		r := &streams[i]
		if total.StartTime.IsZero() || r.StartTime.Before(total.StartTime) {
			total.StartTime = r.StartTime
		}
		if total.EndTime.IsZero() || r.EndTime.After(total.EndTime) {
			total.EndTime = r.EndTime
		}
		total.BytesSent += r.BytesSent
		total.BytesReceived += r.BytesReceived
		if r.BytesReceived <= 0 {
			receiverKnown = false
		}

		if r.MeanLatency > 0 {
			latencies = append(latencies, r.MeanLatency)
		}
		if r.TimeToFirstByte > 0 {
			ttfbs = append(ttfbs, r.TimeToFirstByte)
		}
		if total.TCPSendBufferKB == 0 && r.TCPSendBufferKB > 0 {
			total.TCPSendBufferKB = r.TCPSendBufferKB
			total.TCPSendBufferIsOSDefault = r.TCPSendBufferIsOSDefault
		}
		total.TCPRetransmissions += r.TCPRetransmissions
		total.TCPTotalRetransmissions += r.TCPTotalRetransmissions
		total.TCPFastRetransmissions += r.TCPFastRetransmissions
		total.TCPTimeoutRetransmissions += r.TCPTimeoutRetransmissions
		total.TCPRTOTimeouts += r.TCPRTOTimeouts
		total.TCPRTORecoveries += r.TCPRTORecoveries
		total.TCPRTORecoveryTime += r.TCPRTORecoveryTime
		if r.TCPRetransmitMethod != "" && total.TCPRetransmitMethod == "" {
			total.TCPRetransmitMethod = r.TCPRetransmitMethod
		}
		if total.RequestSize == 0 && r.RequestSize > 0 {
			total.RequestSize = r.RequestSize
		}
		if total.Aborted == "" && r.Aborted != "" {
			total.Aborted = r.Aborted
		}
		ccs = append(ccs, r.CongestionControl)
		pressure = append(pressure, r.CapturePressure...)
	}

	total.Type = testType
	total.Size = size
	total.Parallel = parallel
	total.Direction = d
	if requestSize > 0 {
		total.RequestSize = requestSize
	}

	total.Duration = total.EndTime.Sub(total.StartTime).Seconds()
	total.IntervalMetrics = intervals

	total.CongestionControl = common.MergeCongestion(ccs)

	total.CapturePressure = common.MergeCapturePressure(pressure)

	aggregate := combinedRate(streams)
	if !receiverKnown {
		moved := total.BytesSent
		if d == common.DirectionDownload {
			moved = total.BytesReceived
		}
		aggregate = common.BytesToMbps(moved, total.Duration)
	}
	total.MeanThroughput = aggregate

	switch {
	case len(intervals) > 0:
		minThroughput, _, maxThroughput, _, _, _ := common.CalculateIntervalStatistics(intervals)
		total.MinThroughput = minThroughput
		total.MaxThroughput = maxThroughput
		total.MedianThroughput = medianIntervalThroughput(intervals)

	default:
		total.MinThroughput = aggregate
		total.MedianThroughput = aggregate
		total.MaxThroughput = aggregate
	}

	if len(latencies) > 0 {
		total.MinLatency, total.MeanLatency, total.MedianLatency, total.MaxLatency = common.CalculateStatistics(latencies)
	}
	if len(ttfbs) > 0 {
		_, total.TimeToFirstByte, _, _ = common.CalculateStatistics(ttfbs)
	}

	return total
}

// applyFastOpenAggregate adds the Fast Open view of the upload streams to
// their aggregate: whether Fast Open was attempted and whether any SYN
// carried data, how much data went out through Fast Open in total, and the
// first path MTU a stream observed.
//
// It also carries the per-stream diagnostics up: TCPStreams concatenated
// in stream order (the streams arrive in completion order), and the counts
// the tables and the detector read: FastOpenStreams (streams dialled with
// TFO), FastOpenUsedStreams (the kernel confirmed SYN data) and
// FastOpenStalledStreams (SYN data confirmed and the upload matched the
// stall signature). A stream result without diagnostics
// is counted from its own flags.
func applyFastOpenAggregate(total *common.TestResult, streams []common.TestResult) {
	var diags []common.TCPStreamDiag
	for i := range streams {
		r := &streams[i]
		total.FastOpenDataSent += r.FastOpenDataSent
		if r.FastOpenAttempted {
			total.FastOpenAttempted = true
			total.FastOpenStreams++
		}
		if r.FastOpenSuccessful {
			total.FastOpenSuccessful = true
		}
		if total.MTU == 0 && r.MTU > 0 {
			total.MTU = r.MTU
		}
		if len(r.TCPStreams) == 0 {
			if r.FastOpenAttempted && r.FastOpenSuccessful {
				total.FastOpenUsedStreams++
			}
			continue
		}
		used, stalled := false, false
		for _, d := range r.TCPStreams {
			if d.SYNData != nil && *d.SYNData {
				used = true
				if d.Stalled {
					stalled = true
				}
			}
		}
		if used {
			total.FastOpenUsedStreams++
		}
		if stalled {
			total.FastOpenStalledStreams++
		}
		diags = append(diags, r.TCPStreams...)
	}
	if len(diags) > 0 {
		sort.SliceStable(diags, func(i, j int) bool { return diags[i].Stream < diags[j].Stream })
		total.TCPStreams = diags
	}
}

// combinedRate is the mean rate of parallel streams over the time that any
// of them ran. Streams side by side add up. One that was late to connect
// runs on after the others have ended, with the link to itself, and counts
// for as long as it ran: a plain sum would come to more than the link
// carries.
func combinedRate(streams []common.TestResult) float64 {
	byStart := make([]*common.TestResult, len(streams))
	for i := range streams {
		byStart[i] = &streams[i]
	}
	sort.SliceStable(byStart, func(i, j int) bool { return byStart[i].StartTime.Before(byStart[j].StartTime) })

	var sum, carried, covered float64 // Mbps, Mbit, seconds
	var until time.Time
	for _, r := range byStart {
		sum += r.MeanThroughput
		carried += r.MeanThroughput * r.EndTime.Sub(r.StartTime).Seconds()
		from := r.StartTime
		if from.Before(until) {
			from = until
		}
		if r.EndTime.After(from) {
			covered += r.EndTime.Sub(from).Seconds()
			until = r.EndTime
		}
	}
	if covered <= 0 {
		return sum
	}
	return carried / covered
}
