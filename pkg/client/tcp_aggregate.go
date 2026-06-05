package client

import (
	"github.com/iqhive/netsplain/pkg/common"
)

func aggregateTCPStreams(streams []common.TestResult, intervals []common.IntervalMetric, d common.Direction, testType common.TestType, size common.TestSize, parallel int, requestSize int64) common.TestResult {
	var total common.TestResult
	var throughputs []float64
	var latencies []float64
	var ttfbs []float64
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

		throughputs = append(throughputs, r.MeanThroughput)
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

	aggregate := sumFloat64(throughputs)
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

func applyFastOpenAggregate(total *common.TestResult, streams []common.TestResult) {
	for i := range streams {
		r := &streams[i]
		total.FastOpenDataSent += r.FastOpenDataSent
		if r.FastOpenSuccessful {
			total.FastOpenSuccessful = true
		}
		if total.MTU == 0 && r.MTU > 0 {
			total.MTU = r.MTU
		}
	}
}

func sumFloat64(values []float64) float64 {
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum
}
