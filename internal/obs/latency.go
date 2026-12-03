// Package obs provides low-overhead instrumentation for hot paths.
package obs

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// Histogram is a lock-free log-linear latency histogram. Each power-of-two
// range is split into subBuckets linear buckets, which bounds the relative
// error of a reported percentile to 1/subBuckets (about 6%). Recording costs
// two atomic adds (bucket and sum) and allocates nothing, so it is safe on the routing path.
//
// It covers 1ns to about 2^40 ns (about 18 minutes); larger values clamp to the top bucket.
type Histogram struct {
	counts [octaves * subBuckets]atomic.Uint64
	sum    atomic.Uint64 // nanoseconds
}

const (
	subBucketBits = 4
	subBuckets    = 1 << subBucketBits
	octaves       = 41 - subBucketBits
)

func bucketOf(ns uint64) int {
	if ns < subBuckets {
		return int(ns)
	}
	exp := bits.Len64(ns) - 1 - subBucketBits // octave above the linear range
	idx := (exp+1)*subBuckets + int(ns>>uint(exp)) - subBuckets
	if idx >= octaves*subBuckets {
		return octaves*subBuckets - 1
	}
	return idx
}

// bucketUpper returns the largest value that maps to bucket i.
func bucketUpper(i int) uint64 {
	if i < subBuckets {
		return uint64(i)
	}
	exp := i/subBuckets - 1
	sub := uint64(i%subBuckets) + subBuckets
	return (sub+1)<<uint(exp) - 1
}

// Record adds one observation.
func (h *Histogram) Record(d time.Duration) {
	ns := uint64(max(d, 0))
	h.counts[bucketOf(ns)].Add(1)
	h.sum.Add(ns)
}

// Since records the time elapsed since start.
func (h *Histogram) Since(start time.Time) { h.Record(time.Since(start)) }

// Summary is a point-in-time view of a histogram.
type Summary struct {
	Count               uint64
	Sum                 time.Duration
	Mean                time.Duration
	P50, P99, P999, Max time.Duration
}

// Counts is a copy of a histogram's buckets. Subtracting two Counts gives the
// distribution of the observations recorded between them, which is how the
// admin dashboard shows per-second percentiles from cumulative histograms.
type Counts struct {
	buckets [octaves * subBuckets]uint64
	sum     uint64
}

// Counts copies the histogram into c. Concurrent Records may be partially included.
func (h *Histogram) Counts(c *Counts) {
	for i := range c.buckets {
		c.buckets[i] = h.counts[i].Load()
	}
	c.sum = h.sum.Load()
}

// Sub sets c to cur - prev: the observations recorded between the two copies.
func (c *Counts) Sub(cur, prev *Counts) {
	for i := range c.buckets {
		c.buckets[i] = cur.buckets[i] - prev.buckets[i]
	}
	c.sum = cur.sum - prev.sum
}

// Snapshot reads the histogram. Concurrent Records may be partially included.
func (h *Histogram) Snapshot() Summary {
	var c Counts
	h.Counts(&c)
	return c.Summary()
}

// Summary computes count, mean, percentiles and maximum.
func (c *Counts) Summary() Summary {
	var n uint64
	for _, v := range c.buckets {
		n += v
	}
	s := Summary{Count: n}
	if n == 0 {
		return s
	}
	s.Sum = time.Duration(c.sum)
	s.Mean = time.Duration(c.sum / n)
	q := func(p float64) time.Duration {
		rank := uint64(p*float64(n-1)) + 1 // 1-based rank of the percentile
		var acc uint64
		for i, v := range c.buckets {
			acc += v
			if acc >= rank {
				return time.Duration(bucketUpper(i))
			}
		}
		return time.Duration(bucketUpper(len(c.buckets) - 1))
	}
	s.P50, s.P99, s.P999 = q(0.50), q(0.99), q(0.999)
	for i := len(c.buckets) - 1; i >= 0; i-- {
		if c.buckets[i] > 0 {
			s.Max = time.Duration(bucketUpper(i))
			break
		}
	}
	return s
}

// Reset zeroes the histogram (e.g. per reporting window). Concurrent records may be lost.
func (h *Histogram) Reset() {
	for i := range h.counts {
		h.counts[i].Store(0)
	}
	h.sum.Store(0)
}
