package obs

import (
	"math"
	"math/rand/v2"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestBucketsMonotonicAndBounded(t *testing.T) {
	prev := -1
	for _, ns := range []uint64{0, 1, 15, 16, 17, 31, 32, 33, 1000, 1 << 20, 1<<40 - 1, 1 << 50} {
		b := bucketOf(ns)
		if b < prev {
			t.Fatalf("bucketOf(%d)=%d < previous %d", ns, b, prev)
		}
		prev = b
		if ns < 1<<40 {
			up := bucketUpper(b)
			if up < ns {
				t.Fatalf("bucketUpper(%d)=%d < value %d", b, up, ns)
			}
			if ns >= subBuckets && float64(up-ns)/float64(ns) > 1.0/subBuckets+1e-9 {
				t.Fatalf("relative error too large at %d: upper %d", ns, up)
			}
		}
	}
	for ns := uint64(0); ns < 5000; ns++ {
		if b := bucketOf(ns); bucketUpper(b) < ns || (b > 0 && bucketUpper(b-1) >= ns) {
			t.Fatalf("value %d not inside bucket %d", ns, b)
		}
	}
}

func TestPercentilesAccuracy(t *testing.T) {
	var h Histogram
	vals := make([]float64, 100000)
	for i := range vals {
		v := rand.ExpFloat64() * 50000 // ~50µs mean, long tail
		vals[i] = v
		h.Record(time.Duration(v))
	}
	sort.Float64s(vals)
	s := h.Snapshot()
	for _, c := range []struct {
		name string
		got  time.Duration
		p    float64
	}{{"p50", s.P50, .5}, {"p99", s.P99, .99}, {"p999", s.P999, .999}} {
		want := vals[int(c.p*float64(len(vals)-1))]
		if rel := math.Abs(float64(c.got)-want) / want; rel > 0.07 {
			t.Errorf("%s = %v, exact %v (rel err %.3f)", c.name, c.got, time.Duration(want), rel)
		}
	}
	if s.Count != 100000 {
		t.Errorf("count = %d", s.Count)
	}
}

func TestConcurrentRecord(t *testing.T) {
	var h Histogram
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10000; i++ {
				h.Record(time.Microsecond)
			}
		}()
	}
	wg.Wait()
	if s := h.Snapshot(); s.Count != 80000 || s.P50 < time.Microsecond || s.P50 > 1100*time.Nanosecond {
		t.Fatalf("summary = %+v", s)
	}
}

func BenchmarkRecord(b *testing.B) {
	var h Histogram
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		d := 37 * time.Microsecond
		for pb.Next() {
			h.Record(d)
		}
	})
}

func TestCountsSub(t *testing.T) {
	var h Histogram
	for i := 0; i < 1000; i++ {
		h.Record(time.Millisecond)
	}
	var a, b, d Counts
	h.Counts(&a)
	for i := 0; i < 100; i++ {
		h.Record(10 * time.Microsecond)
	}
	h.Counts(&b)
	d.Sub(&b, &a)
	s := d.Summary()
	if s.Count != 100 || s.Max > 11*time.Microsecond || s.Mean != 10*time.Microsecond {
		t.Fatalf("window summary = %+v", s)
	}
}
