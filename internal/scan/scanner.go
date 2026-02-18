package scan

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/nicholas-masini/mnmap/internal/probe"
	"github.com/nicholas-masini/mnmap/internal/store"
)

// Config holds scan configuration.
type Config struct {
	Ports       []int
	Concurrency int
	Rate        int // tokens per second; 0 = unlimited
	Timeout     time.Duration
	Retries     int
	ProbeEnabled bool
}

// Job represents a single scan task.
type Job struct {
	Target Target
	Port   int
}

// Result represents a single scan result.
type Result struct {
	Target    Target
	Port      int
	State     string // "open", "closed", "timeout"
	LatencyMs *int64
	Reason    string
	Probes    []store.Fingerprint
}

// Run executes the scan against all targets and ports, returning results.
func Run(ctx context.Context, targets []Target, cfg Config) ([]Result, error) {
	jobs := make(chan Job, cfg.Concurrency*2)
	results := make(chan Result, cfg.Concurrency*2)

	// Rate limiter: token bucket
	var rateLimiter <-chan time.Time
	if cfg.Rate > 0 {
		ticker := time.NewTicker(time.Second / time.Duration(cfg.Rate))
		defer ticker.Stop()
		rateLimiter = ticker.C
	}

	// Start workers
	var wg sync.WaitGroup
	for i := 0; i < cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if rateLimiter != nil {
					select {
					case <-rateLimiter:
					case <-ctx.Done():
						return
					}
				}
				r := scanPort(ctx, job, cfg)
				select {
				case results <- r:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Collect results in background
	var allResults []Result
	var collectWg sync.WaitGroup
	collectWg.Add(1)
	go func() {
		defer collectWg.Done()
		for r := range results {
			allResults = append(allResults, r)
		}
	}()

	// Feed jobs
	totalJobs := len(targets) * len(cfg.Ports)
	fed := 0
	for _, t := range targets {
		for _, p := range cfg.Ports {
			select {
			case jobs <- Job{Target: t, Port: p}:
				fed++
			case <-ctx.Done():
				close(jobs)
				wg.Wait()
				close(results)
				collectWg.Wait()
				return allResults, ctx.Err()
			}
		}
	}
	_ = totalJobs
	close(jobs)
	wg.Wait()
	close(results)
	collectWg.Wait()

	return allResults, nil
}

func scanPort(ctx context.Context, job Job, cfg Config) Result {
	r := Result{
		Target: job.Target,
		Port:   job.Port,
	}

	var lastErr error
	attempts := 1 + cfg.Retries

	for attempt := 0; attempt < attempts; attempt++ {
		addr := fmt.Sprintf("%s:%d", job.Target.IP, job.Port)

		start := time.Now()
		dialer := net.Dialer{Timeout: cfg.Timeout}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		elapsed := time.Since(start)
		latMs := elapsed.Milliseconds()
		r.LatencyMs = &latMs

		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				r.State = "timeout"
				r.Reason = "context cancelled"
				return r
			}
			// Check if timeout
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				r.State = "timeout"
				r.Reason = "connection timeout"
				continue
			}
			r.State = "closed"
			r.Reason = err.Error()
			continue
		}

		r.State = "open"
		r.Reason = ""

		// Run probe if enabled and port is open
		if cfg.ProbeEnabled {
			if fp := probe.RunProbe(job.Target.IP, job.Port, conn); fp != nil {
				r.Probes = append(r.Probes, *fp)
			}
		}

		conn.Close()
		return r
	}

	if r.State == "" {
		r.State = "closed"
	}
	if lastErr != nil && r.Reason == "" {
		r.Reason = lastErr.Error()
	}
	return r
}
