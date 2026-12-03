package obs

import (
	"bytes"
	"strings"
	"testing"
)

func TestCounterHistogramAndGaugeExposition(t *testing.T) {
	r := NewRegistry()
	c := NewCounterVec(r, "test_requests_total", "Request count.", "method", "status")
	c.Inc(Labels{"method": "GET", "status": "200"})
	c.Inc(Labels{"method": "GET", "status": "200"})
	c.Add(3, Labels{"method": "POST", "status": "500"})

	h := NewHistogramVec(r, "test_latency_seconds", "Latency.", []float64{0.1, 1}, "route")
	h.Observe(0.05, Labels{"route": "/a"})
	h.Observe(0.5, Labels{"route": "/a"})
	h.Observe(2, Labels{"route": "/a"})

	NewGaugeFunc(r, "test_events", "Event count.", func() float64 { return 7 })
	NewConstantGauge(r, "test_build_info", "Build info.", 1, Labels{"version": "test", "go": "1.27"})

	var buf bytes.Buffer
	if _, err := r.WriteTo(&buf); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"# HELP test_requests_total Request count.\n# TYPE test_requests_total counter\n",
		`test_requests_total{method="GET",status="200"} 2`,
		`test_requests_total{method="POST",status="500"} 3`,
		"# TYPE test_latency_seconds histogram",
		`test_latency_seconds_bucket{route="/a",le="0.1"} 1`,
		`test_latency_seconds_bucket{route="/a",le="1"} 2`,
		`test_latency_seconds_bucket{route="/a",le="+Inf"} 3`,
		`test_latency_seconds_sum{route="/a"} 2.55`,
		`test_latency_seconds_count{route="/a"} 3`,
		"# TYPE test_events gauge",
		"test_events 7",
		`test_build_info{go="1.27",version="test"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestLabelEscaping(t *testing.T) {
	r := NewRegistry()
	c := NewCounterVec(r, "test_escaped_total", "Escaping.", "value")
	c.Inc(Labels{"value": "a\"b\\c\nline"})

	var buf bytes.Buffer
	if _, err := r.WriteTo(&buf); err != nil {
		t.Fatalf("write: %v", err)
	}
	want := `test_escaped_total{value="a\"b\\c\nline"} 1`
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("missing %q in:\n%s", want, buf.String())
	}
}

func TestHTTPMetrics(t *testing.T) {
	r := NewRegistry()
	m := NewHTTPMetrics(r)
	m.Observe("GET", "GET /x", "200", 50_000_000, 42) // 50ms

	var buf bytes.Buffer
	if _, err := r.WriteTo(&buf); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		`signpost_http_requests_total{method="GET",route="GET /x",status="200"} 1`,
		`signpost_http_response_bytes_total{method="GET",route="GET /x"} 42`,
		`signpost_http_request_duration_seconds_count{method="GET",route="GET /x"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
