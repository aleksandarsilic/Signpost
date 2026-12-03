// Package obs contains the observability primitives: a small Prometheus
// text-format registry and request-scoped logging helpers.
//
// Metrics are deliberately dependency-free. Only counters, histograms and
// gauges are needed here, and writing the exposition format directly keeps the
// binary free of a large client library while remaining scrape-compatible.
package obs

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Labels is a set of label name/value pairs.
type Labels map[string]string

type collector interface {
	writeTo(w io.Writer)
}

// Registry renders all registered collectors in Prometheus text format.
type Registry struct {
	mu         sync.Mutex
	collectors []collector
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{} }

func (r *Registry) register(c collector) {
	r.mu.Lock()
	r.collectors = append(r.collectors, c)
	r.mu.Unlock()
}

// WriteTo writes the full exposition.
func (r *Registry) WriteTo(w io.Writer) (int64, error) {
	r.mu.Lock()
	collectors := append([]collector(nil), r.collectors...)
	r.mu.Unlock()
	cw := &countingWriter{w: w}
	for _, c := range collectors {
		c.writeTo(cw)
		if cw.err != nil {
			return cw.n, cw.err
		}
	}
	return cw.n, cw.err
}

type countingWriter struct {
	w   io.Writer
	n   int64
	err error
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	c.err = err
	return n, err
}

func validMetricName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '_', r == ':':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

func writeMeta(w io.Writer, name, typ, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, typ)
}

func escapeHelp(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, "\n", `\n`)
}

func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return strings.ReplaceAll(s, `"`, `\"`)
}

func formatFloat(f float64) string {
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func formatLabels(names []string, values []string, extra ...string) string {
	if len(names) == 0 && len(extra) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(name)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(values[i]))
		b.WriteByte('"')
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if len(names) > 0 || i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(extra[i])
		b.WriteString(`="`)
		b.WriteString(escapeLabel(extra[i+1]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func orderedLabels(names []string, l Labels) ([]string, string, error) {
	values := make([]string, len(names))
	for i, name := range names {
		v, ok := l[name]
		if !ok {
			return nil, "", fmt.Errorf("missing label %q", name)
		}
		values[i] = v
	}
	if len(l) != len(names) {
		return nil, "", fmt.Errorf("expected labels %v, got %v", names, l)
	}
	key := strings.Join(values, "\x00")
	return values, key, nil
}

// CounterVec is a monotonically increasing metric partitioned by labels.
type CounterVec struct {
	name       string
	help       string
	labelNames []string

	mu     sync.Mutex
	series map[string]*counterSeries
}

type counterSeries struct {
	values []string
	value  float64
}

// NewCounterVec registers a counter family.
func NewCounterVec(r *Registry, name, help string, labelNames ...string) *CounterVec {
	if !validMetricName(name) {
		panic("obs: invalid metric name " + name)
	}
	c := &CounterVec{name: name, help: help, labelNames: labelNames, series: map[string]*counterSeries{}}
	r.register(c)
	return c
}

// Inc adds one to the series identified by labels.
func (c *CounterVec) Inc(labels Labels) { c.Add(1, labels) }

// Add increases the series identified by labels.
func (c *CounterVec) Add(delta float64, labels Labels) {
	values, key, err := orderedLabels(c.labelNames, labels)
	if err != nil {
		panic("obs: " + c.name + ": " + err.Error())
	}
	c.mu.Lock()
	s := c.series[key]
	if s == nil {
		s = &counterSeries{values: values}
		c.series[key] = s
	}
	s.value += delta
	c.mu.Unlock()
}

// Value returns the current value for a series (used by tests).
func (c *CounterVec) Value(labels Labels) float64 {
	_, key, err := orderedLabels(c.labelNames, labels)
	if err != nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.series[key]; s != nil {
		return s.value
	}
	return 0
}

func (c *CounterVec) writeTo(w io.Writer) {
	writeMeta(w, c.name, "counter", c.help)
	c.mu.Lock()
	rows := make([]*counterSeries, 0, len(c.series))
	for _, s := range c.series {
		rows = append(rows, s)
	}
	c.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return lessValues(rows[i].values, rows[j].values) })
	for _, s := range rows {
		fmt.Fprintf(w, "%s%s %s\n", c.name, formatLabels(c.labelNames, s.values), formatFloat(s.value))
	}
}

func lessValues(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// HistogramVec is a cumulative histogram partitioned by labels.
type HistogramVec struct {
	name       string
	help       string
	labelNames []string
	buckets    []float64

	mu     sync.Mutex
	series map[string]*histogramSeries
}

type histogramSeries struct {
	values []string
	counts []uint64
	sum    float64
	count  uint64
}

// DefaultBuckets are suited to HTTP request durations in seconds.
var DefaultBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// NewHistogramVec registers a histogram family.
func NewHistogramVec(r *Registry, name, help string, buckets []float64, labelNames ...string) *HistogramVec {
	if !validMetricName(name) {
		panic("obs: invalid metric name " + name)
	}
	if len(buckets) == 0 {
		buckets = DefaultBuckets
	}
	h := &HistogramVec{
		name:       name,
		help:       help,
		labelNames: labelNames,
		buckets:    append([]float64(nil), buckets...),
		series:     map[string]*histogramSeries{},
	}
	sort.Float64s(h.buckets)
	r.register(h)
	return h
}

// Observe records a value in the series identified by labels.
func (h *HistogramVec) Observe(v float64, labels Labels) {
	values, key, err := orderedLabels(h.labelNames, labels)
	if err != nil {
		panic("obs: " + h.name + ": " + err.Error())
	}
	h.mu.Lock()
	s := h.series[key]
	if s == nil {
		s = &histogramSeries{values: values, counts: make([]uint64, len(h.buckets))}
		h.series[key] = s
	}
	for i, le := range h.buckets {
		if v <= le {
			s.counts[i]++
			break
		}
	}
	s.sum += v
	s.count++
	h.mu.Unlock()
}

func (h *HistogramVec) writeTo(w io.Writer) {
	writeMeta(w, h.name, "histogram", h.help)
	h.mu.Lock()
	rows := make([]*histogramSeries, 0, len(h.series))
	for _, s := range h.series {
		rows = append(rows, s)
	}
	h.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return lessValues(rows[i].values, rows[j].values) })
	for _, s := range rows {
		var cumulative uint64
		for i, le := range h.buckets {
			cumulative += s.counts[i]
			fmt.Fprintf(w, "%s_bucket%s %d\n",
				h.name,
				formatLabels(h.labelNames, s.values, "le", formatFloat(le)),
				cumulative)
		}
		fmt.Fprintf(w, "%s_bucket%s %d\n",
			h.name,
			formatLabels(h.labelNames, s.values, "le", "+Inf"),
			s.count)
		fmt.Fprintf(w, "%s_sum%s %s\n", h.name, formatLabels(h.labelNames, s.values), formatFloat(s.sum))
		fmt.Fprintf(w, "%s_count%s %d\n", h.name, formatLabels(h.labelNames, s.values), s.count)
	}
}

// GaugeFunc is evaluated at scrape time.
type GaugeFunc struct {
	name  string
	help  string
	value func() float64
}

// NewGaugeFunc registers a gauge whose value is computed on every scrape.
func NewGaugeFunc(r *Registry, name, help string, fn func() float64) *GaugeFunc {
	if !validMetricName(name) {
		panic("obs: invalid metric name " + name)
	}
	g := &GaugeFunc{name: name, help: help, value: fn}
	r.register(g)
	return g
}

func (g *GaugeFunc) writeTo(w io.Writer) {
	writeMeta(w, g.name, "gauge", g.help)
	fmt.Fprintf(w, "%s %s\n", g.name, formatFloat(g.value()))
}

// ConstantGauge is a gauge with fixed labels and value, such as build info.
type ConstantGauge struct {
	name       string
	help       string
	labelNames []string
	values     []string
	value      float64
}

// NewConstantGauge registers a gauge that always reports the same value.
func NewConstantGauge(r *Registry, name, help string, value float64, labels Labels) *ConstantGauge {
	if !validMetricName(name) {
		panic("obs: invalid metric name " + name)
	}
	names := make([]string, 0, len(labels))
	for k := range labels {
		names = append(names, k)
	}
	sort.Strings(names)
	values, _, err := orderedLabels(names, labels)
	if err != nil {
		panic("obs: " + err.Error())
	}
	g := &ConstantGauge{name: name, help: help, labelNames: names, values: values, value: value}
	r.register(g)
	return g
}

func (g *ConstantGauge) writeTo(w io.Writer) {
	writeMeta(w, g.name, "gauge", g.help)
	fmt.Fprintf(w, "%s%s %s\n", g.name, formatLabels(g.labelNames, g.values), formatFloat(g.value))
}

// HTTPMetrics bundles the standard HTTP metrics.
type HTTPMetrics struct {
	Requests *CounterVec
	Duration *HistogramVec
	Bytes    *CounterVec
}

// NewHTTPMetrics registers HTTP request metrics.
func NewHTTPMetrics(r *Registry) *HTTPMetrics {
	return &HTTPMetrics{
		Requests: NewCounterVec(r, "signpost_http_requests_total", "HTTP requests handled.", "method", "route", "status"),
		Duration: NewHistogramVec(r, "signpost_http_request_duration_seconds", "HTTP request latency in seconds.", DefaultBuckets, "method", "route"),
		Bytes:    NewCounterVec(r, "signpost_http_response_bytes_total", "Response body bytes written.", "method", "route"),
	}
}

// Observe records one completed request.
func (m *HTTPMetrics) Observe(method, route, status string, duration time.Duration, bytes int) {
	m.Requests.Inc(Labels{"method": method, "route": route, "status": status})
	m.Duration.Observe(duration.Seconds(), Labels{"method": method, "route": route})
	m.Bytes.Add(float64(bytes), Labels{"method": method, "route": route})
}
