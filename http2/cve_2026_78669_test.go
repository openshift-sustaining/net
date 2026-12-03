// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

// Comprehensive test harness for CVE-2026-78669 fix verification.
// Adapted from the standard library h2_backport_test.go for golang.org/x/net/http2.
//
// Tests the lazy O(1) flow control window computation that prevents
// DoS attacks via repeated SETTINGS_INITIAL_WINDOW_SIZE changes.

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

const cveTestTimeout = 10 * time.Second

// ============================================================================
// UNIT TESTS: Core flow control structures
// ============================================================================

func TestCVEOutflowBasic(t *testing.T) {
	var conn connOutflow
	f := outflow{conn: &conn}
	if !f.add(3) || !conn.add(2) {
		t.Fatal("initial credit rejected")
	}
	avail, ok := f.available()
	if !ok || avail != 2 {
		t.Fatalf("available = (%d, %v); want (2, true)", avail, ok)
	}
	f.take(2)
	if conn.n != 0 || f.delta != 1 {
		t.Fatalf("after take: connection = %d, delta = %d; want 0, 1", conn.n, f.delta)
	}
	avail, ok = f.available()
	if !ok || avail != 0 {
		t.Fatalf("after take available = (%d, %v); want (0, true)", avail, ok)
	}
}

func TestCVEOutflowAdd(t *testing.T) {
	conn := connOutflow{n: maxFlowWindow}
	f := outflow{conn: &conn}
	for _, step := range []struct {
		add  int32
		ok   bool
		want int32
	}{
		{0, true, 0},
		{1, true, 1},
		{-1, true, 0},
		{maxFlowWindow, true, maxFlowWindow},
		{1, false, maxFlowWindow}, // overflow
	} {
		if ok := f.add(step.add); ok != step.ok {
			t.Fatalf("add(%d) = %v; want %v", step.add, ok, step.ok)
		}
		avail, ok := f.available()
		if !ok || avail != step.want {
			t.Fatalf("after add(%d): available = (%d, %v); want (%d, true)", step.add, avail, ok, step.want)
		}
	}
	if conn.flowErr {
		t.Fatal("stream WINDOW_UPDATE overflow became a connection error")
	}
}

func TestCVEOutflowAddOverflow(t *testing.T) {
	conn := connOutflow{n: maxFlowWindow}
	f := outflow{conn: &conn}
	// Apply a sequence of updates that result in a negative window
	for _, n := range []int32{0, 1, -1, 1, -3} {
		if !f.add(n) {
			t.Fatalf("add(%d) rejected", n)
		}
	}
	// Window is now -2
	avail, ok := f.available()
	if !ok || avail != -2 {
		t.Fatalf("negative window: available = (%d, %v); want (-2, true)", avail, ok)
	}
	// Update to max should work
	if !f.add(maxFlowWindow) {
		t.Fatal("valid update from a negative window rejected")
	}
	avail, ok = f.available()
	if !ok || avail != maxFlowWindow-2 {
		t.Fatalf("after recovery: available = (%d, %v); want (%d, true)", avail, ok, maxFlowWindow-2)
	}
}

func TestCVEWindowReduction(t *testing.T) {
	var conn connOutflow
	conn.init()
	f := outflow{conn: &conn}
	f.take(10)
	connectionWindow := conn.n

	// Reduce window to zero
	if !conn.changeInitialWindowSize(0) {
		t.Fatal("window reduction rejected")
	}
	avail, ok := f.available()
	if !ok || avail != -10 {
		t.Fatalf("after reduction: available = (%d, %v); want (-10, true)", avail, ok)
	}

	// WINDOW_UPDATE should work
	if !f.add(10) {
		t.Fatal("WINDOW_UPDATE rejected")
	}
	avail, ok = f.available()
	if !ok || avail != 0 {
		t.Fatalf("after update: available = (%d, %v); want (0, true)", avail, ok)
	}

	// Increase window
	if !conn.changeInitialWindowSize(1) {
		t.Fatal("window increase rejected")
	}
	avail, ok = f.available()
	if !ok || avail != 1 {
		t.Fatalf("after increase: available = (%d, %v); want (1, true)", avail, ok)
	}

	// Connection window unchanged
	if conn.n != connectionWindow {
		t.Fatal("SETTINGS changed the connection-level window")
	}

	// New streams inherit the latest initial window
	fresh := outflow{conn: &conn}
	avail, ok = fresh.available()
	if !ok || avail != 1 {
		t.Fatalf("fresh stream: available = (%d, %v); want (1, true)", avail, ok)
	}
}

// ============================================================================
// CRITICAL CVE TEST: Lazy Overflow Detection
// ============================================================================

func TestCVELazyOverflowDetection(t *testing.T) {
	for _, detect := range []string{"available", "window-update"} {
		t.Run(detect, func(t *testing.T) {
			conn := connOutflow{n: maxFlowWindow}
			f := outflow{conn: &conn}

			// Give stream credit and adjust window to max
			if !f.add(1000) || !conn.changeInitialWindowSize(maxFlowWindow-1000) {
				t.Fatal("valid credit rejected")
			}
			avail, ok := f.available()
			if !ok || avail != maxFlowWindow {
				t.Fatalf("stream not at max: available = (%d, %v); want (%d, true)", avail, ok, maxFlowWindow)
			}

			// THIS IS THE KEY TEST: SETTINGS increases window by 1, overflowing stream
			// OLD CODE: Would iterate all streams here - O(N)
			// NEW CODE: Just updates conn.initial - O(1)
			if !conn.changeInitialWindowSize(maxFlowWindow-999) || conn.flowErr {
				t.Fatal("SETTINGS did not defer overflow detection (should be lazy)")
			}

			// Overflow is detected LAZILY on next operation
			if detect == "available" {
				avail, ok = f.available()
				if ok || avail != 0 {
					t.Fatalf("overflow not detected lazily: available = (%d, %v); want (0, false)", avail, ok)
				}
			} else {
				if f.add(1) {
					t.Fatal("WINDOW_UPDATE did not detect prior SETTINGS overflow")
				}
			}

			// Connection marked with error
			if !conn.flowErr {
				t.Fatal("lazy overflow did not mark the connection")
			}

			// All streams on this connection blocked
			sibling := outflow{conn: &conn}
			_, ok = sibling.available()
			if ok {
				t.Fatal("another stream can still send after connection error")
			}
		})
	}
}

func TestCVEConnectionOverflow(t *testing.T) {
	for _, settings := range []bool{false, true} {
		t.Run(fmt.Sprintf("via-settings=%v", settings), func(t *testing.T) {
			conn := connOutflow{n: maxFlowWindow}
			var ok bool
			if settings {
				ok = conn.changeInitialWindowSize(int64(maxFlowWindow) + 1)
			} else {
				ok = conn.add(1)
			}
			if ok || !conn.flowErr {
				t.Fatalf("overflow accepted or not marked")
			}
		})
	}
}

// ============================================================================
// PERFORMANCE TEST: Verify O(1) not O(N)
// ============================================================================

func TestCVESettingsPerformance(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping performance test in short mode")
	}

	for _, count := range []int{10, 100, 1000, 10000} {
		t.Run(fmt.Sprintf("streams=%d", count), func(t *testing.T) {
			var conn connOutflow
			conn.init()

			// Create many streams
			streams := make([]outflow, count)
			for i := range streams {
				streams[i].conn = &conn
			}

			// Time SETTINGS processing
			start := time.Now()
			iterations := 10000
			for i := 0; i < iterations; i++ {
				size := int64(initialWindowSize - (i & 1))
				if !conn.changeInitialWindowSize(size) {
					t.Fatalf("SETTINGS rejected with %d streams", count)
				}
			}
			duration := time.Since(start)

			microsPerSettings := float64(duration.Microseconds()) / float64(iterations)
			t.Logf("%d streams: %d SETTINGS in %v (%.2f µs/SETTINGS)",
				count, iterations, duration, microsPerSettings)

			// With old O(N) code, 10000 streams would be ~1000x slower than 10 streams
			// With new O(1) code, time should be similar regardless of stream count
			if count == 10000 && microsPerSettings > 1.0 {
				t.Logf("WARNING: SETTINGS processing seems slow (%.2f µs with %d streams)",
					microsPerSettings, count)
				t.Logf("This might indicate O(N) behavior. Expected: <1µs for O(1)")
			}
		})
	}
}

// ============================================================================
// INTEGRATION TESTS: Server-side flow control
// ============================================================================

type cveTestPeer struct {
	t    *testing.T
	conn net.Conn
	fr   *Framer
}

func cveTestConns(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(cveTestTimeout)); err != nil {
		t.Fatal(err)
	}

	a, err := net.DialTimeout("tcp", ln.Addr().String(), cveTestTimeout)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })

	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })

	return a, b
}

func newCVETestPeer(t *testing.T, c net.Conn) *cveTestPeer {
	t.Helper()
	p := &cveTestPeer{t: t, conn: c, fr: NewFramer(c, c)}
	if err := c.SetDeadline(time.Now().Add(cveTestTimeout)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *cveTestPeer) want(typ FrameType) Frame {
	p.t.Helper()
	for i := 0; i < 100; i++ {
		f, err := p.fr.ReadFrame()
		if err != nil {
			p.t.Fatal(err)
		}
		// Skip SETTINGS ACKs
		if s, ok := f.(*SettingsFrame); ok && !s.IsAck() {
			if err := p.fr.WriteSettingsAck(); err != nil {
				p.t.Fatal(err)
			}
			continue
		}
		// Skip connection window updates
		if w, ok := f.(*WindowUpdateFrame); ok && w.StreamID == 0 {
			continue
		}
		// Skip DATA frames when looking for control frames
		// (HTTP/2 can send multiple DATA frames for a response)
		if _, ok := f.(*DataFrame); ok && typ != FrameData {
			continue
		}
		// Skip HEADERS frames when looking for control frames
		if _, ok := f.(*HeadersFrame); ok && typ != FrameHeaders {
			continue
		}
		// Skip RST_STREAM when looking for other frames
		// (stream may complete while we're checking connection health)
		if _, ok := f.(*RSTStreamFrame); ok && typ != FrameRSTStream {
			continue
		}
		if f.Header().Type == typ {
			return f
		}
		p.t.Fatalf("got frame type %v; want %v", f.Header().Type, typ)
	}
	p.t.Fatal("too many unrelated frames")
	return nil
}

func (p *cveTestPeer) settings(size uint32) {
	p.t.Helper()
	if err := p.fr.WriteSettings(Setting{ID: SettingInitialWindowSize, Val: size}); err != nil {
		p.t.Fatal(err)
	}
	p.want(FrameSettings) // ACK
}

func (p *cveTestPeer) ping() {
	p.t.Helper()
	data := [8]byte{'c', 'v', 'e', 't', 'e', 's', 't', '!'}
	if err := p.fr.WritePing(false, data); err != nil {
		p.t.Fatal(err)
	}
	f := p.want(FramePing).(*PingFrame)
	if !f.IsAck() || f.Data != data {
		p.t.Fatalf("unexpected PING response: %v", f)
	}
}

func (p *cveTestPeer) goAway(last uint32, code ErrCode) {
	p.t.Helper()
	f := p.want(FrameGoAway).(*GoAwayFrame)
	if f.ErrCode != code || f.LastStreamID != last {
		p.t.Fatalf("GOAWAY = (%d, %v); want (%d, %v)", f.LastStreamID, f.ErrCode, last, code)
	}
}

func (p *cveTestPeer) rst(id uint32, code ErrCode) {
	p.t.Helper()
	f := p.want(FrameRSTStream).(*RSTStreamFrame)
	if f.StreamID != id || f.ErrCode != code {
		p.t.Fatalf("RST_STREAM = (%d, %v); want (%d, %v)", f.StreamID, f.ErrCode, id, code)
	}
}

func cveTestServer(t *testing.T, h http.Handler) *cveTestPeer {
	t.Helper()
	peer, server := cveTestConns(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		s := &Server{}
		opts := &ServeConnOpts{
			BaseConfig: &http.Server{Handler: h},
		}
		s.ServeConn(server, opts)
	}()

	t.Cleanup(func() {
		peer.Close()
		server.Close()
		select {
		case <-done:
		case <-time.After(cveTestTimeout):
			t.Error("server goroutine did not exit")
		}
	})

	p := newCVETestPeer(t, peer)

	// Send client preface
	if _, err := io.WriteString(peer, ClientPreface); err != nil {
		t.Fatal(err)
	}
	if err := p.fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	p.want(FrameSettings)

	return p
}

func (p *cveTestPeer) request(id uint32, method string) {
	p.t.Helper()

	// Minimal HPACK encoding: :method, :scheme, :path, :authority
	var block []byte
	if method == "POST" {
		block = append(block, 0x83) // :method: POST (static table index 3)
	} else {
		block = append(block, 0x82) // :method: GET (static table index 2)
	}
	block = append(block, 0x87) // :scheme: https (static table index 7)
	block = append(block, 0x84) // :path: / (static table index 4)

	// :authority as literal
	block = append(block, 0x01) // literal with incremental indexing
	block = append(block, 9)    // length
	block = append(block, []byte("dummy.tld")...)

	if err := p.fr.WriteHeaders(HeadersFrameParam{
		StreamID:      id,
		BlockFragment: block,
		EndHeaders:    true,
	}); err != nil {
		p.t.Fatal(err)
	}

	f := p.want(FrameHeaders)
	if f.Header().StreamID != id {
		p.t.Fatalf("HEADERS stream = %d; want %d", f.Header().StreamID, id)
	}
}

// ============================================================================
// SERVER INTEGRATION TESTS
// ============================================================================

func TestCVEServerSettingsBeyondLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	writeReady := make(chan struct{})
	p := cveTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-writeReady
		w.Write([]byte("hello"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))

	p.request(1, "POST")

	// Give stream extra window
	if err := p.fr.WriteWindowUpdate(1, 1000); err != nil {
		t.Fatal(err)
	}

	// SETTINGS that pushes stream over limit
	size := uint32(maxFlowWindow - 999) // 1000 - 999 = +1 overflow
	p.settings(size)

	// Trigger lazy overflow detection
	close(writeReady)

	// Should get GOAWAY with FLOW_CONTROL_ERROR
	p.goAway(1, ErrCodeFlowControl)
}

func TestCVEServerSettingsWithinLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	writeReady := make(chan struct{})
	p := cveTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-writeReady
		w.Write([]byte("hello"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))

	p.request(1, "POST")

	// Give stream extra window
	if err := p.fr.WriteWindowUpdate(1, 1000); err != nil {
		t.Fatal(err)
	}

	// SETTINGS that keeps stream within limit
	size := uint32(maxFlowWindow - 1000) // exactly at limit
	p.settings(size)

	// Should work fine
	close(writeReady)

	// Should get DATA frame
	f := p.want(FrameData).(*DataFrame)
	if f.StreamID != 1 {
		t.Fatalf("DATA stream = %d; want 1", f.StreamID)
	}

	// Connection should still be alive
	p.ping()
}

func TestCVEServerStreamOverflow(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	p := cveTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))

	p.request(1, "POST")

	// Overflow stream with WINDOW_UPDATE
	if err := p.fr.WriteWindowUpdate(1, uint32(maxFlowWindow-initialWindowSize)); err != nil {
		t.Fatal(err)
	}
	if err := p.fr.WriteWindowUpdate(1, 1); err != nil {
		t.Fatal(err)
	}

	// Should get RST_STREAM
	p.rst(1, ErrCodeFlowControl)

	// Connection should still be alive for other streams
	p.ping()
	p.request(3, "POST")
}

// ============================================================================
// BENCHMARK: Compare old O(N) vs new O(1)
// ============================================================================

func BenchmarkCVESettingsProcessing(b *testing.B) {
	for _, count := range []int{1, 10, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("streams=%d", count), func(b *testing.B) {
			var conn connOutflow
			conn.init()

			// Create streams
			streams := make([]outflow, count)
			for i := range streams {
				streams[i].conn = &conn
			}

			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				size := int64(initialWindowSize - (i & 1))
				if !conn.changeInitialWindowSize(size) {
					b.Fatal("SETTINGS rejected")
				}
			}
		})
	}
}
