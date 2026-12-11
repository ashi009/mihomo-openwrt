package smart

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

func newTestEngine(t *testing.T, cfg Config, nowFn func() time.Time) *Engine {
	t.Helper()
	eng, err := NewEngine(cfg)
	if err != nil {
		t.Fatal(err)
	}
	eng.nowFn = nowFn
	return eng
}

func TestCostParser(t *testing.T) {
	cp, err := newCostParser("", nil)
	if err != nil {
		t.Fatalf("default newCostParser failed: %v", err)
	}

	cases := []struct {
		name string
		want float64
	}{
		{"HK-0.5x-BGP", 0.5},
		{"US 1.5X", 1.5},
		{"US 纽约-0.01x", 0.01},
		{"JP 2倍专线", 2.0},
		{"SG ×3", 3.0},
		{"TW-Regular", 1.0},
		{"KR-0x-Free", minCostMultiplier},
		{"XX-999x-Expensive", maxCostMultiplier},
	}
	for _, tc := range cases {
		got := cp.Multiplier(tc.name)
		if math.Abs(got-tc.want) > 1e-9 {
			t.Errorf("Multiplier(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}

	if got, want := cp.Factor("HK-2x"), math.Pow(2, DefaultCostPower); math.Abs(got-want) > 1e-9 {
		t.Errorf("Factor(2x) = %v, want %v", got, want)
	}

	zero := 0.0
	cpZero, err := newCostParser("", &zero)
	if err != nil {
		t.Fatalf("zero power newCostParser failed: %v", err)
	}
	if got := cpZero.Factor("HK-5x"); got != 1.0 {
		t.Errorf("zero-power Factor = %v, want 1.0", got)
	}

	cpCustom, err := newCostParser(`\[rate=([0-9.]+)\]`, nil)
	if err != nil {
		t.Fatalf("custom newCostParser failed: %v", err)
	}
	if got := cpCustom.Multiplier("node [rate=2.5]"); got != 2.5 {
		t.Errorf("custom Multiplier = %v, want 2.5", got)
	}

	if _, err := newCostParser("no-capture-group", nil); err == nil {
		t.Fatal("expected error for regex without capture group")
	}
	neg := -0.5
	if _, err := newCostParser("", &neg); err == nil {
		t.Fatal("expected error for negative cost-power")
	}
}

func probeSeries(start time.Time, step time.Duration, delays ...uint16) []C.DelayHistory {
	out := make([]C.DelayHistory, len(delays))
	for i, d := range delays {
		out[i] = C.DelayHistory{
			Time:  start.Add(time.Duration(i) * step),
			Delay: d,
		}
	}
	return out
}

func TestDualWindowReliabilityAndDecay(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	// Steady node: 20/20 probes succeed at 120ms.
	steadyHist := probeSeries(base, 5*time.Minute,
		120, 120, 120, 120, 120, 120, 120, 120, 120, 120,
		120, 120, 120, 120, 120, 120, 120, 120, 120, 120,
	)
	// Flaky node: faster (70ms), ~85% success overall (3 failures over 20 probes).
	flakyHist := probeSeries(base, 5*time.Minute,
		70, 70, 0, 70, 70, 70, 70, 0, 70, 70,
		70, 70, 70, 0, 70, 70, 70, 70, 70, 70,
	)

	now = base.Add(100 * time.Minute)
	proxies := []ProxySnapshot{
		{Name: "flaky", Alive: true, History: flakyHist},
		{Name: "steady", Alive: true, History: steadyHist},
	}
	if got := eng.Primary(proxies); got != "steady" {
		t.Fatalf("Primary = %q, want steady (100%% 120ms should beat ~85%% 70ms)", got)
	}

	// After 24h idle decay, old failures in long window (halfLife 8h) decay significantly.
	now = now.Add(48 * time.Hour)
	ranks := eng.Rankings(proxies)
	for _, r := range ranks {
		if r.Name == "flaky" {
			st := eng.ExportStats()["flaky"]
			// After 48h (6 half-lives of 8h), betaLong decays by 2^-6 = 1/64 -> near prior.
			m := eng.scoreNodeLocked("flaky", st, now)
			if m.rel < 0.90 {
				t.Fatalf("expected decayed reliability >= 0.90 after 48h, got %.3f", m.rel)
			}
		}
	}
}

func TestHysteresisPreventsFlapping(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{Tolerance: 20}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "A", Alive: true, History: probeSeries(base, time.Minute, 100, 100, 100)},
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 110, 110, 110)},
	}
	now = base.Add(3 * time.Minute)
	if got := eng.Primary(proxies); got != "A" {
		t.Fatalf("initial Primary = %q, want A", got)
	}

	// B becomes slightly faster (90ms vs A 100ms): diff is ~10ms (< max(20, 15%)), keep A.
	proxies[1].History = append(proxies[1].History, C.DelayHistory{Time: base.Add(4 * time.Minute), Delay: 75})
	now = base.Add(4 * time.Minute)
	if got := eng.Primary(proxies); got != "A" {
		t.Fatalf("within hysteresis Primary = %q, want A", got)
	}

	// B drops cleanly to 40ms across probes: beats A by >20ms and >15%, should switch to B.
	proxies[1].History = append(proxies[1].History,
		C.DelayHistory{Time: base.Add(5 * time.Minute), Delay: 40},
		C.DelayHistory{Time: base.Add(6 * time.Minute), Delay: 40},
		C.DelayHistory{Time: base.Add(7 * time.Minute), Delay: 40},
		C.DelayHistory{Time: base.Add(8 * time.Minute), Delay: 40},
	)
	now = base.Add(8 * time.Minute)
	if got := eng.Primary(proxies); got != "B" {
		t.Fatalf("after large improvement Primary = %q, want B", got)
	}
}

func TestCooldownBackoffAndProbeRecovery(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "A", Alive: true, History: probeSeries(base, time.Minute, 50, 50)},
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 80, 80)},
		{Name: "C", Alive: true, History: probeSeries(base, time.Minute, 90, 90)},
	}
	now = base.Add(2 * time.Minute)
	if got := eng.Primary(proxies); got != "A" {
		t.Fatalf("initial Primary = %q, want A", got)
	}

	// Single dial/first-byte failure puts A into 30s cooldown; B becomes primary.
	eng.RecordNodeFailure("A", len(proxies))
	cands := eng.SelectCandidates(proxies, "example.com", false)
	if len(cands) != 3 || cands[0] != "B" || cands[2] != "A" {
		t.Fatalf("candidates after 1st failure = %v, want [B C A]", cands)
	}

	// Still cooled down at +20s.
	now = now.Add(20 * time.Second)
	if got := eng.Primary(proxies); got != "B" {
		t.Fatalf("at +20s Primary = %q, want B", got)
	}

	// A fresh healthcheck probe AFTER cooldownSetAt clears cooldown.
	proxies[0].History = append(proxies[0].History, C.DelayHistory{Time: now.Add(time.Second), Delay: 50})
	now = now.Add(2 * time.Second)
	eng.Ingest(proxies)
	if !eng.stats["A"].cooldownUntil.IsZero() {
		t.Fatalf("expected A cooldownUntil cleared after fresh probe, got %v", eng.stats["A"].cooldownUntil)
	}

	// Repeated failures without recovery grow backoff exponentially: 30s -> 60s -> 120s.
	eng.RecordDialSuccess("A", "")
	eng.RecordNodeFailure("A", 5)
	st := eng.stats["A"]
	if d := st.cooldownUntil.Sub(now); d != 30*time.Second {
		t.Fatalf("1st cooldown = %v, want 30s", d)
	}
	now = now.Add(31 * time.Second)
	eng.RecordNodeFailure("A", 5)
	if d := st.cooldownUntil.Sub(now); d != 60*time.Second {
		t.Fatalf("2nd cooldown = %v, want 60s", d)
	}
}

func TestGroupPanicGuard(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "N1", Alive: true, History: probeSeries(base, time.Minute, 50)},
		{Name: "N2", Alive: true, History: probeSeries(base, time.Minute, 60)},
		{Name: "N3", Alive: true, History: probeSeries(base, time.Minute, 70)},
		{Name: "N4", Alive: true, History: probeSeries(base, time.Minute, 80)},
	}
	now = base.Add(time.Minute)
	eng.Ingest(proxies)

	// First failure: below threshold (4/2 = 2), normal cooldown.
	eng.RecordNodeFailure("N1", 4)
	// Second node fails within 15s: >= 50% of group -> Panic Guard trips, N2 must NOT be cooled down or penalized.
	now = now.Add(2 * time.Second)
	eng.RecordNodeFailure("N2", 4)

	st2 := eng.stats["N2"]
	if st2.BetaShort != 0 || st2.BetaLong != 0 {
		t.Fatalf("Panic Guard failed: N2 beta mutated (short=%v, long=%v)", st2.BetaShort, st2.BetaLong)
	}
	if !st2.cooldownUntil.IsZero() {
		t.Fatalf("Panic Guard failed: N2 entered cooldown %v", st2.cooldownUntil)
	}
}

func TestHostStickinessLRUCapAndBypass(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	if got := EffectiveHost("chat.openai.com.", netip.Addr{}); got != "openai.com" {
		t.Fatalf("EffectiveHost(chat.openai.com.) = %q, want openai.com", got)
	}
	if got := EffectiveHost("api.example.co.jp", netip.Addr{}); got != "example.co.jp" {
		t.Fatalf("EffectiveHost(api.example.co.jp) = %q, want example.co.jp", got)
	}
	if got := EffectiveHost("", netip.MustParseAddr("1.1.1.1")); got != "1.1.1.1" {
		t.Fatalf("EffectiveHost(ip) = %q, want 1.1.1.1", got)
	}

	proxies := []ProxySnapshot{
		{Name: "A", Alive: true, History: probeSeries(base, time.Minute, 80)},
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 100)},
	}
	now = base.Add(time.Minute)

	// Pin example.com to B.
	eng.RecordDialSuccess("B", "example.com")
	cands := eng.SelectCandidates(proxies, "example.com", false)
	if cands[0] != "B" {
		t.Fatalf("expected pinned B first for example.com, got %v", cands)
	}

	// If B enters cooldown, SelectCandidates must immediately bypass B.
	eng.RecordNodeFailure("B", 5)
	cands = eng.SelectCandidates(proxies, "example.com", false)
	if cands[0] != "A" {
		t.Fatalf("expected cooldown to bypass pinned B, got %v", cands)
	}

	// Recover B, verify >1.5x degradation also unpins B.
	eng.RecordDialSuccess("B", "example.com")
	proxies[1].History = append(proxies[1].History,
		C.DelayHistory{Time: now.Add(time.Second), Delay: 300},
		C.DelayHistory{Time: now.Add(2 * time.Second), Delay: 300},
		C.DelayHistory{Time: now.Add(3 * time.Second), Delay: 300},
		C.DelayHistory{Time: now.Add(4 * time.Second), Delay: 300},
	)
	now = now.Add(5 * time.Second)
	cands = eng.SelectCandidates(proxies, "example.com", false)
	if cands[0] != "A" {
		t.Fatalf("expected >1.5x degraded B to lose pin, got %v", cands)
	}

	// Verify LRU capacity cap (256).
	for i := 0; i < 300; i++ {
		eng.hosts.Pin("h"+string(rune('a'+i%26))+string(rune('a'+i/26))+".com", "A", now)
	}
	if len(eng.hosts.items) != defaultHostCapacity {
		t.Fatalf("hostLRU size = %d, want %d", len(eng.hosts.items), defaultHostCapacity)
	}
}

type mockSyscallConn struct {
	N.ExtendedConn
	readBuf          bytes.Buffer
	eofZero          bool
	readErr          error
	closeWriteCalled bool
}

func (m *mockSyscallConn) Chains() C.Chain                  { return nil }
func (m *mockSyscallConn) ProviderChains() C.Chain          { return nil }
func (m *mockSyscallConn) AppendToChains(C.ProxyAdapter)    {}
func (m *mockSyscallConn) RemoteDestination() string        { return "" }
func (m *mockSyscallConn) SyscallConn() (syscall.RawConn, error) {
	return nil, nil
}
func (m *mockSyscallConn) CloseWrite() error {
	m.closeWriteCalled = true
	return nil
}
func (m *mockSyscallConn) Read(b []byte) (int, error) {
	if m.readErr != nil {
		return 0, m.readErr
	}
	if m.eofZero {
		return 0, io.EOF
	}
	return m.readBuf.Read(b)
}
func (m *mockSyscallConn) ReadBuffer(buffer *buf.Buffer) error {
	if m.readErr != nil {
		return m.readErr
	}
	if m.eofZero {
		return io.EOF
	}
	_, err := buffer.ReadOnceFrom(&m.readBuf)
	return err
}

func TestFirstReadCallbackConnPreservesUnwrapForSplice(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()

	raw := &mockSyscallConn{
		ExtendedConn: N.NewExtendedConn(left),
	}
	raw.readBuf.WriteString("hello")

	calls := 0
	var gotErr error
	wrapped := NewFirstReadCallbackConn(raw, func(err error) {
		calls++
		gotErr = err
	})

	// Writer direction must peel immediately to raw syscall.Conn.
	if w := N.UnwrapWriter(wrapped); w != raw {
		t.Fatalf("UnwrapWriter(wrapped) = %T, want raw *mockSyscallConn", w)
	}
	// Reader direction stays wrapped before first read.
	if r := N.UnwrapReader(wrapped); r != wrapped {
		t.Fatalf("UnwrapReader before first read = %T, want wrapped", r)
	}

	b := make([]byte, 8)
	n, err := wrapped.Read(b)
	if err != nil || n != 5 {
		t.Fatalf("first Read = (%d, %v), want (5, nil)", n, err)
	}
	if calls != 1 || gotErr != nil {
		t.Fatalf("callback = (%d, %v), want (1, nil)", calls, gotErr)
	}

	// After first read, Reader must peel cleanly all the way to raw syscall.Conn!
	if r := N.UnwrapReader(wrapped); r != raw {
		t.Fatalf("UnwrapReader after first read = %T, want raw *mockSyscallConn", r)
	}

	// 0-byte io.EOF on first ReadBuffer is a clean close and must NOT fire failure callback.
	rawEOF := &mockSyscallConn{
		ExtendedConn: N.NewExtendedConn(left),
		eofZero:      true,
	}
	eofCalls := 0
	wrappedEOF := NewFirstReadCallbackConn(rawEOF, func(err error) {
		eofCalls++
	})
	rb := buf.New()
	defer rb.Release()
	_ = wrappedEOF.ReadBuffer(rb)
	if eofCalls != 0 {
		t.Fatalf("0-byte EOF first ReadBuffer callback calls = %d, want 0", eofCalls)
	}

	// Local CloseWrite before peer error must also suppress callback.
	rawClosed := &mockSyscallConn{
		ExtendedConn: N.NewExtendedConn(left),
		readErr:      syscall.ECONNRESET,
	}
	closedCalls := 0
	wrappedClosed := NewFirstReadCallbackConn(rawClosed, func(err error) {
		closedCalls++
	})
	if cw, ok := wrappedClosed.(interface{ CloseWrite() error }); !ok {
		t.Fatalf("wrappedClosed missing CloseWrite")
	} else if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite err = %v", err)
	}
	if !rawClosed.closeWriteCalled {
		t.Fatalf("expected CloseWrite to delegate to underlying conn")
	}
	_, _ = wrappedClosed.Read(b)
	if closedCalls != 0 {
		t.Fatalf("post-CloseWrite error callback calls = %d, want 0", closedCalls)
	}

	// Genuine first-byte transport error before local close must report the error.
	rawReset := &mockSyscallConn{
		ExtendedConn: N.NewExtendedConn(left),
		readErr:      syscall.ECONNRESET,
	}
	resetCalls := 0
	var resetErr error
	wrappedReset := NewFirstReadCallbackConn(rawReset, func(err error) {
		resetCalls++
		resetErr = err
	})
	_, _ = wrappedReset.Read(b)
	if resetCalls != 1 || resetErr != syscall.ECONNRESET {
		t.Fatalf("transport error callback = (%d, %v), want (1, ECONNRESET)", resetCalls, resetErr)
	}
}

func TestStorePersistenceAndLegacyTolerance(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "cache.db")
	db, err := bbolt.Open(dbPath, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	eng.Ingest([]ProxySnapshot{
		{Name: "jp1", Alive: true, History: probeSeries(base, time.Minute, 50, 60)},
		{Name: "stale", Alive: true, History: probeSeries(base, time.Minute, 100)},
	})
	if err := SaveGroup(db, "JP", eng.ExportStats()); err != nil {
		t.Fatal(err)
	}

	// Inject a corrupt/legacy entry under the same prefix; LoadGroup must ignore it.
	_ = db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(smartStatsBucket)
		return b.Put(append(groupKeyPrefix("JP"), []byte("legacy-binary")...), []byte{0xff, 0x00, 0x01})
	})

	// Prune stale when saving again without it.
	stats := eng.ExportStats()
	delete(stats, "stale")
	if err := SaveGroup(db, "JP", stats); err != nil {
		t.Fatal(err)
	}

	loaded := LoadGroup(db, "JP")
	if len(loaded) != 1 || loaded["jp1"] == nil {
		t.Fatalf("LoadGroup returned %+v, want only jp1", loaded)
	}

	// Import 8h later: long-window values decay by 0.5x.
	now = base.Add(8 * time.Hour)
	eng2 := newTestEngine(t, Config{}, func() time.Time { return now })
	eng2.ImportStats(loaded)
	st2 := eng2.ExportStats()["jp1"]
	if math.Abs(st2.AlphaLong-1.0) > 0.05 {
		t.Fatalf("expected AlphaLong decayed to ~1.0 after 8h, got %.3f", st2.AlphaLong)
	}

	if err := FlushAll(db); err != nil {
		t.Fatal(err)
	}
	if after := LoadGroup(db, "JP"); len(after) != 0 {
		t.Fatalf("expected empty after FlushAll, got %+v", after)
	}
}

func TestRankingsFormatAndDebugFields(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "us-0.1x", Alive: true, History: probeSeries(base, time.Minute, 180, 200)},
		{Name: "us-1x", Alive: true, History: probeSeries(base, time.Minute, 180, 180)},
		{Name: "us-cooled", Alive: true, History: probeSeries(base, time.Minute, 100)},
		{Name: "us-untested", Alive: true},
		{Name: "us-down", Alive: false},
	}
	now = base.Add(2 * time.Minute)
	eng.Ingest(proxies)
	eng.RecordNodeFailure("us-cooled", len(proxies))

	ranks := eng.Rankings(proxies)
	if len(ranks) != len(proxies) {
		t.Fatalf("len(ranks) = %d, want %d", len(ranks), len(proxies))
	}

	byName := make(map[string]NodeRank, len(ranks))
	for _, r := range ranks {
		byName[r.Name] = r
	}

	rCheap := byName["us-0.1x"]
	if rCheap.Rank != "98%" {
		t.Errorf("us-0.1x Rank = %q, want 98%%", rCheap.Rank)
	}
	if rCheap.Multiplier != 0.1 || math.Abs(rCheap.CostFactor-round4(math.Pow(0.1, DefaultCostPower))) > 1e-4 {
		t.Errorf("us-0.1x cost fields = (mult=%v, factor=%v)", rCheap.Multiplier, rCheap.CostFactor)
	}
	if rCheap.RTT <= 0 || rCheap.Jitter <= 0 || rCheap.Score <= 0 || rCheap.RelShort <= 0 || rCheap.RelLong <= 0 || !rCheap.Alive || !rCheap.HasRTT {
		t.Errorf("unexpected debug fields for us-0.1x: %+v", rCheap)
	}

	rCooled := byName["us-cooled"]
	if rCooled.Rank != "CD30s" || rCooled.CooldownSec != 30 || rCooled.ConsecFails != 1 {
		t.Errorf("us-cooled = %+v, want Rank=CD30s, CooldownSec=30, ConsecFails=1", rCooled)
	}
	if byName["us-untested"].Rank != "--" || byName["us-untested"].HasRTT {
		t.Errorf("us-untested = %+v, want Rank=--, HasRTT=false", byName["us-untested"])
	}
	if byName["us-down"].Rank != "down" || byName["us-down"].Alive {
		t.Errorf("us-down = %+v, want Rank=down, Alive=false", byName["us-down"])
	}
}

func TestFirstByteConsecutiveFailureThreshold(t *testing.T) {
	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "A", Alive: true, History: probeSeries(base, time.Minute, 100)},
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 120)},
		{Name: "C", Alive: true, History: probeSeries(base, time.Minute, 150)},
		{Name: "D", Alive: true, History: probeSeries(base, time.Minute, 200)},
	}
	now = base.Add(2 * time.Minute)
	eng.Ingest(proxies)

	rankOf := func(name string) NodeRank {
		for _, r := range eng.Rankings(proxies) {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("node %q missing from rankings", name)
		return NodeRank{}
	}
	relBefore := rankOf("A").Reliability

	// Single first-byte error must not trip cooldown or reduce Beta reliability.
	if eng.RecordFirstByteFailure("A", len(proxies)) {
		t.Fatalf("single first-byte failure unexpectedly tripped cooldown")
	}
	if r := rankOf("A"); r.CooldownSec != 0 || r.Reliability != relBefore {
		t.Fatalf("after 1st error: %+v, want CooldownSec=0 Reliability=%v", r, relBefore)
	}

	// An error after >60s resets the window and still must not trip cooldown.
	now = now.Add(61 * time.Second)
	if eng.RecordFirstByteFailure("A", len(proxies)) {
		t.Fatalf("error outside 60s window unexpectedly tripped cooldown")
	}

	// A 2nd consecutive error within 60s trips cooldown without poisoning Beta reliability.
	now = now.Add(10 * time.Second)
	if !eng.RecordFirstByteFailure("A", len(proxies)) {
		t.Fatalf("expected 2nd first-byte failure within 60s to trip cooldown")
	}
	if r := rankOf("A"); r.Rank != "CD30s" || r.CooldownSec != 30 {
		t.Fatalf("after 2nd error: %+v, want Rank=CD30s CooldownSec=30", r)
	}
	if got := eng.stats["A"].BetaShort; got != 0 {
		t.Fatalf("BetaShort after first-byte cooldown = %v, want 0", got)
	}

	// First-byte success clears cooldown and streak.
	eng.RecordFirstByteSuccess("A")
	if r := rankOf("A"); r.CooldownSec != 0 || r.Rank == "CD30s" {
		t.Fatalf("after RecordFirstByteSuccess: %+v, want CooldownSec=0", r)
	}
	if eng.RecordFirstByteFailure("A", len(proxies)) {
		t.Fatalf("error immediately after RecordFirstByteSuccess should not trip cooldown")
	}
	eng.RecordFirstByteSuccess("A")
	now = now.Add(5 * time.Second)
	if eng.RecordFirstByteFailure("A", len(proxies)) {
		t.Fatalf("RecordFirstByteSuccess should have reset first-byte streak")
	}
}

func TestAttemptContextBudget(t *testing.T) {
	// 5s parent with remaining candidates gets ~2.5s budget.
	ctx5, cancel5 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel5()
	sub5, subCancel5 := AttemptContext(ctx5, true)
	defer subCancel5()
	d5, _ := sub5.Deadline()
	if rem := time.Until(d5); rem < 2200*time.Millisecond || rem > 2600*time.Millisecond {
		t.Fatalf("5s parent budget = %v, want ~2.5s", rem)
	}

	// 2.5s parent (>2s split threshold) gets clamped to minAttemptTimeout (1.5s).
	ctx25, cancel25 := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel25()
	sub25, subCancel25 := AttemptContext(ctx25, true)
	defer subCancel25()
	d25, _ := sub25.Deadline()
	if rem := time.Until(d25); rem < 1200*time.Millisecond || rem > 1600*time.Millisecond {
		t.Fatalf("2.5s parent budget = %v, want ~1.5s", rem)
	}

	// <= 2s remaining keeps parent deadline untouched.
	ctx18, cancel18 := context.WithTimeout(context.Background(), 1800*time.Millisecond)
	defer cancel18()
	parentDeadline, _ := ctx18.Deadline()
	sub18, subCancel18 := AttemptContext(ctx18, true)
	defer subCancel18()
	d18, _ := sub18.Deadline()
	if !d18.Equal(parentDeadline) {
		t.Fatalf("1.8s parent should keep exact parent deadline %v, got %v", parentDeadline, d18)
	}

	// hasNext=false keeps parent deadline untouched.
	parentDeadline5, _ := ctx5.Deadline()
	subLast, subCancelLast := AttemptContext(ctx5, false)
	defer subCancelLast()
	dLast, _ := subLast.Deadline()
	if !dLast.Equal(parentDeadline5) {
		t.Fatalf("hasNext=false should keep parent deadline %v, got %v", parentDeadline5, dLast)
	}

	// Background context without deadline gets capped at maxAttemptTimeout (~2.5s).
	subBg, subCancelBg := AttemptContext(context.Background(), true)
	defer subCancelBg()
	dBg, ok := subBg.Deadline()
	if !ok {
		t.Fatal("background context with hasNext=true must get a deadline")
	}
	if rem := time.Until(dBg); rem < 2200*time.Millisecond || rem > 2600*time.Millisecond {
		t.Fatalf("background budget = %v, want ~2.5s", rem)
	}
}

func TestDialBlackholeTimeoutFailoverAndCancel(t *testing.T) {
	origMin, origMax, origSplit := minAttemptTimeout, maxAttemptTimeout, minSplitRemaining
	minAttemptTimeout = 20 * time.Millisecond
	maxAttemptTimeout = 30 * time.Millisecond
	minSplitRemaining = 25 * time.Millisecond
	t.Cleanup(func() {
		minAttemptTimeout, maxAttemptTimeout, minSplitRemaining = origMin, origMax, origSplit
	})

	base := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	now := base
	eng := newTestEngine(t, Config{}, func() time.Time { return now })

	proxies := []ProxySnapshot{
		{Name: "A", Alive: true, History: probeSeries(base, time.Minute, 50)},
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 100)},
		{Name: "C", Alive: true, History: probeSeries(base, time.Minute, 150)},
	}
	now = base.Add(2 * time.Minute)
	eng.Ingest(proxies)

	rankOf := func(name string) NodeRank {
		for _, r := range eng.Rankings(proxies) {
			if r.Name == name {
				return r
			}
		}
		t.Fatalf("missing node %q", name)
		return NodeRank{}
	}

	// 1. A is a SYN blackhole (blocks until attemptCtx expires); Dial must fail over to B and cool down A.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel1()
	var tried1 []string
	gotConn, gotNode, err := Dial(ctx1, eng, proxies, "example.com", false, nil, func(attemptCtx context.Context, name string) (string, error) {
		tried1 = append(tried1, name)
		if name == "A" {
			<-attemptCtx.Done()
			return "", attemptCtx.Err()
		}
		return "conn-" + name, nil
	})
	if err != nil || gotConn != "conn-B" || gotNode != "B" {
		t.Fatalf("blackhole failover = (%q, %q, %v), want (conn-B, B, nil)", gotConn, gotNode, err)
	}
	if len(tried1) != 2 || tried1[0] != "A" || tried1[1] != "B" {
		t.Fatalf("tried1 = %v, want [A B]", tried1)
	}
	if rA := rankOf("A"); rA.CooldownSec <= 0 {
		t.Fatalf("expected blackhole A to enter cooldown, got %+v", rA)
	}

	// 2. Subsequent Dial skips cooled-down A and hits B on the first attempt.
	var tried2 []string
	_, gotNode2, err := Dial(context.Background(), eng, proxies, "other.com", false, nil, func(attemptCtx context.Context, name string) (string, error) {
		tried2 = append(tried2, name)
		return "conn-" + name, nil
	})
	if err != nil || gotNode2 != "B" || len(tried2) != 1 || tried2[0] != "B" {
		t.Fatalf("second dial = (node=%q, tried=%v, err=%v), want B on 1st attempt", gotNode2, tried2, err)
	}

	// 3. Even when parent deadline expires on the sole healthy attempt, the timed-out node MUST enter cooldown.
	now = now.Add(panicWindow + time.Second)
	ctx3, cancel3 := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel3()
	onlyB := []ProxySnapshot{
		{Name: "B", Alive: true, History: probeSeries(base, time.Minute, 100)},
		{Name: "C", Alive: true, History: probeSeries(base, time.Minute, 150)},
		{Name: "D", Alive: true, History: probeSeries(base, time.Minute, 200)},
	}
	eng.Ingest(onlyB)
	_, _, err = Dial(ctx3, eng, onlyB, "slow.com", false, nil, func(attemptCtx context.Context, name string) (string, error) {
		<-attemptCtx.Done()
		return "", attemptCtx.Err()
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("parent deadline err = %v, want DeadlineExceeded", err)
	}
	if rB := func() NodeRank {
		for _, r := range eng.Rankings(onlyB) {
			if r.Name == "B" {
				return r
			}
		}
		return NodeRank{}
	}(); rB.CooldownSec <= 0 {
		t.Fatalf("expected B to enter cooldown after parent DeadlineExceeded, got %+v", rB)
	}

	// 4. Caller context.Canceled must return Canceled WITHOUT penalizing or cooling down C.
	ctx4, cancel4 := context.WithCancel(context.Background())
	_, _, err = Dial(ctx4, eng, onlyB, "cancel.com", false, nil, func(attemptCtx context.Context, name string) (string, error) {
		cancel4()
		return "", context.Canceled
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel err = %v, want Canceled", err)
	}
	if stC := eng.stats["C"]; stC.BetaShort != 0 || !stC.cooldownUntil.IsZero() {
		t.Fatalf("C must not be penalized on context.Canceled: beta=%v cooldown=%v", stC.BetaShort, stC.cooldownUntil)
	}
}
