package smart

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const (
	shortHalfLife   = 30 * time.Minute
	shortPriorAlpha = 2.0
	shortPriorBeta  = 0.05

	longHalfLife   = 8 * time.Hour
	longPriorAlpha = 4.0
	longPriorBeta  = 0.1

	rttLambda             = 0.3
	untestedRTTMs         = 500.0
	failPenaltyMs         = 400.0
	defaultToleranceMs    = 20
	hysteresisRelFraction = 0.15
	stickyMaxDegradeRatio = 1.5

	baseCooldown     = 30 * time.Second
	maxCooldown      = 300 * time.Second
	panicWindow      = 15 * time.Second
	firstByteWindow  = 60 * time.Second
	firstByteMaxErrs = 2
	maxDialAttempts  = 3
)

var (
	minAttemptTimeout = 1500 * time.Millisecond
	maxAttemptTimeout = 2500 * time.Millisecond
	minSplitRemaining = 2 * time.Second
)

// NodeRank matches the Zashboard /group/weights payload element shape while exposing
// structured scoring and reliability fields for debugging via the HTTP API.
type NodeRank struct {
	Name        string  `json:"Name"`
	Rank        string  `json:"Rank"`
	Score       float64 `json:"score"`
	Reliability float64 `json:"reliability"`
	RelShort    float64 `json:"relShort"`
	RelLong     float64 `json:"relLong"`
	RTT         float64 `json:"rtt"`
	Jitter      float64 `json:"jitter"`
	Multiplier  float64 `json:"multiplier"`
	CostFactor  float64 `json:"costFactor"`
	Alive       bool    `json:"alive"`
	HasRTT      bool    `json:"hasRTT"`
	CooldownSec int     `json:"cooldownSec,omitempty"`
	ConsecFails int     `json:"consecFails,omitempty"`
}

type Config struct {
	Tolerance uint16
	CostRegex string
	CostPower *float64
}

// ProxySnapshot provides the current proxy state and URLTest history needed by Engine.
type ProxySnapshot struct {
	Name       string
	Alive      bool
	SupportUDP bool
	History    []C.DelayHistory
}

// NodeStats holds decaying reliability and RTT statistics for one proxy node.
type NodeStats struct {
	AlphaShort    float64   `json:"as"`
	BetaShort     float64   `json:"bs"`
	AlphaLong     float64   `json:"al"`
	BetaLong      float64   `json:"bl"`
	RTTEWMA       float64   `json:"rtt"`
	JitterEWMA    float64   `json:"jit"`
	HasRTT        bool      `json:"has_rtt"`
	UpdatedAt     time.Time `json:"updated"`
	LastProbeNano int64     `json:"last_probe"`

	// Runtime-only circuit-breaker state (not persisted across restarts).
	consecFails          int
	cooldownUntil        time.Time
	cooldownSetAt        time.Time
	consecFirstByteFails int
	lastFirstByteFailAt  time.Time
}

type nodeMetrics struct {
	score      float64
	rel        float64
	relShort   float64
	relLong    float64
	rtt        float64
	jitter     float64
	mult       float64
	costFactor float64
}

type rankedNode struct {
	name          string
	idx           int
	alive         bool
	inCooldown    bool
	cooldownUntil time.Time
	hasRTT        bool
	consecFails   int
	metrics       nodeMetrics
}

type Engine struct {
	tolerance  uint16
	costParser *costParser
	nowFn      func() time.Time

	mu              sync.Mutex
	stats           map[string]*NodeStats
	currentPrimary  string
	hosts           *hostLRU
	recentFailNodes map[string]time.Time
}

func NewEngine(cfg Config) (*Engine, error) {
	cp, err := newCostParser(cfg.CostRegex, cfg.CostPower)
	if err != nil {
		return nil, err
	}
	tol := cfg.Tolerance
	if tol == 0 {
		tol = defaultToleranceMs
	}
	return &Engine{
		tolerance:       tol,
		costParser:      cp,
		nowFn:           time.Now,
		stats:           make(map[string]*NodeStats),
		hosts:           newHostLRU(defaultHostCapacity, defaultPinTTL),
		recentFailNodes: make(map[string]time.Time),
	}, nil
}

// Ingest absorbs newly recorded URLTest DelayHistory entries from proxies.
func (e *Engine) Ingest(proxies []ProxySnapshot) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ingestLocked(proxies, e.nowFn())
}

// SelectCandidates returns ordered proxy names for dialing host (normalized via EffectiveHost).
func (e *Engine) SelectCandidates(proxies []ProxySnapshot, host string, isUDP bool) []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	_, eligible, cooled, dead := e.selectLocked(proxies, isUDP, now)

	if host != "" && len(eligible) > 0 {
		if pinned := e.hosts.Get(host, now); pinned != "" {
			for i := range eligible {
				if eligible[i].name != pinned {
					continue
				}
				if i == 0 || !eligible[0].hasRTT || eligible[i].metrics.score <= stickyMaxDegradeRatio*eligible[0].metrics.score {
					if i > 0 {
						chosen := eligible[i]
						copy(eligible[1:i+1], eligible[:i])
						eligible[0] = chosen
					}
					e.hosts.Pin(host, pinned, now)
				}
				break
			}
		}
	}

	out := make([]string, 0, len(eligible)+len(cooled)+len(dead))
	for _, n := range eligible {
		out = append(out, n.name)
	}
	for _, n := range cooled {
		out = append(out, n.name)
	}
	for _, n := range dead {
		out = append(out, n.name)
	}
	if len(out) == 0 && len(proxies) > 0 {
		for _, p := range proxies {
			out = append(out, p.Name)
		}
	}
	return out
}

// Primary returns the group's current best non-host-specific proxy name.
func (e *Engine) Primary(proxies []ProxySnapshot) string {
	e.mu.Lock()
	defer e.mu.Unlock()

	primary, _, _, _ := e.selectLocked(proxies, false, e.nowFn())
	if primary != "" {
		return primary
	}
	if len(proxies) > 0 {
		return proxies[0].Name
	}
	return ""
}

// AttemptContext caps a single dial attempt when fallback candidates remain.
func AttemptContext(ctx context.Context, hasNext bool) (context.Context, context.CancelFunc) {
	if !hasNext {
		return ctx, func() {}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithTimeout(ctx, maxAttemptTimeout)
	}
	rem := time.Until(deadline)
	if rem <= minSplitRemaining {
		return ctx, func() {}
	}
	budget := min(max(rem/2, minAttemptTimeout), maxAttemptTimeout)
	return context.WithTimeout(ctx, budget)
}

// Dial attempts up to maxDialAttempts ranked candidates, recording node failures
// for timeouts and transport errors while skipping penalties on caller cancellation.
func Dial[T any](
	ctx context.Context,
	e *Engine,
	proxies []ProxySnapshot,
	host string,
	isUDP bool,
	isNonNodeErr func(error) bool,
	dial func(context.Context, string) (T, error),
) (T, string, error) {
	candidates := e.SelectCandidates(proxies, host, isUDP)
	attempts := min(len(candidates), maxDialAttempts)

	var zero T
	var finalErr error
	for i := 0; i < attempts; i++ {
		name := candidates[i]
		attemptCtx, cancel := AttemptContext(ctx, i+1 < attempts)
		conn, err := dial(attemptCtx, name)
		cancel()
		if err == nil {
			return conn, name, nil
		}

		finalErr = err
		if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) || (isNonNodeErr != nil && isNonNodeErr(err)) {
			return zero, "", err
		}
		e.RecordNodeFailure(name, len(proxies))
		if ctx.Err() != nil {
			return zero, "", err
		}
	}

	if finalErr == nil {
		finalErr = errors.New("no available proxy")
	}
	return zero, "", finalErr
}

func (e *Engine) panicGuardTrippedLocked(node string, totalNodes int, now time.Time) bool {
	for name, ts := range e.recentFailNodes {
		if now.Sub(ts) > panicWindow {
			delete(e.recentFailNodes, name)
		}
	}
	e.recentFailNodes[node] = now

	threshold := totalNodes / 2
	if threshold < 2 {
		threshold = 2
	}
	return len(e.recentFailNodes) >= threshold
}

func (e *Engine) tripCooldownLocked(st *NodeStats, node string, now time.Time) {
	st.consecFails++
	shift := min(st.consecFails-1, 4)
	backoff := min(baseCooldown<<shift, maxCooldown)
	st.cooldownUntil = now.Add(backoff)
	st.cooldownSetAt = now
	if e.currentPrimary == node {
		e.currentPrimary = ""
	}
}

// RecordNodeFailure applies a node-level reliability penalty and exponential cooldown
// unless group-level Panic Guard detects simultaneous failures across >= half the group.
func (e *Engine) RecordNodeFailure(node string, totalNodes int) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	if e.panicGuardTrippedLocked(node, totalNodes, now) {
		return
	}

	st := e.getOrCreateStatsLocked(node, now)
	decayStats(st, now)
	st.BetaShort += 1.0
	st.BetaLong += 1.0
	e.tripCooldownLocked(st, node, now)
}

func (e *Engine) RecordDialSuccess(node, host string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	delete(e.recentFailNodes, node)

	st := e.getOrCreateStatsLocked(node, now)
	st.consecFails = 0
	st.cooldownUntil = time.Time{}

	if host != "" {
		e.hosts.Pin(host, node, now)
	}
}

func (e *Engine) RecordFirstByteSuccess(node string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	delete(e.recentFailNodes, node)
	st, ok := e.stats[node]
	if !ok {
		return
	}
	st.consecFirstByteFails = 0
	st.lastFirstByteFailAt = time.Time{}
	st.consecFails = 0
	st.cooldownUntil = time.Time{}
}

// RecordFirstByteFailure requires consecutive transport errors within firstByteWindow
// before tripping cooldown, leaving long-term Beta reliability untouched.
func (e *Engine) RecordFirstByteFailure(node string, totalNodes int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	if e.panicGuardTrippedLocked(node, totalNodes, now) {
		return false
	}

	st := e.getOrCreateStatsLocked(node, now)
	if !st.lastFirstByteFailAt.IsZero() && now.Sub(st.lastFirstByteFailAt) > firstByteWindow {
		st.consecFirstByteFails = 0
	}
	st.consecFirstByteFails++
	st.lastFirstByteFailAt = now
	if st.consecFirstByteFails < firstByteMaxErrs {
		return false
	}

	st.consecFirstByteFails = 0
	st.lastFirstByteFailAt = time.Time{}
	e.tripCooldownLocked(st, node, now)
	return true
}

// Rankings returns Zashboard-compatible node rankings with concise card labels and
// structured debug metrics.
func (e *Engine) Rankings(proxies []ProxySnapshot) []NodeRank {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	_, eligible, cooled, dead := e.selectLocked(proxies, false, now)

	ranks := make([]NodeRank, 0, len(eligible)+len(cooled)+len(dead))
	appendList := func(nodes []rankedNode) {
		for _, n := range nodes {
			cdSec := 0
			if n.inCooldown {
				cdSec = max(int(math.Ceil(n.cooldownUntil.Sub(now).Seconds())), 1)
			}
			ranks = append(ranks, NodeRank{
				Name:        n.name,
				Rank:        formatRankLabel(n, cdSec),
				Score:       round1(n.metrics.score),
				Reliability: round4(n.metrics.rel),
				RelShort:    round4(n.metrics.relShort),
				RelLong:     round4(n.metrics.relLong),
				RTT:         round1(n.metrics.rtt),
				Jitter:      round1(n.metrics.jitter),
				Multiplier:  n.metrics.mult,
				CostFactor:  round4(n.metrics.costFactor),
				Alive:       n.alive,
				HasRTT:      n.hasRTT,
				CooldownSec: cdSec,
				ConsecFails: n.consecFails,
			})
		}
	}
	appendList(eligible)
	appendList(cooled)
	appendList(dead)
	return ranks
}

func formatRankLabel(n rankedNode, cdSec int) string {
	if n.inCooldown {
		return fmt.Sprintf("CD%ds", cdSec)
	}
	if !n.alive {
		return "down"
	}
	if !n.hasRTT {
		return "--"
	}
	return fmt.Sprintf("%d%%", int(math.Round(n.metrics.rel*100)))
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func clearRuntimeState(st *NodeStats) {
	st.consecFails = 0
	st.cooldownUntil = time.Time{}
	st.cooldownSetAt = time.Time{}
	st.consecFirstByteFails = 0
	st.lastFirstByteFailAt = time.Time{}
}

// ExportStats returns deep copies of persisted NodeStats keyed by proxy name.
func (e *Engine) ExportStats() map[string]*NodeStats {
	e.mu.Lock()
	defer e.mu.Unlock()

	out := make(map[string]*NodeStats, len(e.stats))
	for name, st := range e.stats {
		cp := *st
		clearRuntimeState(&cp)
		out[name] = &cp
	}
	return out
}

// ImportStats restores previously persisted NodeStats, decaying them to current time.
func (e *Engine) ImportStats(saved map[string]*NodeStats) {
	if len(saved) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.nowFn()
	for name, st := range saved {
		if st == nil {
			continue
		}
		cp := *st
		clearRuntimeState(&cp)
		decayStats(&cp, now)
		e.stats[name] = &cp
	}
}

// Reset clears all learned node statistics, host pins, and circuit-breaker state.
func (e *Engine) Reset() {
	e.mu.Lock()
	defer e.mu.Unlock()

	clear(e.stats)
	e.currentPrimary = ""
	e.hosts.Reset()
	clear(e.recentFailNodes)
}

func (e *Engine) getOrCreateStatsLocked(name string, now time.Time) *NodeStats {
	st, ok := e.stats[name]
	if !ok {
		st = &NodeStats{UpdatedAt: now}
		e.stats[name] = st
	}
	return st
}

func (e *Engine) ingestLocked(proxies []ProxySnapshot, now time.Time) {
	for _, p := range proxies {
		st := e.getOrCreateStatsLocked(p.Name, now)
		if len(p.History) == 0 {
			continue
		}

		var fresh []C.DelayHistory
		for _, h := range p.History {
			if h.Time.IsZero() {
				continue
			}
			if h.Time.UnixNano() > st.LastProbeNano {
				fresh = append(fresh, h)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		slices.SortFunc(fresh, func(a, b C.DelayHistory) int {
			return a.Time.Compare(b.Time)
		})

		for _, h := range fresh {
			decayStats(st, h.Time)
			if h.Delay > 0 {
				st.AlphaShort += 1.0
				st.AlphaLong += 1.0
				d := float64(h.Delay)
				if !st.HasRTT {
					st.RTTEWMA = d
					st.JitterEWMA = 0
					st.HasRTT = true
				} else {
					diff := math.Abs(d - st.RTTEWMA)
					st.JitterEWMA = (1-rttLambda)*st.JitterEWMA + rttLambda*diff
					st.RTTEWMA = (1-rttLambda)*st.RTTEWMA + rttLambda*d
				}
				if !st.cooldownUntil.IsZero() && h.Time.After(st.cooldownSetAt) {
					st.cooldownUntil = time.Time{}
					st.consecFails /= 2
				}
			} else {
				st.BetaShort += 1.0
				st.BetaLong += 1.0
			}
			st.LastProbeNano = h.Time.UnixNano()
		}
	}
}

func (e *Engine) selectLocked(proxies []ProxySnapshot, isUDP bool, now time.Time) (string, []rankedNode, []rankedNode, []rankedNode) {
	e.ingestLocked(proxies, now)

	eligible := make([]rankedNode, 0, len(proxies))
	var cooled []rankedNode
	var dead []rankedNode

	for idx, p := range proxies {
		if isUDP && !p.SupportUDP {
			continue
		}
		st := e.getOrCreateStatsLocked(p.Name, now)
		m := e.scoreNodeLocked(p.Name, st, now)
		inCooldown := !st.cooldownUntil.IsZero() && now.Before(st.cooldownUntil)
		item := rankedNode{
			name:          p.Name,
			idx:           idx,
			alive:         p.Alive,
			inCooldown:    inCooldown,
			cooldownUntil: st.cooldownUntil,
			hasRTT:        st.HasRTT,
			consecFails:   st.consecFails,
			metrics:       m,
		}
		switch {
		case p.Alive && !inCooldown:
			eligible = append(eligible, item)
		case p.Alive && inCooldown:
			cooled = append(cooled, item)
		default:
			dead = append(dead, item)
		}
	}

	sortByScore := func(items []rankedNode) {
		slices.SortStableFunc(items, func(a, b rankedNode) int {
			if a.hasRTT != b.hasRTT {
				if a.hasRTT {
					return -1
				}
				return 1
			}
			if c := cmp.Compare(a.metrics.score, b.metrics.score); c != 0 {
				return c
			}
			return cmp.Compare(a.idx, b.idx)
		})
	}
	sortByScore(eligible)
	slices.SortStableFunc(cooled, func(a, b rankedNode) int {
		if c := a.cooldownUntil.Compare(b.cooldownUntil); c != 0 {
			return c
		}
		return cmp.Compare(a.metrics.score, b.metrics.score)
	})
	sortByScore(dead)

	primary := ""
	if len(eligible) > 0 {
		best := eligible[0]
		kept := false
		if e.currentPrimary != "" && e.currentPrimary != best.name {
			for i := 1; i < len(eligible); i++ {
				if eligible[i].name == e.currentPrimary {
					cur := eligible[i]
					if cur.hasRTT || !best.hasRTT {
						margin := max(float64(e.tolerance), hysteresisRelFraction*cur.metrics.score)
						if best.metrics.score >= cur.metrics.score-margin {
							copy(eligible[1:i+1], eligible[:i])
							eligible[0] = cur
							kept = true
						}
					}
					break
				}
			}
		}
		if !kept {
			e.currentPrimary = eligible[0].name
		}
		primary = eligible[0].name
	} else if len(cooled) > 0 {
		primary = cooled[0].name
	} else if len(dead) > 0 {
		primary = dead[0].name
	}

	return primary, eligible, cooled, dead
}

func (e *Engine) scoreNodeLocked(name string, st *NodeStats, now time.Time) nodeMetrics {
	snap := *st
	decayStats(&snap, now)

	rShort := (snap.AlphaShort + shortPriorAlpha) / (snap.AlphaShort + snap.BetaShort + shortPriorAlpha + shortPriorBeta)
	rLong := (snap.AlphaLong + longPriorAlpha) / (snap.AlphaLong + snap.BetaLong + longPriorAlpha + longPriorBeta)
	rel := min(rShort, rLong)

	rttEff := untestedRTTMs
	if snap.HasRTT {
		rttEff = snap.RTTEWMA + 0.5*snap.JitterEWMA
	}
	base := rttEff/(rel*rel) + failPenaltyMs*(1.0-rel)
	mult := e.costParser.Multiplier(name)
	factor := e.costParser.Factor(name)
	return nodeMetrics{
		score:      base * factor,
		rel:        rel,
		relShort:   rShort,
		relLong:    rLong,
		rtt:        snap.RTTEWMA,
		jitter:     snap.JitterEWMA,
		mult:       mult,
		costFactor: factor,
	}
}

func decayStats(st *NodeStats, now time.Time) {
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = now
		return
	}
	dt := now.Sub(st.UpdatedAt)
	if dt <= 0 {
		return
	}
	shortDecay := math.Pow(0.5, dt.Seconds()/shortHalfLife.Seconds())
	longDecay := math.Pow(0.5, dt.Seconds()/longHalfLife.Seconds())
	st.AlphaShort *= shortDecay
	st.BetaShort *= shortDecay
	st.AlphaLong *= longDecay
	st.BetaLong *= longDecay
	st.UpdatedAt = now
}
