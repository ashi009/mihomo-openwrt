package smart

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"sync"
)

// DefaultCostRegex extracts a node traffic multiplier from its name (e.g. 0.5x, 1.5×, 2倍, ×3).
const DefaultCostRegex = `(?i)(?:^|[^0-9.])([0-9]+(?:\.[0-9]+)?)\s*(?:x|×|倍)|(?:^|[^0-9.a-z])(?:x|×)\s*([0-9]+(?:\.[0-9]+)?)`

// DefaultCostPower maps multiplier m to score factor m^power.
const DefaultCostPower = 0.15

const (
	minCostMultiplier = 0.01
	maxCostMultiplier = 100.0
)

type costParser struct {
	re    *regexp.Regexp
	power float64

	mu    sync.RWMutex
	cache map[string]float64
}

func newCostParser(pattern string, power *float64) (*costParser, error) {
	if pattern == "" {
		pattern = DefaultCostRegex
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid cost-regex %q: %w", pattern, err)
	}
	if re.NumSubexp() < 1 {
		return nil, fmt.Errorf("cost-regex %q must contain at least one capture group", pattern)
	}

	p := DefaultCostPower
	if power != nil {
		if math.IsNaN(*power) || math.IsInf(*power, 0) || *power < 0 {
			return nil, fmt.Errorf("cost-power must be finite and non-negative, got %v", *power)
		}
		p = *power
	}

	return &costParser{
		re:    re,
		power: p,
		cache: make(map[string]float64),
	}, nil
}

// Multiplier returns the parsed multiplier for name, clamped to [0.01, 100.0], defaulting to 1.0.
func (p *costParser) Multiplier(name string) float64 {
	p.mu.RLock()
	m, ok := p.cache[name]
	p.mu.RUnlock()
	if ok {
		return m
	}

	m = p.extract(name)
	p.mu.Lock()
	p.cache[name] = m
	p.mu.Unlock()
	return m
}

func (p *costParser) Factor(name string) float64 {
	if p.power == 0 {
		return 1.0
	}
	return math.Pow(p.Multiplier(name), p.power)
}

func (p *costParser) extract(name string) float64 {
	sub := p.re.FindStringSubmatch(name)
	for i := 1; i < len(sub); i++ {
		if sub[i] == "" {
			continue
		}
		v, err := strconv.ParseFloat(sub[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return 1.0
		}
		if v < minCostMultiplier {
			return minCostMultiplier
		}
		if v > maxCostMultiplier {
			return maxCostMultiplier
		}
		return v
	}
	return 1.0
}
