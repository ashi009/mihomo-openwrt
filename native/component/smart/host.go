package smart

import (
	"container/list"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultHostCapacity = 256
	defaultPinTTL       = 15 * time.Minute
)

// Keep a compact multi-label suffix list instead of embedding x/net/publicsuffix (~100+ KiB) in router binaries.
var twoLabelSuffixes = map[string]struct{}{
	"co.uk": {}, "org.uk": {}, "ac.uk": {},
	"co.jp": {}, "ne.jp": {}, "or.jp": {}, "ac.jp": {},
	"com.cn": {}, "net.cn": {}, "org.cn": {}, "gov.cn": {}, "edu.cn": {},
	"com.hk": {}, "net.hk": {}, "org.hk": {},
	"com.tw": {}, "net.tw": {}, "org.tw": {},
	"com.sg": {}, "com.au": {}, "net.au": {}, "org.au": {},
	"co.kr": {}, "co.nz": {}, "com.br": {}, "com.mx": {},
}

// EffectiveHost normalizes a destination host or IP into an affinity key (eTLD+1 for domains).
func EffectiveHost(host string, dstIP netip.Addr) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		if dstIP.IsValid() {
			return dstIP.Unmap().String()
		}
		return ""
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}

	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	tail2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if _, ok := twoLabelSuffixes[tail2]; ok && len(parts) >= 3 {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return tail2
}

type hostPinEntry struct {
	host    string
	node    string
	expires time.Time
}

type hostLRU struct {
	capacity int
	ttl      time.Duration
	list     *list.List
	items    map[string]*list.Element
}

func newHostLRU(capacity int, ttl time.Duration) *hostLRU {
	return &hostLRU{
		capacity: capacity,
		ttl:      ttl,
		list:     list.New(),
		items:    make(map[string]*list.Element, capacity),
	}
}

func (l *hostLRU) Get(host string, now time.Time) string {
	if host == "" {
		return ""
	}
	elem, ok := l.items[host]
	if !ok {
		return ""
	}
	entry := elem.Value.(*hostPinEntry)
	if !now.Before(entry.expires) {
		l.list.Remove(elem)
		delete(l.items, host)
		return ""
	}
	return entry.node
}

func (l *hostLRU) Pin(host, node string, now time.Time) {
	if host == "" || node == "" {
		return
	}
	if elem, ok := l.items[host]; ok {
		entry := elem.Value.(*hostPinEntry)
		entry.node = node
		entry.expires = now.Add(l.ttl)
		l.list.MoveToFront(elem)
		return
	}
	if l.list.Len() >= l.capacity {
		oldest := l.list.Back()
		if oldest != nil {
			l.list.Remove(oldest)
			delete(l.items, oldest.Value.(*hostPinEntry).host)
		}
	}
	elem := l.list.PushFront(&hostPinEntry{
		host:    host,
		node:    node,
		expires: now.Add(l.ttl),
	})
	l.items[host] = elem
}

func (l *hostLRU) Reset() {
	l.list.Init()
	clear(l.items)
}
