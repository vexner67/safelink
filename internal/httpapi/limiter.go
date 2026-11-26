package httpapi

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

type bucket struct {
	count int
	until time.Time
}
type limiter struct {
	mu        sync.Mutex
	entries   map[string]bucket
	nextSweep time.Time
}

func (l *limiter) allow(key string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if !now.Before(l.nextSweep) {
		for k, b := range l.entries {
			if !now.Before(b.until) {
				delete(l.entries, k)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	b, exists := l.entries[key]
	if !exists || !now.Before(b.until) {
		if !exists && len(l.entries) >= 10000 {
			return false
		}
		b = bucket{until: now.Add(time.Minute)}
	}
	if b.count >= max {
		return false
	}
	b.count++
	l.entries[key] = b
	return true
}
func clientIP(remote string) string {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return "unknown"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}
