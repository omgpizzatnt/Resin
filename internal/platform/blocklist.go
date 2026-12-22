package platform

import (
	"net/netip"
	"sync/atomic"
)

// BlocklistFunc reports whether an egress IP is frozen on the global
// blocklist. Blocked IPs are never routable on any platform.
type BlocklistFunc func(ip netip.Addr) bool

// defaultBlocklist is shared by every platform built by this package.
var defaultBlocklist atomic.Pointer[BlocklistFunc]

// SetDefaultBlocklist sets the check used by platforms built afterwards.
// Existing platforms keep the check they were built with; replacing a
// platform picks up the new one. A nil check disables the gate.
func SetDefaultBlocklist(fn BlocklistFunc) {
	if fn == nil {
		var nilFn BlocklistFunc
		defaultBlocklist.Store(&nilFn)
		return
	}
	defaultBlocklist.Store(&fn)
}

// DefaultBlocklist returns the check platforms are built with.
func DefaultBlocklist() BlocklistFunc {
	if fn := defaultBlocklist.Load(); fn != nil {
		return *fn
	}
	return nil
}
