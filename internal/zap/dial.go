package zap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// dialTimeout is per address, so that a dead one leaves time for the next.
const dialTimeout = 3 * time.Second

// errAddress is returned for a host whose address must not be contacted.
var errAddress = errors.New("address refused")

// pinnedDialer resolves each host once and keeps to those addresses for the rest
// of the scan, so a name cannot be pointed at another machine halfway (DNS
// rebinding).
type pinnedDialer struct {
	// named are the hosts the operator wrote down. They may be on a private
	// network. Any other host in scope (a match of *.example.com) must have a
	// public address.
	named  map[string]bool
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	mu   sync.Mutex
	pins map[string][]netip.Addr
}

func newPinnedDialer(named []string) *pinnedDialer {
	d := &pinnedDialer{named: map[string]bool{}, pins: map[string][]netip.Addr{}}
	for _, h := range named {
		d.named[strings.ToLower(h)] = true
	}
	d.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	return d
}

// addresses returns the addresses host is pinned to, resolving it the first time.
func (d *pinnedDialer) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.ToLower(host)
	d.mu.Lock()
	pinned, ok := d.pins[host]
	d.mu.Unlock()
	if ok {
		return pinned, nil
	}
	isNamed := d.named[host]
	var found []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || !isNamed && !isPublic(ip.Unmap()) {
			return nil, fmt.Errorf("%w: %s", errAddress, host)
		}
		found = []netip.Addr{ip}
	} else {
		if found, err = d.lookup(ctx, host); err != nil {
			return nil, err
		}
		for _, ip := range found {
			ip = ip.Unmap()
			// Link-local holds the cloud metadata services: no name leads there.
			if ip.Zone() != "" || isTranslated(ip) || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || (!isNamed && !isPublic(ip)) {
				return nil, fmt.Errorf("%w: %s resolves to %s", errAddress, host, ip)
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if pinned, ok := d.pins[host]; ok { // another request was faster
		return pinned, nil
	}
	d.pins[host] = found
	return found, nil
}

var (
	sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")
	// translated prefixes carry an IPv4 address, so 169.254.169.254 or a private
	// one can hide in them: NAT64, 6to4 and Teredo.
	translated = []netip.Prefix{
		netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32"),
	}
)

func isTranslated(ip netip.Addr) bool {
	return slices.ContainsFunc(translated, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedAddressSpace.Contains(ip) && !isTranslated(ip)
}

func (d *pinnedDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := d.addresses(ctx, host)
	if err != nil {
		return nil, err
	}
	err = fmt.Errorf("no address for %s", host)
	for _, ip := range ips {
		var conn net.Conn
		if conn, err = (&net.Dialer{Timeout: dialTimeout}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}
