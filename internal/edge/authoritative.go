package edge

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// authoritativeTimeout bounds one question to one nameserver.
const authoritativeTimeout = 3 * time.Second

// freshTXT reads TXT records from the zone's own nameservers instead of the
// machine's resolver. A customer typically opens the site, sees it fail,
// and only then creates the ownership TXT: the resolver (and the cloud's,
// upstream of it) has cached that "no such name" for the zone's negative
// TTL, 30 minutes on Cloudflare, and the domain would stay refused that
// long. The nameservers answer the moment the record exists. Anything that
// goes wrong on that path (no NS, a delegated subzone, a timeout) falls back
// to the system resolver, so this never answers worse than before.
type freshTXT struct {
	// system is the fallback: the machine's resolver.
	system func(ctx context.Context, name string) ([]string, error)
	// servers lists "ip:53" addresses of the nameservers of zone.
	servers func(ctx context.Context, zone string) ([]string, error)
	// ask sends one TXT question to one server.
	ask func(ctx context.Context, server, name string) ([]string, error)
}

func newFreshTXT() *freshTXT {
	return &freshTXT{
		system:  net.DefaultResolver.LookupTXT,
		servers: zoneServers,
		ask:     askServer,
	}
}

// Lookup returns the TXT records of name. A "no such name" from a zone's
// nameserver is final; any other failure tries the next one, then the
// system resolver.
func (f *freshTXT) Lookup(ctx context.Context, name string) ([]string, error) {
	zone, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(name, "."))
	if err != nil {
		return f.system(ctx, name)
	}
	servers, err := f.servers(ctx, zone)
	if err != nil {
		return f.system(ctx, name)
	}
	for _, s := range servers {
		recs, err := f.ask(ctx, s, name)
		if err == nil || isNotFound(err) {
			return recs, err
		}
	}
	return f.system(ctx, name)
}

func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// zoneServers resolves the addresses of the zone's nameservers, at most
// two, through the system resolver: NS records change rarely, so its cache
// does no harm. IPv4 comes first: many servers (Oracle's among them) have
// no IPv6 route, and a dead address would only waste the timeout.
func zoneServers(ctx context.Context, zone string) ([]string, error) {
	ns, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range ns {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", n.Host)
		if err != nil || len(ips) == 0 {
			ips, err = net.DefaultResolver.LookupNetIP(ctx, "ip", n.Host)
		}
		if err != nil || len(ips) == 0 {
			continue
		}
		out = append(out, net.JoinHostPort(ips[0].Unmap().String(), "53"))
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no reachable nameserver for " + zone)
	}
	return out, nil
}

// askServer sends the TXT question straight to server. A server that is not
// authoritative for name answers with a referral, which the resolver reports
// as an error, so the caller falls back.
func askServer(ctx context.Context, server, name string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, authoritativeTimeout)
	defer cancel()
	// The trailing dot makes the name absolute: no search domains.
	return directResolver(server).LookupTXT(ctx, strings.TrimSuffix(name, ".")+".")
}

// freshIP resolves a hostname on the zone's own nameservers, for the same
// reason as freshTXT: a customer who opens the site before creating the A
// record leaves the resolver holding "no such record" for the zone's
// negative TTL, and the certificate is refused as dns_mismatch all that
// time. Only an answer with addresses is taken from the nameservers: a
// CNAME to another zone comes back from them without the final address, so
// "not found" there is not final, and the system resolver (which follows
// the chain) answers instead, as before.
type freshIP struct {
	// system is the fallback: the machine's resolver.
	system func(ctx context.Context, host string) ([]netip.Addr, error)
	// servers lists "ip:53" addresses of the nameservers of zone.
	servers func(ctx context.Context, zone string) ([]string, error)
	// ask sends the A and AAAA questions to one server.
	ask func(ctx context.Context, server, host string) ([]netip.Addr, error)
}

func newFreshIP() *freshIP {
	return &freshIP{
		system: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		servers: zoneServers,
		ask:     askServerIP,
	}
}

// Lookup returns the addresses of host: the nameservers' answer when they
// give one, the system resolver's otherwise.
func (f *freshIP) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	zone, err := publicsuffix.EffectiveTLDPlusOne(strings.TrimSuffix(host, "."))
	if err != nil {
		return f.system(ctx, host)
	}
	servers, err := f.servers(ctx, zone)
	if err != nil {
		return f.system(ctx, host)
	}
	for _, s := range servers {
		ips, err := f.ask(ctx, s, host)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if isNotFound(err) {
			// The zone has no address for the name itself (a CNAME out of
			// the zone, or truly nothing): the other server says the same.
			break
		}
	}
	return f.system(ctx, host)
}

// askServerIP sends the address questions straight to server; like
// askServer, a referral is reported as an error.
func askServerIP(ctx context.Context, server, host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, authoritativeTimeout)
	defer cancel()
	return directResolver(server).LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+".")
}

// directResolver sends every question to server, bypassing the system's
// resolver and its cache.
func directResolver(server string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		},
	}
}
