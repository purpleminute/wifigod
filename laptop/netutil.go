package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

func ifaceIPv4(name string) (string, int) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return "", 0
	}
	as, _ := i.Addrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			o, _ := n.Mask.Size()
			return n.IP.String(), o
		}
	}
	return "", 0
}

// subnetHosts lists the addresses to look at: at most 1022, always around our own.
func subnetHosts(ip string, prefix int) []string {
	v := net.ParseIP(ip).To4()
	if v == nil {
		return nil
	}
	if prefix < 22 {
		prefix = 24
	}
	if prefix > 30 {
		return nil
	}
	mask := ^uint32(0) << (32 - prefix)
	base := binary.BigEndian.Uint32(v) & mask
	var out []string
	for i := uint32(1); i < ^mask; i++ {
		b := make(net.IP, 4)
		binary.BigEndian.PutUint32(b, base+i)
		out = append(out, b.String())
	}
	return out
}

// poke sends one tiny packet to each address so the system looks up who is there.
func poke(ips []string) {
	pc, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return
	}
	defer pc.Close()
	for i, ip := range ips {
		pc.WriteTo([]byte{0}, &net.UDPAddr{IP: net.ParseIP(ip), Port: 9})
		if i%32 == 31 {
			time.Sleep(60 * time.Millisecond)
		}
	}
	time.Sleep(1500 * time.Millisecond)
}

func resolverFor(server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	}}
}

var dnsNames = []string{"www.wikipedia.org.", "www.tagesschau.de.", "www.google.com.", "www.heise.de.", "www.cloudflare.com."}

func dnsCheck(server string, n int) (float64, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	t := time.Now()
	_, err := resolverFor(server).LookupNetIP(ctx, "ip4", dnsNames[n%len(dnsNames)])
	return float64(time.Since(t).Microseconds()) / 1000, err == nil
}

func httpCheck() bool {
	c := http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Get("http://connectivitycheck.gstatic.com/generate_204")
	if err != nil {
		return false
	}
	r.Body.Close()
	return r.StatusCode == 204
}

func reverseNames(dns string, ips []string) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for _, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			if n, err := resolverFor(dns).LookupAddr(ctx, ip); err == nil && len(n) > 0 {
				mu.Lock()
				out[ip] = strings.TrimSuffix(strings.TrimSuffix(n[0], "."), ".fritz.box")
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

func addrKind(ip string) string {
	v := net.ParseIP(ip).To4()
	switch {
	case ip == "" || v != nil && v.IsUnspecified():
		return "none"
	case v == nil:
		return "unknown"
	case v.IsPrivate():
		return "private (another router sits in front)"
	case v[0] == 100 && v[1] >= 64 && v[1] < 128:
		return "shared by provider (CGNAT)"
	}
	return "public"
}

func sortIPs(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		a, b := net.ParseIP(ips[i]).To4(), net.ParseIP(ips[j]).To4()
		if a == nil || b == nil {
			return ips[i] < ips[j]
		}
		return binary.BigEndian.Uint32(a) < binary.BigEndian.Uint32(b)
	})
}
