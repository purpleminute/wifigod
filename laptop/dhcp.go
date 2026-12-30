package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sort"
	"syscall"
	"time"
)

// DHCPResult lists every device that hands out addresses.
type DHCPResult struct {
	Checked int64    `json:"checked"`
	OK      bool     `json:"ok"` // the test could run
	Servers []string `json:"servers"`
	Note    string   `json:"note"`
}

func buildDiscover(mac net.HardwareAddr, xid uint32) []byte {
	p := make([]byte, 240)
	p[0], p[1], p[2] = 1, 1, 6
	binary.BigEndian.PutUint32(p[4:], xid)
	p[10] = 0x80 // ask for a broadcast answer
	copy(p[28:], mac)
	copy(p[236:], []byte{99, 130, 83, 99})
	return append(p, 53, 1, 1, 55, 3, 1, 3, 6, 255)
}

func parseOffer(b []byte, xid uint32) (server string, ok bool) {
	if len(b) < 240 || b[0] != 2 || binary.BigEndian.Uint32(b[4:]) != xid {
		return "", false
	}
	typ := byte(0)
	for o := b[240:]; len(o) >= 2 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		n := int(o[1])
		if len(o) < 2+n {
			break
		}
		if o[0] == 53 && n == 1 {
			typ = o[2]
		}
		if o[0] == 54 && n == 4 {
			server = net.IP(o[2:6]).String()
		}
		o = o[2+n:]
	}
	return server, typ == 2 && server != ""
}

// findDHCP asks "who hands out addresses?" without ever accepting one.
func findDHCP(localIP, broadcast string, listenPort, serverPort int, wait time.Duration) DHCPResult {
	r := DHCPResult{Checked: time.Now().UnixMilli()}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var e error
		if err := c.Control(func(fd uintptr) { e = reuseAddr(fd) }); err != nil {
			return err
		}
		return e
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", (&net.UDPAddr{IP: net.IPv4zero, Port: listenPort}).String())
	if err != nil {
		r.Note = dhcpHint()
		return r
	}
	defer pc.Close()
	// Use this adapter's own address so the router doesn't see a new device.
	var mac net.HardwareAddr
	if ifs, _ := net.Interfaces(); true {
		for _, i := range ifs {
			as, _ := i.Addrs()
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok && n.IP.String() == localIP {
					mac = i.HardwareAddr
				}
			}
		}
	}
	if len(mac) != 6 {
		mac = net.HardwareAddr{2, 0, 0, 0, 0, 1}
	}
	var x [4]byte
	rand.Read(x[:])
	xid := binary.BigEndian.Uint32(x[:])
	msg := buildDiscover(mac, xid)
	dst := &net.UDPAddr{IP: net.ParseIP(broadcast), Port: serverPort}
	found := map[string]bool{}
	for i := 0; i < 2; i++ {
		if _, err := pc.WriteTo(msg, dst); err != nil {
			r.Note = dhcpHint()
			return r
		}
		pc.SetReadDeadline(time.Now().Add(wait))
		buf := make([]byte, 2048)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				break
			}
			if s, ok := parseOffer(buf[:n], xid); ok {
				found[s] = true
			}
		}
	}
	for s := range found {
		r.Servers = append(r.Servers, s)
	}
	sort.Strings(r.Servers)
	r.OK = len(found) > 0
	if !r.OK {
		r.Note = "no answer arrived, so this could not be checked (a firewall may be blocking it)"
	}
	return r
}
