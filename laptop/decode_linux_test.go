package main

import (
	"testing"

	"github.com/mdlayher/netlink"
)

func TestLinuxDecoders(t *testing.T) {
	e := netlink.NewAttributeEncoder()
	e.Uint32(attrIfindex, 3)
	e.Nested(attrBSS, func(n *netlink.AttributeEncoder) error {
		n.Bytes(bssBSSID, []byte{0xf6, 0x92, 0xbf, 1, 2, 3})
		n.Uint32(bssFreq, 5500)
		n.Uint16(bssCapa, 0x10)
		n.Bytes(bssIEs, append([]byte{0, 2, 'H', 'i'}, rsn([]byte{2}, 0)...))
		dbm := int32(-6700)
		n.Uint32(bssMBM, uint32(dbm))
		n.Uint32(bssStatus, 1)
		n.Uint32(bssSeenAgo, 40)
		return nil
	})
	b, _ := e.Encode()
	r, err := decodeScan(b)
	if err != nil || r.ap.Signal != -67 || r.ap.Channel != 100 || !r.assoc || r.ap.Vendor != "Ubiquiti" || r.ap.SSID != "Hi" || r.ageMS != 40 {
		t.Fatalf("%+v %v", r, err)
	}
	e = netlink.NewAttributeEncoder()
	e.Bytes(attrMAC, []byte{0xf6, 0x92, 0xbf, 1, 2, 3})
	e.Nested(attrStaInfo, func(n *netlink.AttributeEncoder) error {
		sig := int8(-58)
		n.Uint8(staSignal, uint8(sig))
		n.Uint32(staRetries, 7)
		n.Nested(staTx, func(m *netlink.AttributeEncoder) error { m.Uint16(rateBitrate, 6500); return nil })
		return nil
	})
	b, _ = e.Encode()
	var l Link
	if err := decodeStation(b, &l); err != nil || l.Signal != -58 || l.TxRate != 650 || l.TxRetries != 7 || !l.Connected {
		t.Fatalf("%+v %v", l, err)
	}
	i, g := parseRoutes("Iface\tDestination\tGateway\nwlan0\t00000000\t01B2A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\neth0\t00000000\t01B2A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n")
	if i != "eth0" || g != "192.168.178.1" {
		t.Fatal(i, g)
	}
}
