package main

// Parsers for Windows data, kept free of Windows calls so they can be tested anywhere.

import (
	"encoding/binary"
	"net"
	"regexp"
	"strings"
)

// parseConnAttrs reads WLAN_CONNECTION_ATTRIBUTES.
func parseConnAttrs(b []byte, l *Link) {
	if len(b) < 588 {
		return
	}
	le := binary.LittleEndian
	if n := le.Uint32(b[520:]); n <= 32 {
		l.SSID = cleanSSID(b[524 : 524+n])
	}
	l.BSSID = net.HardwareAddr(b[560:566]).String()
	l.Signal = int(le.Uint32(b[576:]))/2 - 100
	l.RxRate = float64(le.Uint32(b[580:])) / 1000
	l.TxRate = float64(le.Uint32(b[584:])) / 1000
}

// parseBssList reads WLAN_BSS_LIST.
func parseBssList(b []byte) (out []AP) {
	const entry = 360
	if len(b) < 8 {
		return nil
	}
	le := binary.LittleEndian
	n := int(le.Uint32(b[4:]))
	for i := 0; i < n && 8+(i+1)*entry <= len(b); i++ {
		base := 8 + i*entry
		e := b[base : base+entry]
		ap := AP{BSSID: net.HardwareAddr(e[40:46]).String(), Signal: int(int32(le.Uint32(e[56:]))), Freq: int(le.Uint32(e[92:]) / 1000)}
		if k := le.Uint32(e); k <= 32 {
			ap.SSID = cleanSSID(e[4 : 4+k])
		}
		off, size := base+int(le.Uint32(e[352:])), int(le.Uint32(e[356:]))
		var ies []byte
		if off >= 0 && size >= 0 && off+size <= len(b) {
			ies = b[off : off+size]
		}
		parseIEs(&ap, ies, le.Uint16(e[88:])&0x10 != 0)
		ap.Channel, ap.Band = freqToChannel(ap.Freq)
		ap.Vendor = vendorOf(ap.BSSID, true)
		out = append(out, ap)
	}
	return out
}

var arpLine = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})`)

func parseArpA(s string) map[string]string {
	out := map[string]string{}
	for _, m := range arpLine.FindAllStringSubmatch(s, -1) {
		mac := strings.ToLower(strings.ReplaceAll(m[2], "-", ":"))
		if mac != "ff:ff:ff:ff:ff:ff" && !strings.HasPrefix(mac, "01:00:5e") {
			out[m[1]] = mac
		}
	}
	return out
}

var (
	evSplit = regexp.MustCompile(`(?s)<Event .*?</Event>`)
	evID    = regexp.MustCompile(`<EventID[^>]*>(\d+)<`)
	evTime  = regexp.MustCompile(`SystemTime=['"]([^'"]+)`)
	evData  = regexp.MustCompile(`<Data Name=['"](SSID|FailureReason|ReasonCode|Reason|PeerMac|RSSI|BSSID|PHYType|AuthenticationAlgorithm|ErrorCode)['"]>([^<]*)<`)
)

// parseWinEvents shortens Windows Wi-Fi events (newest first) to one line each, oldest first.
func parseWinEvents(s string) (out []string) {
	for _, e := range evSplit.FindAllString(s, -1) {
		id, t := evID.FindStringSubmatch(e), evTime.FindStringSubmatch(e)
		if id == nil || t == nil {
			continue
		}
		what := map[string]string{"8001": "connected", "8002": "could not connect", "8003": "disconnected", "11006": "security failed", "12013": "802.1X failed"}[id[1]]
		l := t[1] + " event " + id[1] + " " + what
		for _, d := range evData.FindAllStringSubmatch(e, -1) {
			l += " " + d[1] + "=" + d[2]
		}
		out = append([]string{l}, out...)
	}
	return
}
