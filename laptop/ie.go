package main

import (
	"encoding/binary"
	"strings"
)

// parseIEs fills an AP from the raw 802.11 information elements of a beacon.
// privacy is the "privacy" bit of the capability field.
func parseIEs(ap *AP, b []byte, privacy bool) {
	ap.Util, ap.Stations = -1, -1
	var ht, vht, he, eht, rsn, wpa1 bool
	width := 20
	for len(b) >= 2 {
		id, n := b[0], int(b[1])
		if len(b) < 2+n {
			break
		}
		d := b[2 : 2+n]
		b = b[2+n:]
		switch id {
		case 0:
			if ap.SSID == "" {
				ap.SSID = cleanSSID(d)
			}
		case 11: // BSS load
			if n >= 5 {
				ap.Stations = int(binary.LittleEndian.Uint16(d))
				ap.Util = int(d[2]) * 100 / 255
			}
		case 45:
			ht = true
		case 48:
			rsn = true
			parseRSN(ap, d)
		case 54:
			ap.FT = true
		case 61: // HT operation
			if n >= 2 && d[1]&3 != 0 && width < 40 {
				width = 40
			}
		case 191:
			vht = true
		case 192: // VHT operation
			if n >= 3 && d[0] >= 1 {
				width = 80
				if diff := int(d[2]) - int(d[1]); d[0] == 2 || (d[2] != 0 && (diff == 8 || diff == -8)) {
					width = 160
				}
			}
		case 221:
			if n >= 4 && d[0] == 0 && d[1] == 0x50 && d[2] == 0xf2 && d[3] == 1 {
				wpa1 = true
			}
			// RSN Override: the security that only newer devices are meant to read
			if n >= 4 && d[0] == 0x50 && d[1] == 0x6f && d[2] == 0x9a && (d[3] == 0x29 || d[3] == 0x2a) {
				var o AP
				parseRSN(&o, d[4:])
				ap.Override = append(ap.Override, nz(strings.Join(o.AKMs, "/"), "?")+", PMF "+nz(o.PMF, "?"))
			}
		case 255:
			if n >= 1 {
				switch d[0] {
				case 35:
					he = true
				case 108:
					eht = true
				}
			}
		}
	}
	ap.Width = width
	switch {
	case eht:
		ap.Standard = "Wi-Fi 7"
	case he:
		ap.Standard = "Wi-Fi 6"
	case vht:
		ap.Standard = "Wi-Fi 5"
	case ht:
		ap.Standard = "Wi-Fi 4"
	default:
		ap.Standard = "older"
	}
	ap.Security = securityLabel(ap.AKMs, rsn, wpa1, privacy)
}

func parseRSN(ap *AP, d []byte) {
	u16 := func() (int, bool) {
		if len(d) < 2 {
			return 0, false
		}
		v := int(binary.LittleEndian.Uint16(d))
		d = d[2:]
		return v, true
	}
	skip := func(n int) bool {
		if len(d) < n {
			return false
		}
		d = d[n:]
		return true
	}
	if _, ok := u16(); !ok || !skip(4) {
		return
	}
	n, ok := u16()
	if !ok || !skip(4*n) {
		return
	}
	n, ok = u16()
	if !ok || len(d) < 4*n {
		return
	}
	for i := 0; i < n; i++ {
		s := d[4*i : 4*i+4]
		name := "other"
		if s[0] == 0 && s[1] == 0x0f && s[2] == 0xac {
			switch s[3] {
			case 1, 3, 5, 11, 12:
				name = "802.1X"
			case 2, 6:
				name = "PSK"
			case 4:
				name = "FT-PSK"
			case 8, 24:
				name = "SAE"
			case 9, 25:
				name = "FT-SAE"
			case 18:
				name = "OWE"
			}
		}
		ap.AKMs = append(ap.AKMs, name)
	}
	d = d[4*n:]
	ap.PMF = "off"
	if c, ok := u16(); ok {
		if c&0x40 != 0 {
			ap.PMF = "required"
		} else if c&0x80 != 0 {
			ap.PMF = "optional"
		}
	}
}

func securityLabel(akms []string, rsn, wpa1, privacy bool) string {
	var psk, sae, owe, ent bool
	for _, a := range akms {
		switch strings.TrimPrefix(a, "FT-") {
		case "PSK":
			psk = true
		case "SAE":
			sae = true
		case "OWE":
			owe = true
		case "802.1X":
			ent = true
		}
	}
	switch {
	case ent:
		return "Enterprise"
	case psk && sae:
		return "WPA2+WPA3"
	case sae:
		return "WPA3"
	case owe:
		return "Open (encrypted)"
	case rsn && wpa1:
		return "WPA+WPA2"
	case rsn:
		return "WPA2"
	case wpa1:
		return "WPA (old)"
	case privacy:
		return "WEP (broken)"
	}
	return "Open"
}

func cleanSSID(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	if strings.Trim(s, "\x00") == "" {
		return ""
	}
	return s
}
