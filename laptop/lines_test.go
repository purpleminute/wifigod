package main

import (
	"strings"
	"testing"
	"time"
)

// Same order of events as in a real log of a healthy line, with other dates and no addresses.
const quietLog = `05.12.26 14:30:30 Internetverbindung ist fehlgeschlagen: Fehlergrund: 2 (DHCPv4 no answer on DISCOVER)
05.12.26 14:24:11 Internetverbindung IPv6 wurde erfolgreich hergestellt. IP-Adresse: x
05.12.26 14:24:07 Internetverbindung wurde erfolgreich hergestellt. IP-Adresse: x, Breitband-PoP: TOWN-ROUTER-01
05.12.26 14:23:59 PPPoE-Fehler: Zeitüberschreitung.  [8 Meldungen seit 05.12.26 14:20:03]
05.12.26 14:19:57 Internetverbindung wurde getrennt.
05.12.26 14:19:57 Internetverbindung IPv6 wurde getrennt, Präfix nicht mehr gültig.
05.12.26 03:41:51 Internetverbindung wurde erfolgreich erneuert. IP-Adresse: x [13 Meldungen seit 29.11.26 03:41:34]
28.11.26 15:41:33 Internetverbindung wurde erfolgreich hergestellt. IP-Adresse: x
28.11.26 15:40:04 Temporärer Kanalwechsel auf Kanal 36 (Frequenz 5.180 GHz), bis die Prüfung auf bevorrechtigte Nutzer (z.B. Radar) auf der eingestellten Frequenz 5.320 GHz abgeschlossen ist (Zero Wait DFS).`

func TestOutages(t *testing.T) {
	l := strings.Split(quietLog, "\n")
	o := lineOutages(l)
	if len(o) != 1 || o[0].End-o[0].Start != 250*1000 {
		t.Fatalf("%+v", o)
	}
	day := int64(24 * 3600 * 1000)
	if lv, ev := rateOutages(o, o[0].Start+25*day); lv != "info" || !strings.Contains(ev, "0 of them in the last 7 days") {
		t.Fatal(lv, ev)
	}
	if lv, _ := rateOutages(o, o[0].Start+day); lv != "warning" {
		t.Fatal(lv)
	}
	if lv, _ := rateOutages(append(o, o[0], o[0]), o[0].Start+day); lv != "critical" {
		t.Fatal(lv)
	}
	if o := lineOutages([]string{"31.12.26 10:00:01 DSL antwortet nicht (Keine DSL-Synchronisierung)."}); len(o) != 1 || o[0].End != 0 {
		t.Fatal(o)
	}
}

func TestQuietBox(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.net.Gateway = "192.168.178.1"
	f := &FritzInfo{IP: "192.168.178.1", Model: "FRITZ!Box Test", Firmware: "272.08.54", Log: strings.Split(quietLog, "\n"),
		Fetched: time.Date(2026, 12, 30, 17, 0, 0, 0, time.Local).UnixMilli(),
		DHCP:    map[string]string{"enabled": "1", "from": "192.168.178.20", "to": "192.168.178.200", "dns": "192.168.178.1"},
		Mesh:    []MeshLink{{Device: "Lamp", Via: "fritz.box", Type: "WLAN", RxMbit: 72, TxMbit: 1}},
		WLAN:    []FritzWLAN{{Service: 1, Enabled: true, Encryption: "11iandWPA3", Clients: 5}}}
	a.storeFritz(f)
	var s string
	for _, x := range a.diagnose() {
		s += x.Level + " " + x.Title + "\n"
	}
	if strings.Contains(s, "critical") || strings.Contains(s, "radar") || strings.Contains(s, "slow link") {
		t.Fatal(s)
	}
	for _, w := range []string{"info FRITZ!Box Test: the log shows internet drops", "does not log who joins", "info RSN Override can keep devices out"} {
		if !strings.Contains(s, w) {
			t.Fatal(w, "missing in\n", s)
		}
	}
	r := a.report()
	for _, w := range []string{"192.168.178.20 to 192.168.178.200, DHCP server on", "NOT a fault", "An- und Abmeldungen protokollieren", "Breitband-PoP: [removed]"} {
		if !strings.Contains(r, w) {
			t.Fatal(w, "missing in\n", r)
		}
	}
	f.Log = append([]string{"30.12.26 16:00:00 Radar erkannt: Kanalwechsel auf Kanal 36."}, f.Log...)
	a.d.Fritz[0] = f
	s = ""
	for _, x := range a.diagnose() {
		s += x.Title + "\n"
	}
	if !strings.Contains(s, "radar channel changes") {
		t.Fatal("a real radar hit must still count")
	}
}

func TestRSNOverride(t *testing.T) {
	rsn := func(akm byte, caps byte) []byte {
		return []byte{1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, akm, caps, 0}
	}
	base, over := rsn(2, 0), append([]byte{0x50, 0x6f, 0x9a, 0x29}, rsn(8, 0xc0)...)
	ies := append([]byte{48, byte(len(base))}, base...)
	ies = append(append(ies, 221, byte(len(over))), over...)
	var ap AP
	parseIEs(&ap, ies, true)
	if ap.Security != "WPA2" || ap.PMF != "off" || len(ap.Override) != 1 || ap.Override[0] != "SAE, PMF required" {
		t.Fatalf("%+v", ap)
	}
	for s, v := range map[string]int{"272.08.54": 854, "8.02": 802, "272.08.54-138606": 854, "": 0} {
		if osVersion(s) != v {
			t.Fatal(s, osVersion(s))
		}
	}
}

type onePlat struct {
	demoPlat
	ap *AP
}

func (p onePlat) WifiScan(bool, time.Duration) ([]AP, error) { return []AP{*p.ap}, nil }

// Changing a setting on site must show up, even if an earlier scan was stronger.
func TestSeenFollowsSettings(t *testing.T) {
	ap := &AP{SSID: "Home", BSSID: "02:00:00:00:00:01", Signal: -40, Channel: 6, Security: "WPA2+WPA3"}
	a := newApp(onePlat{ap: ap}, "")
	a.d.Settings.SSIDs = []string{"Home"}
	a.scan(false)
	ap.Signal, ap.Channel, ap.Security = -60, 11, "WPA2"
	a.scan(false)
	if s := a.d.Seen[ap.BSSID]; s.Signal != -40 || s.Channel != 11 || s.Security != "WPA2" {
		t.Fatalf("%+v", s)
	}
}
