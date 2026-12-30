package main

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Wording from real FRITZ!Box logs, with invented names and addresses.
const fbLog = `31.12.26 12:00:20 WLAN-Gerät angemeldet (5 GHz), 866 Mbit/s, Telefon-Anna, IP 192.168.178.65, MAC 02:C0:4B:00:00:01.
31.12.26 12:00:12 WLAN-Gerät wurde abgemeldet (2,4 GHz), Radio, IP 192.168.178.63, MAC 02:C0:4B:00:00:03.
31.12.26 12:00:11 WLAN-Gerät hat sich abgemeldet (5 GHz), Telefon-Anna, IP 192.168.178.65, MAC 02:C0:4B:00:00:01.
31.12.26 12:00:10 WLAN-Gerät wird abgemeldet (2,4 GHz): WLAN-Gerät antwortet nicht, Cam-Terrasse, IP 192.168.178.10, MAC 02:C0:4B:00:00:02.
31.12.26 11:50:00 [fritz-repeater-og] WLAN-Anmeldung ist gescheitert : Die erneute Anmeldung ist aufgrund aktiver "Unterstützung für geschützte Anmeldungen von WLAN-Geräten (PMF)" gescheitert. MAC-Adresse: 02:C0:4B:00:00:04. [3 Meldungen seit 31.12.26 11:40:00]
31.12.26 11:49:00 [fritz-repeater-og] WLAN-Anmeldung ist gescheitert : Die erneute Anmeldung ist aufgrund aktiver "Unterstützung für geschützte Anmeldungen von WLAN-Geräten (PMF)" gescheitert. MAC-Adresse: 02:C0:4B:00:00:04. [2 Meldungen seit 31.12.26 11:40:00]
31.12.26 11:45:00 [fritz-repeater-og] WLAN-Gerät hat sich neu angemeldet (2,4 GHz), 72 Mbit/s, Radio, IP 192.168.178.63, MAC 02:C0:4B:00:00:03.
31.12.26 11:44:00 WLAN-Gerät Anmeldung gescheitert (5 GHz): ungültiger WLAN-Schlüssel. MAC-Adresse: 02:C0:4B:00:00:01.
31.12.26 11:43:00 [fritz-repeater-og] Repeater von der Basis abgemeldet: Kanal 36 (Frequenz 5.180 GHz).
31.12.26 11:42:00 WLAN-Gerät wurde umgemeldet (AP-Steering): Automatischer Wechsel des WLAN-Gerätes Cam-Terrasse, IP 192.168.178.10, MAC 02:C0:4B:00:00:02.
31.12.26 11:41:00 WLAN-Autokanal: Die Kanaleinstellungen (vorher Kanal 6 (Frequenz 2.437 GHz)) wurden geändert
31.12.26 11:40:00 Internetverbindung wurde erfolgreich hergestellt. IP-Adresse: 84.12.13.14`

func TestFritzLogEvents(t *testing.T) {
	ev := parseFritzLog(cleanLog(fbLog), "Box")
	var got []string
	for _, e := range ev {
		got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s", e.Box, e.Band, e.Kind, strings.TrimPrefix(e.MAC, "02:c0:4b:00:00:"), e.Name, e.N, e.Why))
	}
	want := []string{
		"Box|5 GHz|join|01|Telefon-Anna|1|",
		"Box|2.4 GHz|off|03|Radio|1|",
		"Box|5 GHz|leave|01|Telefon-Anna|1|",
		"Box|2.4 GHz|off|02|Cam-Terrasse|1|WLAN-Gerät antwortet nicht",
		`fritz-repeater-og||fail|04||3|Die erneute Anmeldung ist aufgrund aktiver "Unterstützung für geschützte Anmeldungen von WLAN-Geräten (PMF)" gescheitert`,
		"fritz-repeater-og|2.4 GHz|rejoin|03|Radio|1|",
		"Box|5 GHz|fail|01||1|ungültiger WLAN-Schlüssel",
		"fritz-repeater-og||uplink|||1|Repeater von der Basis abgemeldet: Kanal 36 (Frequenz 5.180 GHz)",
	}
	for i, w := range want {
		if i >= len(got) || got[i] != w {
			t.Fatalf("line %d:\nwant %s\ngot  %s", i, w, strings.Join(got, "\n     "))
		}
	}
	if len(got) != 9 || ev[8].Kind != "steer" || ev[8].MAC != "02:c0:4b:00:00:02" {
		t.Fatal(got)
	}
	if e := parseFritzLog([]string{`31.12.26 11:44:00 Wireless device login failed (5 GHz): invalid key. MAC address: 02:C0:4B:00:00:01.`}, "Box"); len(e) != 1 || e[0].Kind != "fail" || e[0].Why != "invalid key" {
		t.Fatal(e)
	}
}

func TestUniLog(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.FixedZone("CET", 3600))
	u := &UniFiInfo{Vaps: map[string]string{"ra0": "2.4 GHz", "rai0": "5 GHz"}}
	u.readLog(`2026-12-31 11:00:00
Thu Dec 31 10:58:00 2026 user.info : stahtd[20294]: [STA-TRACKER].stahtd_dump_event(): {"auth_delta":"0","message_type":"STA_ASSOC_TRACKER","mac":"02:c0:4b:00:00:01","vap":"ra0","wpa_auth_failures":"4","event_type":"failure","assoc_status":"0","event_id":"2"}
Thu Dec 31 10:59:00 2026 daemon.info hostapd[99]: rai0: STA 02:c0:4b:00:00:02 IEEE 802.11: associated (aid 1)
Thu Dec 31 10:59:10 2026 daemon.info hostapd[99]: rai0: STA 02:c0:4b:00:00:02 IEEE 802.11: deauthenticated due to inactivity (timer DEAUTH/REMOVE)
Dec 31 10:59:20 U6-LR user.info stahtd: something else
`, now)
	ev := parseUniLog(u.Log, u.Vaps, now, time.Duration(u.ClockOff)*time.Second)
	if u.ClockOff != 0 || len(ev) != 3 {
		t.Fatal(u.ClockOff, ev)
	}
	f := ev[2]
	if f.Kind != "fail" || f.Band != "2.4 GHz" || f.Why != "password handshake failed 4 times" || f.T != now.Add(-2*time.Minute).UnixMilli() {
		t.Fatalf("%+v", f)
	}
	if ev[0].Kind != "off" || ev[1].Kind != "join" || ev[1].Band != "5 GHz" {
		t.Fatal(ev)
	}
	// A clock without the right date is corrected.
	w := &UniFiInfo{}
	w.readLog("2026-11-01 00:10:00\nSun Nov  1 00:09:00 2026 daemon.info hostapd: ra0: STA 02:c0:4b:00:00:02 IEEE 802.11: associated\n", now)
	if e := parseUniLog(w.Log, nil, now, time.Duration(w.ClockOff)*time.Second); len(e) != 1 || e[0].T != now.Add(-time.Minute).UnixMilli() {
		t.Fatal(e)
	}
}

func TestMergeLog(t *testing.T) {
	if g := strings.Join(mergeLog([]string{"d", "c", "b"}, []string{"b", "a"}), ""); g != "dcba" {
		t.Fatal(g)
	}
}

func TestBoxFindings(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.net.Gateway = "192.168.178.1"
	now := time.Now().UnixMilli()
	a.d.Polls = map[string]*Poll{"192.168.178.1": {IP: "192.168.178.1", OK: 1, Since: now, Last: now, Active: true}}
	a.storeFritz(&FritzInfo{IP: "192.168.178.1", Model: "FRITZ!Box 7590", Fetched: now, UptimeSec: 5000, Log: cleanLog(fbLog),
		Clients: []WifiClient{{MAC: "02:c0:4b:00:00:01", Band: "5 GHz", Signal: 40}}})
	a.storeFritz(&FritzInfo{IP: "192.168.178.1", Model: "FRITZ!Box 7590", Fetched: now + 60000, UptimeSec: 5060, Clients: []WifiClient{{MAC: "02:c0:4b:00:00:01", Band: "5 GHz", Signal: 30}}})
	a.storeFritz(&FritzInfo{IP: "192.168.178.1", Model: "FRITZ!Box 7590", Fetched: now + 120000, UptimeSec: 20, Clients: []WifiClient{{MAC: "02:c0:4b:00:00:01", Band: "2.4 GHz", Signal: 80}}})
	if len(a.d.Stays) != 2 || a.d.Stays[0].Min != 30 || a.d.Stays[0].Max != 40 || a.d.Stays[0].Open || !a.d.Stays[1].Open {
		t.Fatalf("%+v", a.d.Stays)
	}
	if e := a.d.Events[len(a.d.Events)-1]; e.Kind != "boxrestart" {
		t.Fatal(e)
	}
	var titles []string
	for _, f := range a.diagnose() {
		titles = append(titles, f.Level+" "+f.Title)
	}
	s := strings.Join(titles, "\n")
	for _, w := range []string{"warning A box lost several devices", "critical Devices are kept out because of protected logins"} {
		if !strings.Contains(s, w) {
			t.Fatal(w, "missing in\n", s)
		}
	}
	if strings.Contains(s, "does not log who") {
		t.Fatal(s)
	}
	r := a.report()
	for _, w := range []string{"## What every device did", "Telefon-Anna 02:c0:4b:..:..:01 joined, 866 Mbit/s", "COULD NOT JOIN (ungültiger WLAN-Schlüssel)", "3 devices lost FRITZ!Box 7590", "was restarted"} {
		if !strings.Contains(r, w) {
			t.Fatal(w, "missing in\n", r)
		}
	}
	if strings.Contains(strings.ToLower(r), "02:c0:4b:00") {
		t.Fatal("full hardware address in the report")
	}
}

func TestFollow(t *testing.T) {
	f, done := fakeFritz(t)
	defer done()
	ctx := context.Background()
	first, err := fetchFritz(ctx, f, "192.168.178.1")
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(demoPlat{}, "")
	a.storeFritz(first)
	var n atomic.Int32
	last := *first
	a.follow("192.168.178.1", "fritz", "Box", 20*time.Millisecond, func(c context.Context) (func(), error) {
		if n.Add(1) == 3 {
			f.Pass = "changed"
		}
		x, err := f.refresh(c, last)
		if err != nil {
			return nil, err
		}
		return func() { a.storeFritz(x) }, nil
	})
	time.Sleep(600 * time.Millisecond)
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.d.Polls["192.168.178.1"]
	// It must give up at the first refusal, otherwise the box locks the login.
	if n.Load() != 3 || p.Active || p.OK != 3 || p.Failed != 1 || len(a.logins) != 0 || len(a.d.Fritz[0].Log) != 2 {
		t.Fatalf("%d %+v %v", n.Load(), p, a.d.Fritz[0].Log)
	}
}

// A real box named all devices for each of its radios. That must not turn into band changes.
func TestBands(t *testing.T) {
	c := func(m, b string) WifiClient { return WifiClient{MAC: "02:c0:4b:00:00:0" + m, Band: b, Signal: 80} }
	l := settleBands([]WifiClient{c("1", "2.4 GHz"), c("2", "2.4 GHz"), c("1", "5 GHz"), c("3", "5 GHz")})
	if len(l) != 3 || l[0].Band != "band unknown" || l[1].Band != "2.4 GHz" || l[2].Band != "5 GHz" {
		t.Fatalf("%+v", l)
	}
	a := newApp(demoPlat{}, "")
	for i, b := range []string{"2.4 GHz", "band unknown", "2.4 GHz", "5 GHz"} {
		a.seenOn("Box", "%", []WifiClient{c("1", b)}, int64(1000+60000*i))
	}
	if x := a.troubles(nil); len(x) != 1 || x[0].Moves != 1 {
		t.Fatalf("%+v", x[0])
	}
}

// What 1.3 saved about bands is wrong and must not come back.
func TestOldStays(t *testing.T) {
	dir := t.TempDir()
	a := newApp(demoPlat{}, dir)
	a.d.Stays, a.d.StaysV = []Stay{{MAC: "x"}}, 0
	a.save()
	if b := newApp(demoPlat{}, dir); len(b.d.Stays) != 0 || b.d.StaysV != 1 {
		t.Fatal(b.d.Stays)
	}
	a.d.StaysV = 1
	a.save()
	if b := newApp(demoPlat{}, dir); len(b.d.Stays) != 1 {
		t.Fatal("good data lost")
	}
}

func TestClings(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.d.Settings.SSIDs = []string{"Home"}
	a.link = Link{Present: true, Connected: true, SSID: "Home", BSSID: "02:00:00:00:00:01", Signal: -70}
	clings := func(other string) bool {
		a.d.APs = []AP{{SSID: "Home", BSSID: other, Own: true, Signal: -50, Band: "2.4 GHz", Channel: 6}}
		for _, f := range a.diagnose() {
			if strings.Contains(f.Title, "clings") {
				return true
			}
		}
		return false
	}
	if clings("02:00:00:00:00:02") || !clings("02:77:00:00:00:02") {
		t.Fatal("only another box counts")
	}
}
