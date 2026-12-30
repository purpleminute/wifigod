package main

import (
	"math"
	"math/rand/v2"
	"time"
)

// demoPlat invents a troubled house, to try the app without being there.
type demoPlat struct{ t0 time.Time }

func (demoPlat) Name() string { return "demo" }

func demoAP(ssid, bssid string, sig, freq, width int, sec, pmf string, util int) AP {
	ch, band := freqToChannel(freq)
	return AP{SSID: ssid, BSSID: bssid, Signal: sig + rand.IntN(5) - 2, Freq: freq, Channel: ch, Band: band, Width: width, Standard: "Wi-Fi 6", Security: sec, PMF: pmf, Util: util, Stations: 7, Vendor: vendorOf(bssid, true)}
}

func (demoPlat) WifiLink() (Link, error) {
	return Link{Present: true, Connected: true, Iface: "wlan0", SSID: "Demo-Home", BSSID: "f4:92:bf:00:00:11", Signal: -66 - rand.IntN(6), Freq: 5500, Channel: 100, Band: "5 GHz", TxRate: 288, RxRate: 240, TxPackets: 9000, TxRetries: 1500}, nil
}

func (demoPlat) WifiScan(bool, time.Duration) ([]AP, error) {
	l := []AP{demoAP("Demo-Home", "f4:92:bf:00:00:11", -68, 5500, 80, "WPA2", "optional", 22),
		demoAP("Demo-Home", "f4:92:bf:00:00:10", -60, 2437, 20, "WPA2", "optional", 64),
		demoAP("Demo-Home", "b4:fc:7d:00:00:20", -52, 5180, 80, "WPA2+WPA3", "optional", 15),
		demoAP("Demo-Home", "b4:fc:7d:00:00:21", -49, 2437, 20, "WPA2+WPA3", "optional", 61)}
	l[0].Connected = true
	for i := 0; i < 9; i++ {
		l = append(l, demoAP("Neighbour", "02:00:00:00:00:0"+string(rune('0'+i)), -64-3*i, []int{2412, 2437, 2462}[i%3], 20, "WPA2", "off", -1))
	}
	return l, nil
}

func (demoPlat) NetInfo() (NetInfo, error) {
	return NetInfo{Iface: "wlan0", IP: "192.168.178.40", PrefixLen: 24, Gateway: "192.168.178.1", DNS: []string{"192.168.178.1"}, DHCPServer: "192.168.178.1", OnWifi: true}, nil
}

func (demoPlat) Ping(ip string, _ time.Duration) (float64, bool, error) {
	if ip == "192.168.178.1" {
		return 3 + 2*rand.Float64(), rand.IntN(60) != 0, nil
	}
	return 14 + 5*rand.Float64(), rand.IntN(50) != 0, nil
}
func (demoPlat) ARP() (map[string]string, error) { return nil, nil }

func newDemo() *App {
	a := newApp(demoPlat{time.Now()}, "")
	a.demo = true
	a.refreshNet()
	now := time.Now()
	dev := func(ip, mac, name, model, ver, via string) {
		a.d.Devices[ip] = &Device{IP: ip, MAC: mac, Name: name, Vendor: vendorOf(mac, false), Model: model, Version: ver, Via: via, First: now.Add(-3 * time.Hour).UnixMilli(), Last: now.UnixMilli()}
	}
	dev("192.168.178.1", "b4:fc:7d:00:00:01", "fritz.box", "FRITZ!Box 7590", "8.02", "")
	dev("192.168.178.20", "f4:92:bf:00:00:01", "U6-LR", "", "", "LAN port")
	dev("192.168.178.21", "b4:fc:7d:00:00:30", "fritz.repeater", "FRITZ!Repeater 2400", "7.57", "Wi-Fi (FRITZ!)")
	dev("192.168.178.33", "02:11:22:33:44:55", "Phone", "", "", "Wi-Fi (FRITZ!)")
	a.autoWatch()
	const n = 3600
	link, _ := a.plat.WifiLink()
	for i := 0; i < n; i++ {
		t := now.Add(-time.Duration(n-i) * tickEvery)
		l := link
		l.Signal = -64 + int(6*math.Sin(float64(i)/300)) - rand.IntN(3)
		res := make([]float32, len(a.d.Targets))
		for k, g := range a.d.Targets {
			ms, ok, _ := a.plat.Ping(g.IP, 0)
			res[k] = float32(ms)
			gone := i > 900 && i < 935 || i > 2500 && i < 2520
			if !ok || gone || g.Kind == "internet" && i > 1700 && i < 1790 || g.Kind == "repeater" && i > 3000 && i < 3040 {
				res[k] = pingLost
			}
		}
		if i > 905 && i < 925 {
			l = Link{Present: true}
		}
		a.record(t, res, l, false)
	}
	a.d.Started = a.d.Ticks[0]
	a.d.DNSRuns, a.d.DNSms = 400, []float32{12, 14, 15}
	a.d.WAN = &WANInfo{Checked: now.UnixMilli(), Status: "Connected", UptimeSec: 86000, LastError: "ERROR_NONE", Link: "Up", Access: "DSL", AddrKind: "public", DownKbit: 100000, UpKbit: 40000}
	a.d.DHCP = &DHCPResult{Checked: now.UnixMilli(), OK: true, Servers: []string{"192.168.178.1"}}
	a.d.Floors = []Floor{{Name: "Ground floor"}, {Name: "Upstairs"}}
	for i, r := range []struct {
		n    string
		x, y float64
		s    int
	}{{"Living room", .2, .3, -48}, {"Kitchen", .55, .25, -58}, {"Hall", .45, .6, -63}, {"Office", .8, .3, -74}, {"Bath", .8, .75, -81}, {"Bedroom", .2, .8, -67}} {
		a.d.Survey = append(a.d.Survey, SurveyPoint{ID: int64(i + 1), Floor: "Ground floor", Room: r.n, X: r.x, Y: r.y, Connected: true, SSID: "Demo-Home", BSSID: "f4:92:bf:00:00:11", Band: "5 GHz", Signal: r.s, MinSignal: r.s - 3, TxRate: 300, PingAvg: 5, Loss: float64(max(0, -r.s-70)),
			Nets: []SurveyNet{{"f4:92:bf:00:00:11", "Demo-Home", "5 GHz", 100, r.s, "Ubiquiti"}, {"b4:fc:7d:00:00:20", "Demo-Home", "5 GHz", 36, -130 - r.s, "FRITZ!"}}})
	}
	a.scan(false)
	demoBoxes(a, now)
	return a
}

func demoBoxes(a *App, now time.Time) {
	at := func(min int) string { return now.Add(-time.Duration(min) * time.Minute).Format("02.01.06 15:04:05") }
	ph, tv, cam := "MAC 02:11:22:33:44:55.", "MAC 02:11:22:33:44:66.", "MAC 02:11:22:33:44:77."
	a.net.Gateway = "192.168.178.1"
	a.d.Fritz = []*FritzInfo{{Fetched: now.UnixMilli(), IP: "192.168.178.1", Model: "FRITZ!Box 7590", Firmware: "8.02", UptimeSec: 90000, Log: []string{
		at(3) + " WLAN-Gerät angemeldet (5 GHz), 866 Mbit/s, Phone, IP 192.168.178.33, " + ph,
		at(4) + ` WLAN-Anmeldung ist gescheitert : Die erneute Anmeldung ist aufgrund aktiver "Unterstützung für geschützte Anmeldungen von WLAN-Geräten (PMF)" gescheitert. MAC-Adresse: 02:11:22:33:44:55. [6 Meldungen seit ` + at(9) + "]",
		at(30) + " WLAN-Gerät hat sich abgemeldet (2,4 GHz), TV, IP 192.168.178.34, " + tv,
		at(30) + " WLAN-Gerät wird abgemeldet (2,4 GHz): WLAN-Gerät antwortet nicht, Camera, IP 192.168.178.35, " + cam,
		at(30) + " WLAN-Gerät wurde abgemeldet (5 GHz), Phone, IP 192.168.178.33, " + ph,
		at(80) + " [fritz.repeater] WLAN-Gerät angemeldet (2,4 GHz), 72 Mbit/s, Camera, IP 192.168.178.35, " + cam}}}
	a.d.Polls = map[string]*Poll{"192.168.178.1": {IP: "192.168.178.1", Name: "FRITZ!Box 7590", Kind: "fritz", Since: now.Add(-2 * time.Hour).UnixMilli(), Last: now.UnixMilli(), OK: 120, Active: true}}
	h := func(m int) int64 { return now.Add(-time.Duration(m) * time.Minute).UnixMilli() }
	a.d.Stays = []Stay{{MAC: "02:11:22:33:44:55", Box: "FRITZ!Box 7590", Band: "5 GHz", Start: h(120), End: h(31), Unit: "%", Min: 31, Max: 70, Last: 31, Mbit: 260},
		{MAC: "02:11:22:33:44:55", Box: "FRITZ!Box 7590", Band: "5 GHz", Start: h(3), End: h(0), Open: true, Unit: "%", Min: 58, Max: 64, Last: 62, Mbit: 866}}
}

func (demoPlat) WifiLog(time.Time) []string {
	return []string{"demo: wlan0: deauthenticated from f4:92:bf:00:00:11 (Reason: 2=PREV_AUTH_NOT_VALID)"}
}
