package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"

	"golang.org/x/crypto/ssh"
)

func rsn(akms []byte, caps byte) []byte {
	b := []byte{1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, byte(len(akms)), 0}
	for _, a := range akms {
		b = append(b, 0, 0x0f, 0xac, a)
	}
	b = append(b, caps, 0)
	return append([]byte{48, byte(len(b))}, b...)
}

func TestIEs(t *testing.T) {
	ies := append([]byte{0, 4, 'H', 'o', 'm', 'e'}, rsn([]byte{2, 8}, 0x80)...)
	ies = append(ies, 11, 5, 9, 0, 128, 0, 0, 45, 1, 0, 61, 2, 36, 1, 191, 1, 0, 192, 3, 1, 42, 50, 255, 1, 35, 54, 1, 0)
	var ap AP
	parseIEs(&ap, ies, true)
	if ap.SSID != "Home" || ap.Security != "WPA2+WPA3" || ap.PMF != "optional" || ap.Util != 50 || ap.Stations != 9 || ap.Width != 160 || ap.Standard != "Wi-Fi 6" || !ap.FT {
		t.Fatalf("%+v", ap)
	}
	for i := range ies { // truncated beacons must never crash
		parseIEs(&AP{}, ies[:i], true)
	}
	ap = AP{}
	parseIEs(&ap, rsn([]byte{8}, 0xC0), true)
	if ap.Security != "WPA3" || ap.PMF != "required" {
		t.Fatalf("%+v", ap)
	}
}

func bssListBytes() []byte {
	ies := append([]byte{0, 2, 'H', 'i'}, rsn([]byte{2}, 0)...)
	b := make([]byte, 8+360)
	le := binary.LittleEndian
	le.PutUint32(b[4:], 1)
	e := b[8:]
	le.PutUint32(e, 2)
	copy(e[4:], "Hi")
	copy(e[40:], []byte{0xb4, 0xfc, 0x7d, 1, 2, 3})
	rssi := int32(-61)
	le.PutUint32(e[56:], uint32(rssi))
	le.PutUint32(e[92:], 5180000)
	le.PutUint32(e[352:], 360)
	le.PutUint32(e[356:], uint32(len(ies)))
	b = append(b, ies...)
	le.PutUint32(b, uint32(len(b)))
	return b
}

func TestWindowsParsers(t *testing.T) {
	l := parseBssList(bssListBytes())
	if len(l) != 1 || l[0].Signal != -61 || l[0].Channel != 36 || l[0].Vendor != "FRITZ!" || l[0].Security != "WPA2" {
		t.Fatalf("%+v", l)
	}
	m := parseArpA("Schnittstelle: 192.168.178.40 --- 0x5\r\n  Internetadresse       Physische Adresse     Typ\r\n  192.168.178.1         B4-FC-7D-01-02-03     dynamisch\r\n  224.0.0.22   01-00-5e-00-00-16     statisch\r\n")
	if len(m) != 1 || m["192.168.178.1"] != "b4:fc:7d:01:02:03" {
		t.Fatal(m)
	}
	e := parseWinEvents(`<Event xmlns='x'><System><EventID>8002</EventID><TimeCreated SystemTime='2026-12-31T10:00:00Z'/></System><EventData><Data Name='SSID'>Hi</Data><Data Name='FailureReason'>timeout</Data></EventData></Event>`)
	if len(e) != 1 || !strings.Contains(e[0], "could not connect SSID=Hi FailureReason=timeout") {
		t.Fatal(e)
	}
}

// fake FRITZ!Box: TR-064 with digest login, IGD without
func fakeFritz(t *testing.T) (*FritzClient, func()) {
	h := http.NewServeMux()
	h.HandleFunc("/tr64desc.xml", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `<?xml version="1.0"?><root xmlns="urn:dslforum-org:device-1-0"><systemVersion><Display>154.08.02</Display></systemVersion><device><modelName>FRITZ!Box 7590</modelName><serviceList><service><serviceType>urn:dslforum-org:service:DeviceInfo:1</serviceType><controlURL>/upnp/control/deviceinfo</controlURL></service></serviceList><deviceList><device><serviceList><service><serviceType>urn:dslforum-org:service:WLANConfiguration:1</serviceType><controlURL>/upnp/control/wlanconfig1</controlURL></service></serviceList></device></deviceList></device></root>`)
	})
	h.HandleFunc("/upnp/control/", func(w http.ResponseWriter, r *http.Request) {
		au := r.Header.Get("Authorization")
		get := func(k string) string {
			i := strings.Index(au, " "+k+"=")
			if i < 0 {
				return ""
			}
			s := strings.TrimPrefix(au[i+len(k)+2:], `"`)
			return s[:strings.IndexAny(s+",", `",`)]
		}
		want := md5hex(md5hex("fritz1234:HTTPS Access:geheim") + ":abc:" + get("nc") + ":" + get("cnonce") + ":auth:" + md5hex("POST:"+r.URL.Path))
		if au == "" || get("response") != want {
			w.Header().Set("WWW-Authenticate", `Digest realm="HTTPS Access",nonce="abc",algorithm=MD5,qop="auth"`)
			w.WriteHeader(401)
			return
		}
		a := r.Header.Get("SOAPAction")
		x := ""
		switch {
		case strings.HasSuffix(a, "DeviceInfo:1#GetInfo"):
			x = "<NewSoftwareVersion>154.08.02</NewSoftwareVersion><NewUpTime>7200</NewUpTime>"
		case strings.HasSuffix(a, "GetDeviceLog"):
			x = "<NewDeviceLog>31.12.26 10:00:01 DSL antwortet nicht (Keine DSL-Synchronisierung).\n31.12.26 09:00:01 Internetrufnummer 4930123456 wurde registriert.\n31.12.26 08:00:00 WLAN-Anmeldung ist gescheitert : Autorisierung fehlgeschlagen. MAC-Adresse: 02:11:22:33:44:55.</NewDeviceLog>"
		case strings.HasSuffix(a, "WLANConfiguration:1#GetInfo"):
			x = "<NewEnable>1</NewEnable><NewX_AVM-DE_FrequencyBand>2400</NewX_AVM-DE_FrequencyBand><NewChannel>6</NewChannel><NewSSID>A &amp; B</NewSSID><NewBeaconType>11i</NewBeaconType>"
		case strings.HasSuffix(a, "GetTotalAssociations"):
			x = "<NewTotalAssociations>1</NewTotalAssociations>"
		case strings.HasSuffix(a, "GetGenericAssociatedDeviceInfo"):
			x = "<NewAssociatedDeviceMACAddress>02:11:22:33:44:55</NewAssociatedDeviceMACAddress><NewX_AVM-DE_Speed>130</NewX_AVM-DE_Speed><NewX_AVM-DE_SignalStrength>64</NewX_AVM-DE_SignalStrength>"
		default:
			w.WriteHeader(500)
			fmt.Fprint(w, "<errorDescription>Invalid Action</errorDescription>")
			return
		}
		fmt.Fprintf(w, `<s:Envelope xmlns:s="x"><s:Body><u:R xmlns:u="y">%s</u:R></s:Body></s:Envelope>`, x)
	})
	s := httptest.NewServer(h)
	f := newFritz("127.0.0.1", "fritz1234", "geheim")
	f.Base = s.URL
	return f, s.Close
}

func TestFritz(t *testing.T) {
	f, done := fakeFritz(t)
	defer done()
	ctx := context.Background()
	if err := f.load(ctx, "/tr64desc.xml"); err != nil || f.Model != "FRITZ!Box 7590" {
		t.Fatal(err, f.Model)
	}
	m, err := f.call(ctx, "DeviceInfo:1", "GetDeviceLog")
	if err != nil {
		t.Fatal(err)
	}
	log := cleanLog(m["NewDeviceLog"])
	if len(log) != 2 || strings.Contains(strings.Join(log, ""), "4930") {
		t.Fatal(log)
	}
	m, err = f.call(ctx, "WLANConfiguration:1", "GetInfo")
	if err != nil || m["NewSSID"] != "A & B" {
		t.Fatal(m, err)
	}
	in := &FritzInfo{}
	f.readWLAN(ctx, in, func(string, error) {})
	if len(in.Clients) != 1 || in.Clients[0].Mbit != 130 || in.Clients[0].Signal != 64 || in.Clients[0].Band != "2.4 GHz" {
		t.Fatalf("%+v", in)
	}
	f.Pass = "wrong"
	if _, err = f.call(ctx, "DeviceInfo:1", "GetInfo"); err != errFritzAuth {
		t.Fatal(err)
	}
}

func TestMesh(t *testing.T) {
	l := parseMesh([]byte(`{"nodes":[{"uid":"n1","device_name":"fritz.box","mesh_role":"master","is_meshed":true,"node_interfaces":[{"node_links":[{"uid":"l1","type":"WLAN","state":"CONNECTED","node_1_uid":"n1","node_2_uid":"n2","cur_data_rate_rx":117000,"cur_data_rate_tx":130000}]}]},{"uid":"n2","device_name":"repeater","mesh_role":"slave","is_meshed":true,"node_interfaces":[{"node_links":[{"uid":"l1","type":"WLAN","state":"CONNECTED","node_1_uid":"n1","node_2_uid":"n2"}]}]}]}`))
	if len(l) != 1 || l[0].Device != "repeater" || l[0].Via != "fritz.box" || l[0].RxMbit != 117 {
		t.Fatalf("%+v", l)
	}
}

func TestDHCPTwoServers(t *testing.T) {
	srv := func(ip string, id byte) net.PacketConn {
		pc, err := net.ListenPacket("udp4", ip)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			b := make([]byte, 1500)
			for {
				n, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				for _, s := range []byte{id, id + 1} { // one socket plays both servers
					o := append([]byte(nil), b[:240]...)
					o[0] = 2
					o = append(o, 53, 1, 2, 54, 4, 192, 168, 178, s, 255)
					pc.WriteTo(o, from)
				}
				_ = n
			}
		}()
		return pc
	}
	s := srv("127.0.0.1:0", 1)
	defer s.Close()
	r := findDHCP("127.0.0.1", "127.0.0.1", 0, s.LocalAddr().(*net.UDPAddr).Port, 300*time.Millisecond)
	if !r.OK || len(r.Servers) != 2 {
		t.Fatalf("%+v", r)
	}
}

const mca = `{"model":"UALR6v2","model_display":"U6-LR","version":"6.6.77","uptime":3600,"x_secret":"TOPSECRET","if_table":[{"name":"eth0","speed":100}],"radio_table":[{"name":"wifi0","radio":"ng","athstats":{"cu_total":71,"cu_self_rx":5,"cu_self_tx":9}},{"name":"wifi1","radio":"na","channel":100}],"radio_table_stats":[{"name":"wifi1","cu_total":12}],"vap_table":[{"essid":"Home","radio":"ng","channel":6,"tx_packets":300,"tx_retries":100,"sta_table":[{"mac":"02:11:22:33:44:55","hostname":"Phone","signal":-81,"satisfaction":60}]}]}`

func TestUniFiOverSSH(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	sg, _ := ssh.NewSignerFromKey(k)
	c := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if string(p) == "pw" {
			return nil, nil
		}
		return nil, fmt.Errorf("no")
	}}
	c.AddHostKey(sg)
	ln, err := net.Listen("tcp", "127.0.0.9:22")
	if err != nil {
		t.Skip("needs port 22: ", err)
	}
	defer ln.Close()
	go func() {
		for {
			n, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, ch, rq, err := ssh.NewServerConn(n, c)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(rq)
				for x := range ch {
					s, r, _ := x.Accept()
					for q := range r {
						q.Reply(q.Type == "exec", nil)
						if q.Type == "exec" {
							io.WriteString(s, mca)
							s.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							s.Close()
						}
					}
				}
			}()
		}
	}()
	u, err := fetchUniFi("127.0.0.9", "ui", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if u.LANSpeed != 100 || u.RetryPct != 25 || u.Radios[0].Util != 71 || u.Radios[0].Channel != 6 || u.Radios[1].Util != 12 || u.Clients[0].Signal != -81 {
		t.Fatalf("%+v", u)
	}
	if b, _ := json.Marshal(u); strings.Contains(string(b), "TOPSECRET") {
		t.Fatal("secret kept")
	}
	if _, err := fetchUniFi("127.0.0.9", "ui", "bad"); err == nil || !strings.Contains(err.Error(), "device (SSH) login") {
		t.Fatal(err)
	}
}

func feed(a *App, start time.Time, n int, res []float32, l Link) time.Time {
	for i := 0; i < n; i++ {
		a.record(start, res, l, false)
		start = start.Add(tickEvery)
	}
	return start
}

func TestOutagesAndReport(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.net = NetInfo{Gateway: "192.168.178.1", OnWifi: true}
	up := Link{Present: true, Connected: true, SSID: "H", BSSID: "b4:fc:7d:00:00:20", Signal: -60}
	far := up
	far.BSSID = "f4:92:bf:00:00:11"
	ok, noNet, dead := []float32{3, 14, 14}, []float32{3, -1, -1}, []float32{-1, -1, -1}
	x := time.Now().Add(-time.Hour)
	x = feed(a, x, 10, ok, up)
	x = feed(a, x, 10, noNet, up)
	x = feed(a, x, 10, ok, up)
	x = feed(a, x, 10, dead, up)
	x = feed(a, x, 10, ok, up)
	x = feed(a, x, 10, dead, Link{Present: true})
	x = feed(a, x, 10, ok, far)
	x = feed(a, x, 2, dead, far) // two lost pings are not an outage
	x = feed(a, x, 10, ok, far)
	x = feed(a, x.Add(5*time.Minute), 5, ok, far) // laptop slept
	n := map[string]int{}
	for _, e := range a.d.Events {
		n[e.Kind]++
		if e.End == 0 {
			t.Errorf("event left open: %+v", e)
		}
	}
	if n["internet"] != 1 || n["router"] != 1 || n["wifi"] != 1 || n["gap"] != 1 || n["joined"] != 1 {
		t.Fatalf("%v %+v", n, a.d.Events)
	}
	if e := a.d.Events[0]; e.Kind != "internet" || e.End-e.Start != 20000 {
		t.Fatalf("length %+v", e)
	}
	a.d.Fritz = []*FritzInfo{{Model: "FRITZ!Box 7590", UptimeSec: 7200, Log: []string{"31.12.26 10:00:01 DSL antwortet nicht. IP 84.12.13.14, 2001:db8:12:34::1, 2001:db8:1:2:3:4:5:6, MAC 02:11:22:33:44:55, tel +4930123456789, a@b.de, 192.168.178.1"}}}
	a.d.UniFi, _ = parseMCA([]byte(mca), "192.168.178.20")
	r := a.report()
	for _, bad := range []string{"84.12.13.14", "2001:db8", "02:11:22:33:44:55", "4930123456789", "a@b.de"} {
		if strings.Contains(r, bad) {
			t.Error("report leaks", bad)
		}
	}
	for _, want := range []string{"10:00:01 DSL", "192.168.178.1", "only 100 Mbit/s", "log shows internet drops", "02:11:22:..:..:55"} {
		if !strings.Contains(r, want) {
			t.Error("report lacks", want)
		}
	}
}

func TestRadioFindings(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.d.Settings.SSIDs = []string{"H"}
	f24 := demoAP("H", "b4:fc:7d:00:00:21", -60, 2437, 20, "WPA2", "off", -1)
	f5 := demoAP("H", "b4:fc:7d:00:00:20", -45, 5180, 80, "WPA3", "required", -1)
	f24.Own, f5.Own, f24.Signal, f5.Signal = true, true, -62, -45
	a.d.Seen = map[string]AP{f24.BSSID: f24, f5.BSSID: f5}
	a.trackRadios([]AP{f24, f5})
	a.trackRadios([]AP{f5})
	a.trackRadios([]AP{f5})
	a.d.DHCP = &DHCPResult{OK: true, Servers: []string{"192.168.178.1", "192.168.2.1"}}
	a.d.WifiLog = []string{"wlan0: authentication with b4:fc:7d:00:00:20 timed out"}
	all := ""
	for _, x := range a.diagnose() {
		all += x.Title + "\n"
	}
	for _, w := range []string{"keeps vanishing", "suspiciously weak", "incompatible security", "More than one device", "refused"} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in\n%s", w, all)
		}
	}
}

func TestSaveLoadAndGuard(t *testing.T) {
	dir := t.TempDir()
	a := newApp(demoPlat{}, dir)
	feed(a, time.Now(), 5, []float32{1, 2, 3}, Link{})
	a.d.Survey = []SurveyPoint{{Room: "Küche", Floor: "EG"}}
	if err := a.save(); err != nil {
		t.Fatal(err)
	}
	b := newApp(demoPlat{}, dir)
	if len(b.d.Ticks) != 5 || b.d.Survey[0].Room != "Küche" {
		t.Fatal("not restored")
	}
	os.WriteFile(dir+"/session.json", []byte("{broken"), 0o600)
	if newApp(demoPlat{}, dir).d.Devices == nil {
		t.Fatal("broken file not survived")
	}
	h := a.handler("127.0.0.1:8377")
	do := func(m, host, origin, hdr string) int {
		r := httptest.NewRequest(m, "http://"+host+"/api/state", nil)
		if m == "POST" {
			r = httptest.NewRequest(m, "http://"+host+"/api/settings", strings.NewReader("{}"))
		}
		r.Header.Set("Origin", origin)
		if hdr != "" {
			r.Header.Set("X-WiFi-Doctor", hdr)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	me := "http://127.0.0.1:8377"
	if c := do("GET", "127.0.0.1:8377", me, ""); c != 200 {
		t.Fatal(c)
	}
	if c := do("POST", "127.0.0.1:8377", me, "1"); c != 200 {
		t.Fatal(c)
	}
	for _, c := range []int{do("GET", "evil.example", "", ""), do("GET", "127.0.0.1:8377", "http://evil.example", ""), do("POST", "127.0.0.1:8377", me, "")} {
		if c != 403 {
			t.Fatal("guard let a foreign request in", c)
		}
	}
}

func TestSpeedTransfer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			io.Copy(io.Discard, r.Body)
			return
		}
		io.Copy(w, io.LimitReader(zeros{}, 25e6))
	}))
	defer s.Close()
	u, d := speedURL, speedTime
	defer func() { speedURL, speedTime = u, d }()
	speedURL, speedTime = s.URL, 500*time.Millisecond
	for _, up := range []bool{false, true} {
		if v, err := transfer(up); err != nil || v < 10 {
			t.Fatal(up, v, err)
		}
	}
	if m := mask("deauthenticated from f4:92:bf:00:00:11 at 10:00:01"); m != "deauthenticated from f4:92:bf:..:..:11 at 10:00:01" {
		t.Fatal(m)
	}
}

// Lines from a healthy laptop: a normal start, a service restart and a reboot. None of them is a fault.
func TestHealthyHomeRaisesNoAlarm(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.net = NetInfo{IP: "192.168.178.57", Gateway: "192.168.178.1", OnWifi: true, DNS: []string{"192.168.178.1", "fd00:1::5054:36ff:fe00:1", "2001:db8:827:900:5054:36ff:fe00:1"}}
	a.d.Settings.SSIDs = []string{"Home"}
	a.d.WifiLog = []string{
		"2026-01-01T10:00:00+0100 pc NetworkManager[1]: <info>  [1700000000.3246] dhcp4 (wlan0): activation: beginning transaction (timeout in 45 seconds)",
		"2026-01-01T10:00:00+0100 pc NetworkManager[1]: <info>  [1700000000.3246] device (p2p-dev-wlan0): supplicant management interface state: associated -> completed",
		"2026-01-01T10:10:00+0100 pc kernel: wlan0: deauthenticating from b4:fc:7d:00:00:20 by local choice (Reason: 3=DEAUTH_LEAVING)",
		"2026-01-01T10:10:00+0100 pc wpa_supplicant[2]: wlan0: CTRL-EVENT-DISCONNECTED bssid=b4:fc:7d:00:00:20 reason=3 locally_generated=1",
	}
	f5, f24 := demoAP("Home", "b4:fc:7d:00:00:20", 0, 5260, 80, "WPA2+WPA3", "optional", -1), demoAP("Home", "b4:fc:7d:00:00:21", 0, 2437, 20, "WPA2", "off", -1)
	f5.Signal, f24.Signal, f5.Own, f24.Own = -59, -49, true, true
	nb := func(ch, sig int) AP {
		return AP{SSID: "x", BSSID: "02:00:00:00:00:01", Band: "2.4 GHz", Channel: ch, Signal: sig}
	}
	a.d.APs = []AP{f5, f24, nb(1, -80), nb(3, -55), nb(3, -58), nb(6, -75)}
	a.d.Seen = map[string]AP{f5.BSSID: f5, f24.BSSID: f24}
	a.d.Devices["192.168.178.1"] = &Device{IP: "192.168.178.1", MAC: "b4:fc:7d:00:00:01", Vendor: "FRITZ!", Name: "fritz.box"}
	a.d.Devices["192.168.178.201"] = &Device{IP: "192.168.178.201", MAC: "b4:fc:7d:00:00:01", Vendor: "FRITZ!"}
	a.d.Devices["192.168.178.22"] = &Device{IP: "192.168.178.22", MAC: "02:aa:bb:cc:11:22", Name: "Plug-02aabbcc1122"}
	a.watch("192.168.178.201", "vpn", "device")
	feed(a, time.Now().Add(-time.Minute), 10, []float32{3, 14, 14, -1}, Link{Present: true, Connected: true, SSID: "Home", BSSID: f5.BSSID, Signal: -59})
	if len(a.d.Events) != 0 {
		t.Errorf("events: %+v", a.d.Events)
	}
	overlap := false
	for _, f := range a.diagnose() {
		if f.Level == "critical" {
			t.Errorf("false alarm: %+v", f)
		}
		if strings.Contains(f.Title, "logged off") || strings.Contains(f.Title, "no address") {
			t.Errorf("false alarm: %+v", f)
		}
		overlap = overlap || strings.Contains(f.Title, "overlap") && strings.Contains(f.Evidence, "channel 3 at -55") && strings.Contains(f.Fix, "Channel 11 ")
	}
	if !overlap {
		t.Error("overlapping neighbours not reported")
	}
	r := a.report()
	for _, bad := range []string{"2001:db8", "fd00:1", "fe00:1", "02aabbcc1122", "p2p-dev", "[number]"} {
		if strings.Contains(r, bad) {
			t.Error("report contains", bad)
		}
	}
	for _, want := range []string{"[public IPv6]", "[local IPv6]", "NOT READ: nobody has logged in", "answered by the router itself", "NOT DONE: router log", "less than an hour"} {
		if !strings.Contains(r, want) {
			t.Error("report lacks", want)
		}
	}
	a.d.FritzFail = map[string]Failure{"192.168.178.1": {1, "rejected"}}
	if r = a.report(); !strings.Contains(r, "READ FAILED for 192.168.178.1") || strings.Contains(r, "NOT READ") {
		t.Error("failed login not explained")
	}
	a.d.WifiLog = []string{"pc NetworkManager[1]: <info> dhcp4 (wlan0): state changed unknown -> timeout", "pc kernel: wlan0: deauthenticated from b4:fc:7d:00:00:20 (Reason: 6=CLASS2)"}
	n := 0
	for _, f := range a.diagnose() {
		if strings.Contains(f.Title, "no address") || strings.Contains(f.Title, "logged off") {
			n++
		}
	}
	if n != 2 {
		t.Error("real faults must still be reported, got", n)
	}
}

func TestSecurityGap(t *testing.T) {
	r := func(b, s string) AP { return AP{BSSID: b, Security: s} }
	x, y, z := "b4:fc:7d:00:00:20", "b4:fc:7d:00:00:21", "f4:92:bf:00:00:11"
	for want, l := range map[string][]AP{"": {r(x, "WPA2"), r(z, "WPA2")}, "info": {r(x, "WPA2+WPA3"), r(y, "WPA2")}, "warning": {r(x, "WPA2+WPA3"), r(y, "WPA2"), r(z, "WPA2")}, "critical": {r(x, "WPA2"), r(z, "WPA3")}} {
		if g := securityGap(l); g != want {
			t.Errorf("want %q got %q", want, g)
		}
	}
}

func TestJoins(t *testing.T) {
	at := func(s string) string { return "2026-01-01T10:" + s + "+0100 pc " }
	const x = "b4:fc:7d:00:00:20"
	good := []string{
		at("00:00.000000") + "wpa_supplicant[2]: wlan0: SME: Trying to authenticate with " + x + " (SSID='Home' freq=5260 MHz)",
		at("00:00.010000") + "kernel: wlan0: authenticate with " + x + " (local address=02:00:00:00:00:09)",
		at("00:00.030000") + "kernel: wlan0: authenticated",
		at("00:00.040000") + "kernel: wlan0: associate with " + x + " (try 1/3)",
		at("00:00.060000") + "kernel: wlan0: associated",
		at("00:00.150000") + "wpa_supplicant[2]: wlan0: CTRL-EVENT-CONNECTED - Connection to " + x + " completed [id=0 id_str=]",
		at("00:00.200000") + "NetworkManager[1]: <info>  [17.1] dhcp4 (wlan0): activation: beginning transaction (timeout in 45 seconds)",
		at("00:00.400000") + "NetworkManager[1]: <info>  [17.2] dhcp4 (wlan0): state changed new lease, address=192.168.178.57",
		at("05:00.000000") + "kernel: wlan0: deauthenticating from " + x + " by local choice (Reason: 3=DEAUTH_LEAVING)",
		at("05:00.010000") + "wpa_supplicant[2]: wlan0: CTRL-EVENT-DISCONNECTED bssid=" + x + " reason=3 locally_generated=1",
		at("05:04.000000") + "NetworkManager[9]: <info>  [17.3] device (wlan0): supplicant interface state: disconnected -> authenticating",
	}
	bad := []string{
		at("10:00.000000") + "wpa_supplicant[2]: wlan0: SME: Trying to authenticate with " + x + " (SSID='Home' freq=5260 MHz)",
		at("10:00.030000") + "kernel: wlan0: authenticated",
		at("10:00.060000") + "kernel: wlan0: associated",
		at("10:04.000000") + "wpa_supplicant[2]: wlan0: WPA: 4-Way Handshake failed - pre-shared key may be incorrect",
		at("10:04.100000") + "kernel: wlan0: deauthenticated from " + x + " (Reason: 15=4WAY_HANDSHAKE_TIMEOUT)",
		at("20:00.000000") + "wpa_supplicant[2]: wlan0: SME: Trying to authenticate with 02:11:11:11:11:11 (SSID='OfficeSecret' freq=2412 MHz)",
		at("20:01.000000") + "kernel: wlan0: authentication with 02:11:11:11:11:11 timed out",
		at("30:00.000000") + "kernel: PM: suspend entry (s2idle)",
	}
	own := func(s string) bool { return s == "Home" }
	j, m := parseJoins(append(append([]string{}, good...), bad...), own)
	if len(j) != 3 || len(m) != 2 {
		t.Fatalf("%+v %+v", j, m)
	}
	if g := j[0]; g.Result != "ok" || g.Auth != 30 || g.Assoc != 60 || g.Keys != 150 || g.DHCP != 400 || g.Freq != 5260 || !strings.Contains(g.EndWhy, "by itself (reason 3=DEAUTH_LEAVING)") {
		t.Errorf("%+v", g)
	}
	if b := j[1]; b.Result != "failed at the password handshake" || !strings.Contains(b.EndWhy, "thrown off by the box (reason 15") {
		t.Errorf("%+v", b)
	}
	if b := j[2]; b.Result != "failed at authentication" || b.Own {
		t.Errorf("%+v", b)
	}
	a := newApp(demoPlat{}, "")
	a.d.Settings.SSIDs = []string{"Home"}
	a.d.WifiLog = good
	if r := a.report(); !strings.Contains(r, "raw log lines are left out") || strings.Contains(r, "```") {
		t.Error("a good join needs no raw lines")
	}
	a.d.WifiLog = append(append([]string{}, good...), bad...)
	r := a.report()
	if strings.Contains(r, "OfficeSecret") || strings.Contains(r, "02:11:11:11") || !strings.Contains(r, "4-Way Handshake failed") || strings.Contains(r, "try 1/3") {
		t.Error(r)
	}
	// second-resolution log of older systems
	if j, _ := parseJoins([]string{"2026-01-01T10:00:00+0100 pc kernel: wlan0: authenticate with " + x, "2026-01-01T10:00:01+0100 pc kernel: wlan0: authenticated"}, own); len(j) != 1 || j[0].Auth != 1000 {
		t.Errorf("%+v", j)
	}
}

func TestSpikesAndClients(t *testing.T) {
	a := newApp(demoPlat{}, "")
	a.net = NetInfo{Gateway: "192.168.178.1", OnWifi: true}
	l := Link{Present: true, Connected: true, SSID: "H", BSSID: "b4:fc:7d:00:00:20", Signal: -60, Band: "5 GHz", Channel: 52}
	now := time.Now()
	now = feed(a, now, 3, []float32{3, 14, 14}, l)
	now = feed(a, now, 1, []float32{116, 120, 120}, l)
	a.scanning.Store(now.UnixMilli())
	feed(a, now, 1, []float32{80, 90, 90}, l)
	if s := a.d.Spikes; len(s) != 2 || s[0].Scan || !s[1].Scan || s[0].Signal != -60 {
		t.Fatalf("%+v", s)
	}
	a.d.Fritz = []*FritzInfo{{Model: "FRITZ!Box 7590", IP: "192.168.178.1", Clients: []WifiClient{{MAC: "02:00:00:00:00:07", Band: "5 GHz", Signal: 71, Mbit: 520}}}}
	a.d.Devices["192.168.178.30"] = &Device{IP: "192.168.178.30", MAC: "02:00:00:00:00:07", Name: "tv"}
	r := a.report()
	for _, w := range []string{"116 ms, 5 GHz ch 52", "own Wi-Fi scans: 1 (harmless)", "FRITZ!Box 7590 5 GHz, signal 71 %, 520 Mbit/s", "Done: router log"} {
		if !strings.Contains(r, w) {
			t.Error("report lacks", w)
		}
	}
	if fritzBand("2400", "6") != "2.4 GHz" || fritzBand("", "52") != "5 GHz" {
		t.Error("band")
	}
}
