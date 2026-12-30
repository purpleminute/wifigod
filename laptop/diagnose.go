package main

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Finding struct {
	Level    string `json:"level"` // critical, warning, info, good
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
	Fix      string `json:"fix"`
	Sure     string `json:"sure"` // measured, likely, hint
	Else     string `json:"else"` // what could also explain it
}

type Stat struct {
	Name    string  `json:"name"`
	IP      string  `json:"ip"`
	Kind    string  `json:"kind"`
	Sent    int     `json:"sent"`
	LossPct float64 `json:"lossPct"`
	Avg     float64 `json:"avg"`
	P95     float64 `json:"p95"`
	Max     float64 `json:"max"`
}

func statOf(t *Target, from int) Stat {
	s := Stat{Name: t.Name, IP: t.IP, Kind: t.Kind}
	var ok []float64
	var sum float64
	lost := 0
	for _, v := range t.Series[from:] {
		if v == pingLost {
			lost++
		} else if v >= 0 {
			ok = append(ok, float64(v))
			sum += float64(v)
		}
	}
	s.Sent = lost + len(ok)
	if s.Sent > 0 {
		s.LossPct = 100 * float64(lost) / float64(s.Sent)
	}
	if len(ok) > 0 {
		sort.Float64s(ok)
		s.Avg, s.P95, s.Max = sum/float64(len(ok)), ok[int(0.95*float64(len(ok)-1))], ok[len(ok)-1]
	}
	return s
}

func dur(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()+0.5))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

func (a *App) outages(kind string) (n int, total int64) {
	now := lastOr(a.d.Ticks, time.Now().UnixMilli())
	for _, e := range a.d.Events {
		if e.Kind == kind {
			end := e.End
			if end == 0 {
				end = now
			}
			n++
			total += end - e.Start
		}
	}
	return
}

func plural(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return fmt.Sprintf("%d %ss", n, s)
}

func (a *App) ownAPs() []AP {
	var out []AP
	for _, ap := range a.d.Seen {
		if a.isOwn(ap.SSID) {
			out = append(out, ap)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BSSID < out[j].BSSID })
	return out
}

func apName(p AP) string {
	v := p.Vendor
	if v == "" {
		v = "Unknown brand"
	}
	return fmt.Sprintf("%s %s ch %d (%s)", v, p.Band, p.Channel, shortMAC(p.BSSID))
}

var (
	sysReject = regexp.MustCompile(`(?i)ASSOC-REJECT|AUTH-REJECT|SSID-TEMP-DISABLED|4-way handshake failed|authentication with \S+ timed out|association with \S+ timed out|denied (authentication|association)|no-secrets|event (8002|11006) `)
	// "deauthenticating from ... by local choice" is the laptop leaving by itself, for example at a restart.
	sysKick = regexp.MustCompile(`(?i)(deauthenticated|disassociated) from|connection to \S+ lost`)
	// Every normal start says "beginning transaction (timeout in 45 seconds)", so the word alone means nothing.
	sysDHCP = regexp.MustCompile(`(?i)dhcp4.*(request timed out|-> (timeout|fail))|ip-config-unavailable`)

	logRadar = regexp.MustCompile(`(?i)radar|dfs`)
	logDSL   = regexp.MustCompile(`(?i)dsl.*(unterbroch|getrennt|synchronisierung beginnt|antwortet nicht|interrupt|disconnect|no response|not respond|synchronization (starts|begins))|pppoe-fehler|pppoe error|zeitüberschreitung bei der ppp|ppp.*(timeout|timed out)|anmeldung beim internetanbieter.*fehlgeschlagen|(internetverbindung|internet connection).*(getrennt|unterbroch|clear|disconnect|interrupt)`)
	logWifi  = regexp.MustCompile(`(?i)(wlan|wi-?fi|wireless).*(gescheitert|fehlgeschlagen|failed|autoris|authoris|authoriz|schlüssel|kennwort|password|key|nicht möglich)`)
	logReset = regexp.MustCompile(`(?i)(neu gestartet|neustart|stromausfall|restarted|rebooted|power failure)`)
)

func countLog(l []string, re *regexp.Regexp) (n int, last string) {
	for _, s := range l {
		if re.MatchString(s) {
			if n == 0 {
				last = s
			}
			n++
		}
	}
	return
}

// diagnose turns the measurements into findings, worst first. Caller holds the lock.
func (a *App) diagnose() []Finding {
	var out []Finding
	add := func(level, title, ev, fix string) {
		sure, other := certainty(title)
		out = append(out, Finding{level, title, ev, fix, sure, other})
	}
	d := &a.d

	if a.linkErr != "" {
		add("warning", "The app cannot read the Wi-Fi signal", a.linkErr, "Fix this first, otherwise the Wi-Fi part of the analysis is missing.")
	}
	if a.pingErr != "" {
		add("warning", "The app cannot measure outages", a.pingErr, "Fix this first, otherwise no outage can be recorded.")
	}

	// --- outages seen by this laptop
	if n, t := a.outages("wifi"); n > 0 {
		add("critical", "The Wi-Fi connection itself drops", fmt.Sprintf("The laptop was thrown off the Wi-Fi %s, %s in total.", plural(n, "time"), dur(t)),
			"Look at the last signal in the event list. Below -75 dBm the spot is simply too far away. With a good signal, the access point or its settings are at fault: check the Wi-Fi findings below.")
	}
	var wifiN, cableN int
	for _, e := range d.Events {
		if e.Kind == "router" {
			if strings.Contains(e.Text, "cable") {
				cableN++
			} else {
				wifiN++
			}
		}
	}
	if wifiN > 0 {
		add("critical", "Wi-Fi looks connected but nothing gets through", fmt.Sprintf("%s where the laptop showed a Wi-Fi connection but the router did not answer.", plural(wifiN, "outage")),
			"Repeat the test with the laptop on a LAN cable at the FRITZ!Box. If the cable is clean, the fault is in the radio link or in the cable or switch between the access point and the router.")
	}
	if cableN > 0 {
		add("critical", "The router drops out even over the cable", fmt.Sprintf("%s while the laptop was on a LAN cable.", plural(cableN, "outage")),
			"This is not a Wi-Fi fault. Plug the laptop straight into the FRITZ!Box with another cable, without the switch. If it stops, the switch or a cable is bad. If it continues, the FRITZ!Box is.")
	}
	if n, t := a.outages("internet"); n > 0 {
		add("critical", "The internet line drops while the home network is fine", fmt.Sprintf("%s, %s in total. The router answered the whole time.", plural(n, "outage"), dur(t)),
			"Wi-Fi changes will not fix this. Compare the times with the FRITZ!Box event log. On fibre, look at the lights of the ONT during a drop and swap the patch cable between the ONT and the WAN port. On DSL, swap the DSL cable and check the line values. Then report the times to the provider.")
	}
	if n, _ := a.outages("reconnect"); n > 0 {
		add("warning", "The router had to reconnect to the internet", plural(n, "reconnect")+" noticed while the app was running.", "One a night can be normal. Several a day points to the line or the provider.")
	}
	if d.DNSRuns >= 20 && float64(d.DNSFails)/float64(d.DNSRuns) > 0.03 {
		fix := "Set other DNS servers in the FRITZ!Box: Internet > Account Information > DNS Server (Internet > Zugangsdaten > DNS-Server), for example 1.1.1.1 and 8.8.8.8."
		if d.PubFails*2 > d.DNSFails {
			fix = "A second, public name server failed at the same moments, so this is a side effect of the connection dropping. Fix the outages first."
		}
		add("warning", "Looking up website names fails too often", fmt.Sprintf("%d of %d lookups failed.", d.DNSFails, d.DNSRuns), fix)
	}
	if d.DHCP != nil && len(d.DHCP.Servers) > 1 {
		add("critical", "More than one device hands out addresses", "DHCP answers came from "+strings.Join(d.DHCP.Servers, " and ")+".",
			"This alone explains \"the Wi-Fi shows up but does not work\". Only the FRITZ!Box should hand out addresses. Open the other address in a browser and turn off its DHCP server, or put that device in access point / IP client mode. An old router that is still plugged in is a typical culprit.")
	}
	if n, _ := a.outages("ipconflict"); n > 0 {
		add("critical", "Two devices use the same address", "See the event list for the address.", "Find the device with a manually set address and change it to automatic (DHCP), or give it a fixed address in the FRITZ!Box device list.")
	}
	if a.mcastPeak > 400 {
		add("critical", "The network is flooded with broadcast traffic", fmt.Sprintf("Up to %d broadcast packets per second reached this laptop. A normal home network has a few dozen at most.", a.mcastPeak),
			"This looks like a cable loop. Check that no two cables run between the same two switches or router, and that the FRITZ!Repeater is not joined by cable and by Wi-Fi at the same time. Unplug cables from the switch one by one and watch the ping chart recover.")
	}

	if n, l := countLog(d.WifiLog, sysReject); n > 0 {
		add("critical", "Joining the Wi-Fi was refused", fmt.Sprintf("%s on this laptop. For example: %s", plural2(n), l),
			"The access point answered but turned the laptop away, or stopped answering while the laptop was joining. Usual reasons: the password or security mode is not identical on every box, or the access point is overloaded or stuck. Note which radio is named, and turn that box's Wi-Fi off as a test.")
	}
	if n, l := countLog(d.WifiLog, sysKick); n > 0 {
		add("warning", "The laptop was logged off from an access point", fmt.Sprintf("%s. For example: %s", plural2(n), l), "The reason in the line helps to find the cause.")
	}
	if n, l := countLog(d.WifiLog, sysDHCP); n > 0 {
		add("critical", "The laptop joined the network but got no address", fmt.Sprintf("%s. For example: %s", plural2(n), l), "The way from the access point to the FRITZ!Box is broken at that moment, or two devices hand out addresses. Check the cable and switch in between.")
	}
	if a.net.LinkMbit > 0 && a.net.LinkMbit < 1000 {
		add("info", fmt.Sprintf("This LAN connection runs at only %d Mbit/s", a.net.LinkMbit), "Read from the laptop's LAN port.", "Cat5 with all 8 wires connected often manages 1000 over the distances in a house. 100 can mean that only 4 wires are connected, that a plug is damaged, or that the LAN port is set to power saving in the FRITZ!Box: Home Network > Network > Network Settings > LAN settings (Heimnetz > Netzwerk > Netzwerkeinstellungen > LAN-Einstellungen).")
	}

	// --- radio setup of the own access points
	own := a.ownAPs()
	if n, _ := a.outages("radiogone"); n > 0 {
		add("critical", "A radio of your own boxes keeps vanishing", plural(n, "time")+" one band disappeared while the other band of the same box stayed strong. See the event list for which one.",
			"If it is the 2.4 GHz band of the FRITZ!Box, suspect a failing radio: this is a known weakness of the FRITZ!Box 7590. Check that no Wi-Fi schedule or automatic channel change explains it. If not, turn off 2.4 GHz on that box and let the Ubiquiti carry it, or replace the box.")
	}
	for _, p := range own {
		if p.Band != "2.4 GHz" {
			continue
		}
		for _, q := range own {
			if q.Band == "5 GHz" && sameBox(p.BSSID, q.BSSID) && q.Signal >= -65 && p.Signal <= q.Signal-12 {
				add("warning", "2.4 GHz is suspiciously weak on one box", fmt.Sprintf("%s reached %d dBm at best, its 5 GHz radio %d dBm. Normally 2.4 GHz is the stronger one.", apName(p), p.Signal, q.Signal),
					"Measure again two metres from the box. If 2.4 GHz stays much weaker there and its transmit power is not turned down, that radio is probably failing, which is a known weakness of the FRITZ!Box 7590. Turn 2.4 GHz off on that box and let the Ubiquiti carry it, or replace the box.")
				break
			}
		}
	}
	bySSID := map[string][]AP{}
	for _, p := range own {
		bySSID[p.SSID] = append(bySSID[p.SSID], p)
	}
	var ssids []string
	for s := range bySSID {
		ssids = append(ssids, s)
	}
	sort.Strings(ssids)
	for _, s := range ssids {
		sec, pmf := map[string][]string{}, map[string]bool{}
		for _, p := range bySSID[s] {
			sec[p.Security] = append(sec[p.Security], apName(p))
			if p.PMF != "" {
				pmf[p.PMF] = true
			}
		}
		if level := securityGap(bySSID[s]); level != "" {
			var ev []string
			for k, v := range sec {
				ev = append(ev, k+": "+strings.Join(v, ", "))
			}
			sort.Strings(ev)
			switch level {
			case "critical":
				add(level, "The access points use incompatible security for \""+s+"\"", strings.Join(ev, ". ")+".",
					"A device that joined one of them can be turned away by the other. Set the same mode everywhere. WPA2 (CCMP) on all of them is the safest choice while troubleshooting. FRITZ!Box: Wi-Fi > Security (WLAN > Sicherheit). Ubiquiti: Wi-Fi network settings > Security protocol.")
			case "warning":
				add(level, "The boxes do not use the same security for \""+s+"\"", strings.Join(ev, ". ")+".",
					"WPA2 works on all of them, so most devices cope. Some hang when they move from a WPA3 box to a WPA2 box. Set the same mode on every box to rule that out.")
			default:
				add(level, "The two bands of one box differ in security for \""+s+"\"", strings.Join(ev, ". ")+".",
					"Usually harmless, because WPA2 works on both. FRITZ!OS does this on purpose if the option for older devices is on under WLAN > Sicherheit. Worth a try only if single devices hang when they change band.")
			}
		} else if len(pmf) > 1 {
			lv := "info"
			if pmf["required"] {
				lv = "warning"
			}
			add(lv, "The radios protect \""+s+"\" differently", "Protected management frames (PMF) differ between them.", "Set PMF the same on all of them, \"optional\" at most.")
		}
		var strict []string
		for _, p := range bySSID[s] {
			if p.Security == "WPA3" || p.PMF == "required" {
				strict = append(strict, apName(p))
			}
		}
		if len(strict) > 0 {
			add("warning", "Some devices may see \""+s+"\" but be unable to join", "WPA3 only, or protected management frames required, on "+strings.Join(strict, ", ")+". Older phones, printers and smart home devices cannot do that.", "Switch to WPA2, or to the mixed WPA2 + WPA3 mode once everything is stable.")
		}
		for k, v := range sec {
			if strings.HasPrefix(k, "WPA (") || k == "WPA+WPA2" || strings.HasPrefix(k, "WEP") {
				add("warning", "Outdated security on \""+s+"\"", k+" on "+strings.Join(v, ", ")+".", "Set WPA2 (CCMP). The old modes are unsafe, slow the network down and make some new devices refuse to join.")
			}
		}
	}
	if len(ssids) > 1 {
		add("info", "Your access points use different names", strings.Join(ssids, ", ")+".", "With separate names for 2.4 and 5 GHz, a device stays on the name it knows, even when the signal gets too weak. Test each name by itself, and compare which one fails. For daily use, one name and one password for everything except the guests works best.")
	}
	vend := map[string]bool{}
	for _, p := range own {
		vend[p.Vendor] = true
	}
	if vend["FRITZ!"] && vend["Ubiquiti"] {
		add("info", "Two separate Wi-Fi systems run side by side", "FRITZ! and Ubiquiti radios both send your network. They do not coordinate, so a device decides alone when to switch, and often clings to the far one.",
			"The clean solution is one system only. As a test, turn off the Wi-Fi of the FRITZ!Box where the Ubiquiti covers the area, and see if the drops stop.")
	}
	var clash []string
	for i, p := range own {
		for _, q := range own[i+1:] {
			if p.Band != q.Band || sameBox(p.BSSID, q.BSSID) || p.Signal < -80 || q.Signal < -80 {
				continue
			}
			gap := p.Channel - q.Channel
			if gap < 0 {
				gap = -gap
			}
			if p.Band == "2.4 GHz" && gap < 4 || p.Band != "2.4 GHz" && gap == 0 {
				clash = append(clash, apName(p)+" and "+apName(q))
			}
		}
	}
	if len(clash) > 0 {
		more := ""
		if len(clash) > 4 {
			more = fmt.Sprintf(" and %d more pairs", len(clash)-4)
			clash = clash[:4]
		}
		add("warning", "Your own access points get in each other's way", "Same or overlapping channel: "+strings.Join(clash, "; ")+more+".",
			"Set fixed channels: on 2.4 GHz use 1, 6 and 11, one per access point. On 5 GHz give the most important one channel 36 and put the others on 100 or higher. A FRITZ!Repeater linked by Wi-Fi has to share the channel of the FRITZ!Box, which is one more reason to connect it by cable.")
	}
	for _, p := range own {
		if p.Band == "2.4 GHz" && p.Width > 20 {
			add("warning", "2.4 GHz runs too wide", apName(p)+" uses 40 MHz.", "Set 20 MHz on 2.4 GHz. 40 MHz takes up most of the band and collides with every neighbour.")
			break
		}
	}
	for _, p := range own {
		if p.Band == "5 GHz" && p.Channel >= 52 && p.Channel <= 144 {
			add("info", "A radio uses a channel that must make way for radar", apName(p)+". When it detects radar it has to switch channel at once, and the network vanishes for a moment, on some channels for up to 10 minutes.",
				"If the network disappears completely now and then, set 5 GHz to channel 36 as a test.")
			break
		}
	}
	told := map[string]bool{}
	for _, p := range own {
		// The guest network is a second name on the same radio.
		k := fmt.Sprint(p.Channel, p.BSSID[min(3, len(p.BSSID)):max(3, len(p.BSSID)-3)])
		if ev, best := neighbourOverlap(p, d.APs); ev != "" && !told[k] {
			told[k] = true
			fix := "No other channel of 1, 6 and 11 is clearly better here. Move devices to 5 GHz."
			if best > 0 {
				fix = fmt.Sprintf("Channel %d is much quieter in the last scan. Set it as a fixed channel with 20 MHz.", best)
			}
			add("warning", "Strong networks overlap your 2.4 GHz channel", fmt.Sprintf("%s is overlapped by %s.", apName(p), ev), fix+" The other networks can also be your own gadgets, such as a printer or a camera with its own Wi-Fi: look at the names under \"Networks nearby\".")
		}
	}
	strong := map[int]int{}
	for _, p := range d.APs {
		if !p.Own && p.Band == "2.4 GHz" && p.Signal > -80 {
			strong[p.Channel]++
		}
	}
	tot := 0
	for _, n := range strong {
		tot += n
	}
	if tot >= 8 {
		add("info", "2.4 GHz is crowded here", fmt.Sprintf("%d neighbouring networks are clearly audible.", tot), "Move everything that can use it to 5 GHz.")
	}
	for _, p := range own {
		if p.Util >= 60 {
			add("warning", "A radio channel is overloaded", fmt.Sprintf("%s reported its channel as %d%% busy.", apName(p), p.Util), "Move it to a less used channel, and fewer or no devices on 2.4 GHz.")
			break
		}
	}

	// --- connection of this laptop
	if a.link.Connected && a.link.Signal < 0 {
		for _, p := range d.APs {
			if p.Own && p.SSID == a.link.SSID && !sameBox(p.BSSID, a.link.BSSID) && p.Signal >= a.link.Signal+12 && p.Signal > -72 {
				add("warning", "The laptop clings to a far access point", fmt.Sprintf("It is on %s at %d dBm, while %s reaches %d dBm here.", a.apLabel(a.link.BSSID), a.link.Signal, apName(p), p.Signal),
					"Phones do the same. Lower the transmit power so the coverage overlaps less, and use the same name, password and security everywhere.")
				break
			}
		}
	}
	if n, _ := a.outages("roam"); n >= 6 && len(d.Ticks) > 0 {
		h := float64(len(d.Ticks)) * tickEvery.Hours()
		if float64(n)/h > 6 {
			add("warning", "The laptop keeps hopping between access points", fmt.Sprintf("%d switches in %.1f hours of measuring.", n, h), "If you were walking around, ignore this. Otherwise two access points are equally strong at this spot: reduce the power of one.")
		}
	}

	if n, _ := a.outages("network"); n > 0 {
		add("info", "The laptop changed between network names", plural(n, "time")+". Short gaps during these changes are not counted as drops.", "Fine if you did it by hand. If not, the laptop lost the first network: look at that moment in the join table of the report.")
	}

	// --- survey
	var weak, none, slow []string
	for _, p := range d.Survey {
		label := p.Room
		if label == "" {
			label = "point without a name"
		}
		label += " (" + p.Floor + ")"
		if p.OnCable {
			if p.LinkMbit > 0 && p.LinkMbit < 1000 {
				slow = append(slow, fmt.Sprintf("%s %d Mbit/s", label, p.LinkMbit))
			}
			continue
		}
		if !p.Connected {
			none = append(none, label)
		} else if p.Signal <= -72 {
			weak = append(weak, fmt.Sprintf("%s %d dBm", label, p.Signal))
		}
	}
	if len(slow) > 0 {
		add("info", "Slow LAN sockets", strings.Join(slow, ", ")+".", "Test with a second cable first. For 1000 Mbit/s all 8 wires of the socket have to be connected.")
	}
	if len(none) > 0 {
		add("critical", "No connection in some rooms", strings.Join(none, ", ")+".", "These rooms need an access point nearer to them, connected by cable.")
	}
	if len(weak) > 0 {
		add("warning", "Weak Wi-Fi in some rooms", strings.Join(weak, ", ")+".", "Below about -70 dBm calls and video start to break up. Check on the map which access point is closest to these rooms, and move one or add one by cable.")
	}

	// --- FRITZ!
	if w := d.WAN; w != nil && strings.HasPrefix(w.AddrKind, "private") {
		add("warning", "Two routers in a row", "The FRITZ!Box itself gets a private address from another router.", "Find out what sits in front of it, usually a provider's box. Set one of them to bridge or IP client mode.")
	}
	for _, f := range d.Fritz {
		who := f.Model
		if v := f.DSL; v["NewStatus"] == "Up" {
			if m := atoi64(v["NewDownstreamNoiseMargin"]); m > 0 && m < 50 {
				add("warning", "The DSL line has little safety margin", fmt.Sprintf("Noise margin %.1f dB downstream. Below about 6 dB, resyncs become likely.", float64(m)/10), "Shorten or replace the cable between the wall socket and the FRITZ!Box, remove splitters and extensions, then ask the provider to check the line.")
			}
			if e := f.DSLErrors; e != nil && f.UptimeSec > 0 {
				perH := float64(atoi64(e["NewCRCErrors"])) / math.Max(1, float64(f.UptimeSec)/3600)
				if perH > 60 {
					add("warning", "The DSL line makes many errors", fmt.Sprintf("About %.0f uncorrectable errors per hour since the last restart.", perH), "Replace the DSL cable first, then report it to the provider.")
				}
			}
		}
		if level, ev := rateOutages(lineOutages(f.Log), f.Fetched); level != "" {
			add(level, who+": the log shows internet drops", ev, "Compare the times with when people noticed the drops. If they match, it is the line and not the Wi-Fi.")
		}
		var radar []string
		for _, l := range f.Log {
			if !logRadarCheck.MatchString(l) {
				radar = append(radar, l)
			}
		}
		if n, l := countLog(radar, logRadar); n > 0 {
			add("critical", who+": the log shows radar channel changes", fmt.Sprintf("%s. Latest: %s", plural2(n), l), "Set 5 GHz to channel 36 in Wi-Fi > Wireless Channel (WLAN > Funkkanal), otherwise the network keeps vanishing for minutes.")
		}
		known := false // the rules on single devices say it better
		for _, e := range parseFritzLog(f.Log, "") {
			known = known || e.Kind == "fail"
		}
		if n, l := countLog(f.Log, logWifi); n > 0 && !known {
			add("warning", who+": devices failed to log in to the Wi-Fi", fmt.Sprintf("%s. Latest: %s", plural2(n), l), "See which devices are named. Let them forget the network and join again, and compare password and security on all access points.")
		}
		if n, l := countLog(f.Log, logReset); n > 0 {
			add("info", who+" restarted", fmt.Sprintf("%s. Latest: %s", plural2(n), l), "If nobody restarted it, suspect the power supply.")
		}
		for _, m := range f.Mesh {
			// An idle link reports its last, low rate, so the better direction decides.
			if best := max(m.RxMbit, m.TxMbit); m.Type == "WLAN" && m.Role == "slave" && best > 0 && best < 200 {
				add("warning", "The repeater has a slow link to the router", fmt.Sprintf("%s reaches %s with only %d Mbit/s. Everything behind it shares that.", m.Device, m.Via, best), "Connect it by LAN cable (LAN bridge mode), or move it halfway to the router.")
			}
		}
	}

	a.overrideFinding(add)
	a.boxFindings(add)

	// --- Ubiquiti
	if u := d.UniFi; u != nil {
		if u.LANSpeed > 0 && u.LANSpeed < 1000 {
			add("warning", "The Ubiquiti is connected at only "+fmt.Sprint(u.LANSpeed)+" Mbit/s", "Its LAN port should run at 1000.", "Usually a damaged cable or a bad plug. Swap the cable, then try another switch port.")
		}
		if u.UptimeSec > 0 && u.UptimeSec < 24*3600 {
			add("warning", "The Ubiquiti restarted recently", "It has been running for "+dur(u.UptimeSec*1000)+".", "If nobody restarted it, check its power: the U6 LR needs PoE+ (802.3at). An old or weak injector or switch port makes it reboot under load.")
		}
		for _, r := range u.Radios {
			if r.Util >= 60 {
				add("warning", "The Ubiquiti's "+r.Band+" channel is overloaded", fmt.Sprintf("Channel %d is busy %d%% of the time.", r.Channel, r.Util), "Pick another channel, and 20 MHz on 2.4 GHz.")
			}
		}
		if u.RetryPct >= 25 {
			add("warning", "The Ubiquiti has to repeat many packets", fmt.Sprintf("%.0f%% were sent again.", u.RetryPct), "A sign of interference or of devices that are too far away.")
		}
		var far []string
		for _, c := range u.Clients {
			if c.Signal < 0 && c.Signal <= -78 {
				far = append(far, fmt.Sprintf("%s %d dBm", nz(c.Name, "unnamed device"), c.Signal))
			}
		}
		if len(far) > 0 {
			add("warning", "Devices hang on to the Ubiquiti from too far away", strings.Join(far, ", ")+".", "The Long Range model is heard much further than phones can answer. Turn its transmit power down to medium, or put an access point nearer.")
		}
	}
	if len(d.Speed) > 0 {
		if s := d.Speed[len(d.Speed)-1]; s.Err == "" {
			if s.LoadPing > s.IdlePing+100 {
				add("info", "The connection gets sluggish under load", fmt.Sprintf("Answer time rises from %.0f to %.0f ms during a download.", s.IdlePing, s.LoadPing), "Someone uploading or downloading can then feel like an outage to everybody else.")
			}
		}
	}

	if n := len(d.Spikes); n > 0 {
		own := 0
		for _, s := range d.Spikes {
			if s.Scan {
				own++
			}
		}
		if rest := n - own; rest >= 10 && rest*20 > len(d.Ticks) {
			add("info", "The router often answers slowly", fmt.Sprintf("%d of %d answers took over %d ms, not counting this app's own scans.", rest, len(d.Ticks), spikeMs), "Compare with the same test over the LAN cable. If only Wi-Fi is slow, look at the channel and turn off the laptop's Wi-Fi power saving for the test.")
		}
	}

	rank := map[string]int{"critical": 0, "warning": 1, "info": 2, "good": 3}
	if len(d.Ticks) > 0 {
		h := time.Duration(len(d.Ticks)) * tickEvery
		problem := false
		for _, f := range out {
			problem = problem || rank[f.Level] < 2
		}
		if !problem {
			add("good", "No fault caught so far", "Measured for "+dur(h.Milliseconds())+".", "Leave the app running, ideally for some hours and also at the times when it usually goes wrong.")
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}

func pick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}
func nz(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func plural2(n int) string {
	if n == 1 {
		return "1 log entry"
	}
	return fmt.Sprintf("%d log entries", n)
}

func loginModes(sec string) []string {
	switch sec {
	case "WPA2", "WPA+WPA2":
		return []string{"psk"}
	case "WPA2+WPA3":
		return []string{"psk", "sae"}
	case "WPA3":
		return []string{"sae"}
	}
	return []string{sec}
}

// securityGap rates how badly the security of radios with one name differs:
// critical if two have no mode in common, warning between boxes, info inside one box.
func securityGap(l []AP) string {
	level := ""
	for i, p := range l {
		for _, q := range l[i+1:] {
			if p.Security == q.Security {
				continue
			}
			common := false
			for _, m := range loginModes(p.Security) {
				common = common || contains(loginModes(q.Security), m)
			}
			switch {
			case !common:
				return "critical"
			case !sameBox(p.BSSID, q.BSSID):
				level = "warning"
			case level == "":
				level = "info"
			}
		}
	}
	return level
}

// neighbourOverlap finds strong networks beside, not on, our 2.4 GHz channel. Those are the harmful ones:
// on the same channel the radios at least take turns. best is a clearly quieter channel, or 0.
func neighbourOverlap(own AP, scan []AP) (evidence string, best int) {
	if own.Band != "2.4 GHz" {
		return "", 0
	}
	var hit []string
	noise := func(ch int) (mw float64) {
		for _, p := range scan {
			if gap := p.Channel - ch; p.Band == own.Band && !sameBox(p.BSSID, own.BSSID) && gap > -4 && gap < 4 {
				mw += math.Pow(10, float64(p.Signal)/10)
			}
		}
		return
	}
	for _, p := range scan {
		gap := p.Channel - own.Channel
		if !p.Own && p.Band == own.Band && gap != 0 && gap > -4 && gap < 4 && p.Signal >= -70 {
			hit = append(hit, fmt.Sprintf("channel %d at %d dBm", p.Channel, p.Signal))
		}
	}
	if len(hit) == 0 {
		return "", 0
	}
	low := noise(own.Channel) / 4
	for _, c := range []int{1, 6, 11} {
		if n := noise(c); c != own.Channel && n < low {
			best, low = c, n
		}
	}
	return strings.Join(hit, ", "), best
}

// certainties: how far each finding can be trusted, and what else would look the same.
var certainties = []struct{ title, sure, other string }{
	{"cannot read", "measured", ""},
	{"cannot measure", "measured", ""},
	{"connection itself drops", "measured", "a fault of this laptop's Wi-Fi card or driver, if no other device drops at the same time"},
	{"nothing gets through", "measured", "the laptop's Wi-Fi power saving or driver, or the router being overloaded"},
	{"even over the cable", "measured", "the laptop's LAN adapter or docking station"},
	{"internet line drops", "measured", "both test servers being blocked, although a web request failed as well"},
	{"had to reconnect", "measured", "a restart of the router or a planned nightly reconnect"},
	{"website names", "measured", "a side effect of a short drop"},
	{"More than one device hands out", "measured", ""},
	{"same address", "likely", "a device that changes its hardware address, such as a phone with private addresses"},
	{"flooded", "likely", "a lot of multicast from TV over IP or a camera"},
	{"refused", "likely", "a weak signal at that moment, or a wrong password saved on this laptop"},
	{"logged off", "measured", "a restart or channel change of the box"},
	{"got no address", "measured", "a very weak signal just after joining"},
	{"LAN connection runs at only", "measured", "the cable or adapter used for the test"},
	{"keeps vanishing", "likely", "a restart of the box, a Wi-Fi schedule, a radar pause or a scan that missed it"},
	{"suspiciously weak", "hint", "a reduced transmit power, or a spot that happens to be bad for 2.4 GHz"},
	{"incompatible security", "measured", ""},
	{"do not use the same security", "hint", "nothing at all: most devices cope with this mix"},
	{"two bands of one box", "hint", ""},
	{"unable to join", "hint", "all your devices being new enough"},
	{"get in each other's way", "likely", ""},
	{"overlap your 2.4 GHz", "likely", "networks that are strong but rarely send"},
	{"clings", "hint", "the scan being older than the laptop's last move"},
	{"keeps hopping", "hint", "someone carrying the laptop around"},
	{"No connection in some rooms", "measured", "the laptop still reconnecting during the test"},
	{"Weak Wi-Fi in some rooms", "measured", "the laptop clinging to a far box"},
	{"log shows internet drops", "likely", "planned work of the provider or a restart"},
	{"devices failed to log in", "likely", "a neighbour's device trying the wrong network"},
	{"radar channel changes", "measured", ""},
	{"several devices at the same moment", "measured", "a planned restart or somebody changing the settings"},
	{"protected logins", "measured", "devices that dropped out for another reason first, such as a weak signal"},
	{"refuses a password that works", "likely", "a security mode that the device cannot handle"},
	{"report failed joins", "measured", "a weak signal while joining"},
	{"stop answering", "measured", "phones that went to sleep or left the house"},
	{"changing between boxes", "measured", "someone walking around the house"},
	{"does not log who", "measured", ""},
	{"RSN Override", "hint", "nothing at all: many networks run fine with it"},
	{"slow link to the router", "hint", "an idle link that shows its last, low rate"},
	{"answers slowly", "likely", "Wi-Fi power saving of the laptop"},
}

func certainty(title string) (sure, other string) {
	for _, c := range certainties {
		if strings.Contains(title, c.title) {
			return c.sure, c.other
		}
	}
	return "hint", ""
}
