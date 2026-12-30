package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The boxes see every device, this laptop only sees itself. So while the app runs it keeps
// reading the FRITZ! devices and the Ubiquiti once a minute. It never changes a setting.

const (
	pollEvery  = time.Minute
	maxBoxLog  = 4000
	maxStays   = 5000
	massWindow = 15 * 1000
)

// boxLogin stays in memory only and is gone when the app closes.
type boxLogin struct {
	stop func()
}

// Poll says how well the regular reading of one box works.
type Poll struct {
	IP      string `json:"ip"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // fritz, unifi
	Since   int64  `json:"since"`
	Last    int64  `json:"last"`
	OK      int    `json:"ok"`
	Failed  int    `json:"failed"`
	Err     string `json:"err,omitempty"`
	Active  bool   `json:"active"`
	NoLogin bool   `json:"noLogin,omitempty"` // no log-ins or log-offs in the log although devices are connected
}

// Stay is one uninterrupted time of a device on one radio, seen once a minute.
type Stay struct {
	MAC   string `json:"mac"`
	Name  string `json:"name"`
	IP    string `json:"ip"`
	Box   string `json:"box"`
	Band  string `json:"band"`
	Start int64  `json:"start"`
	End   int64  `json:"end"` // last time it was seen
	Open  bool   `json:"open"`
	Unit  string `json:"unit"` // % at FRITZ!, dBm at Ubiquiti
	Min   int    `json:"min"`
	Max   int    `json:"max"`
	Last  int    `json:"last"`
	Mbit  int    `json:"mbit"` // lowest speed
}

// BoxEvent is one line of a box's log that is about a Wi-Fi device.
type BoxEvent struct {
	T    int64  `json:"t"`
	Box  string `json:"box"`
	Band string `json:"band"`
	Kind string `json:"kind"` // join, rejoin, leave, off (the box ended it), fail, steer, uplink
	MAC  string `json:"mac"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	Why  string `json:"why"`
	N    int    `json:"n"` // how often, when the box sums lines up
	Mbit int    `json:"mbit"`
}

// mergeLog puts lines that are new in front of the ones already known. Both are newest first.
func mergeLog(fresh, old []string) []string {
	known := make(map[string]bool, len(old))
	for _, l := range old {
		known[l] = true
	}
	var out []string
	for _, l := range fresh {
		if !known[l] {
			known[l] = true
			out = append(out, l)
		}
	}
	out = append(out, old...)
	return out[:min(len(out), maxBoxLog)]
}

var (
	fbTime   = regexp.MustCompile(`^(\d\d\.\d\d\.\d\d) (\d\d:\d\d:\d\d) (.*)$`)
	fbFrom   = regexp.MustCompile(`^\[([^\]]{2,60})\] `)
	fbMore   = regexp.MustCompile(`\s*\[(\d+) (?:Meldungen seit|messages since) (\d\d\.\d\d\.\d\d \d\d:\d\d:\d\d)\]\s*$`)
	fbBand   = regexp.MustCompile(`\((2[.,]4|5|6) GHz\)`)
	fbMAC    = regexp.MustCompile(`(?i)MAC(?:-Adresse|[ -]address)?:? *([0-9a-f]{2}(?::[0-9a-f]{2}){5})`)
	fbIP     = regexp.MustCompile(`\bIP ([0-9.]+)`)
	fbMbit   = regexp.MustCompile(`(\d+) MBit/s|(\d+) Mbit/s`)
	fbName   = regexp.MustCompile(`, ([^,]+), IP `)
	fbTail   = regexp.MustCompile(`(?i)[.,]?\s*MAC(?:-Adresse|[ -]address)?:?.*$`)
	fbFail   = regexp.MustCompile(`(?i)gescheitert|fehlgeschlagen|failed`)
	fbSteer  = regexp.MustCompile(`(?i)umgemeldet|(?:band|ap)[- ]steering`)
	fbUplink = regexp.MustCompile(`(?i)Repeater(?:-Anmeldung)? (?:an|von) der Basis|repeater .*base station`)
	fbAgain  = regexp.MustCompile(`(?i)neu angemeldet|re-?registered|logged (?:on|in) again`)
	fbSelf   = regexp.MustCompile(`(?i)hat sich abgemeldet|has (?:logged off|deregistered)`)
	fbOff    = regexp.MustCompile(`(?i)(?:wurde|wird) abgemeldet|(?:was|is being|has been) (?:logged off|deregistered|disconnected)|logged off|deregistered`)
	fbOn     = regexp.MustCompile(`(?i)\bangemeldet|\bregistered|logged (?:on|in)|connected`)
	fbWifi   = regexp.MustCompile(`(?i)\bWLAN|wi-?fi|wireless|repeater`)
	fbReason = regexp.MustCompile(`(?i)(?:gescheitert|fehlgeschlagen|failed|abgemeldet|logged off|deregistered)[^:]*?: *(.*)$`)
)

// parseFritzLog understands the lines about Wi-Fi devices. The German wording is taken from real logs,
// the English one is a guess. Lines it does not know stay in the raw log of the report.
func parseFritzLog(lines []string, own string) (out []BoxEvent) {
	sums := map[string]int{}
	for _, l := range lines {
		m := fbTime.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, err := time.ParseInLocation("02.01.06 15:04:05", m[1]+" "+m[2], time.Local)
		if err != nil {
			continue
		}
		s := m[3]
		e := BoxEvent{T: t.UnixMilli(), Box: own, N: 1}
		if f := fbFrom.FindStringSubmatch(s); f != nil {
			e.Box, s = f[1], s[len(f[0]):]
		}
		since := ""
		if f := fbMore.FindStringSubmatch(s); f != nil {
			e.N, _ = strconv.Atoi(f[1])
			since, s = f[2], s[:len(s)-len(f[0])]
		}
		if !fbWifi.MatchString(s) {
			continue
		}
		if f := fbBand.FindStringSubmatch(s); f != nil {
			e.Band = strings.Replace(f[1], ",", ".", 1) + " GHz"
		}
		if f := fbMAC.FindStringSubmatch(s); f != nil {
			e.MAC = strings.ToLower(f[1])
		}
		if f := fbIP.FindStringSubmatch(s); f != nil {
			e.IP = strings.TrimSuffix(f[1], ".")
		}
		if f := fbMbit.FindStringSubmatch(s); f != nil {
			e.Mbit = int(atoi64(f[1] + f[2]))
		}
		if f := fbName.FindStringSubmatch(s); f != nil && !fbMbit.MatchString(f[1]) {
			e.Name = f[1]
		}
		switch {
		case fbUplink.MatchString(s):
			e.Kind, e.Why = "uplink", strings.TrimRight(fbTail.ReplaceAllString(s, ""), " .,")
			e.MAC, e.Name = "", ""
		case fbSteer.MatchString(s):
			e.Kind, e.Why = "steer", strings.TrimRight(fbTail.ReplaceAllString(s, ""), " .,")
		case e.MAC == "" && e.IP == "":
			continue // not about one device
		case fbFail.MatchString(s):
			e.Kind, e.Why = "fail", "no reason given"
			if f := fbReason.FindStringSubmatch(fbTail.ReplaceAllString(s, "")); f != nil && f[1] != "" {
				e.Why = strings.TrimRight(f[1], " .,")
			}
		case fbSelf.MatchString(s):
			e.Kind = "leave"
		case fbOff.MatchString(s):
			e.Kind = "off"
			if f := fbReason.FindStringSubmatch(fbTail.ReplaceAllString(s, "")); f != nil {
				e.Why, _, _ = strings.Cut(f[1], ",")
			}
		case fbAgain.MatchString(s):
			e.Kind = "rejoin"
		case fbOn.MatchString(s):
			e.Kind = "join"
		default:
			continue
		}
		if since != "" { // the box rewrites this line each time, so only its highest count is true
			k := since + e.Box + e.Kind + e.MAC + e.Why
			if i, ok := sums[k]; ok {
				if e.N > out[i].N {
					out[i] = e
				}
				continue
			}
			sums[k] = len(out)
		}
		out = append(out, e)
	}
	return
}

var (
	uTimeA = regexp.MustCompile(`^(?:\w{3} )?(\w{3}) +(\d+) (\d\d:\d\d:\d\d) (\d{4}) (.*)$`)
	uTimeB = regexp.MustCompile(`^(\w{3}) +(\d+) (\d\d:\d\d:\d\d) (.*)$`)
	uSta   = regexp.MustCompile(`(?i)STA ([0-9a-f]{2}(?::[0-9a-f]{2}){5}) (.*)$`)
	uVap   = regexp.MustCompile(`\b((?:ra|rai|rax|ath|wifi\dap)\d+)\b`)
	uPSK   = regexp.MustCompile(`(?i)AP-STA-POSSIBLE-PSK-MISMATCH ([0-9a-f:]{17})`)
)

func uniTime(l string, now time.Time, off time.Duration) (t int64, rest string, ok bool) {
	y, m := now.UTC().Add(-off).Year(), uTimeA.FindStringSubmatch(l)
	if m != nil {
		y, _ = strconv.Atoi(m[4])
		rest = m[5]
	} else if m = uTimeB.FindStringSubmatch(l); m != nil {
		rest = m[4]
	} else {
		return 0, "", false
	}
	x, err := time.Parse("2006 Jan 2 15:04:05", fmt.Sprintf("%d %s %s %s", y, m[1], m[2], m[3]))
	if err != nil {
		return 0, "", false
	}
	return x.Add(off).UnixMilli(), rest, true
}

// parseUniLog reads the access point's own notes on joins. Its clock can be wrong or in another
// time zone, so off is what has to be added to it.
func parseUniLog(lines []string, vaps map[string]string, now time.Time, off time.Duration) (out []BoxEvent) {
	for _, l := range lines {
		t, s, ok := uniTime(l, now, off)
		if !ok {
			continue
		}
		e := BoxEvent{T: t, Box: "Ubiquiti", N: 1}
		if v := uVap.FindStringSubmatch(s); v != nil {
			e.Band = vaps[v[1]]
		}
		if i := strings.Index(s, "{"); i >= 0 && strings.Contains(s, "STA_ASSOC_TRACKER") {
			var o obj
			if json.Unmarshal([]byte(s[i:]), &o) != nil {
				continue
			}
			e.MAC = strings.ToLower(str(o, "mac"))
			ty := strings.ToLower(str(o, "event_type"))
			var why []string
			if n := num(o, "wpa_auth_failures"); n > 0 {
				why = append(why, fmt.Sprintf("password handshake failed %d times", int(n)))
			}
			if n := int(num(o, "assoc_status")); n > 0 {
				why = append(why, "association refused, "+codeText(statusText, n))
			}
			if strings.EqualFold(str(o, "dns_resp_seen"), "no") {
				why = append(why, "no answer to name lookups after joining")
			}
			if n := num(o, "dns_timeouts"); n > 0 {
				why = append(why, fmt.Sprintf("%d name lookups without answer", int(n)))
			}
			if n := num(o, "avg_rssi"); n < -1 {
				why = append(why, fmt.Sprintf("signal %d dBm", int(n)))
			}
			switch {
			case strings.Contains(ty, "fail"):
				e.Kind = "fail"
				if len(why) == 0 {
					why = append(why, ty+", no reason given")
				}
			case strings.Contains(ty, "leave"):
				e.Kind = "leave"
			case strings.Contains(ty, "success"):
				e.Kind = "join"
			default:
				continue
			}
			e.Why = strings.Join(why, ", ")
		} else if m := uPSK.FindStringSubmatch(s); m != nil {
			e.MAC, e.Kind, e.Why = strings.ToLower(m[1]), "fail", "the password does not match"
		} else if m := uSta.FindStringSubmatch(s); m != nil {
			e.MAC = strings.ToLower(m[1])
			_, x, _ := strings.Cut(m[2], ": ")
			x = strings.TrimSpace(nz(x, m[2]))
			lx := strings.ToLower(x)
			switch {
			case strings.Contains(lx, "did not acknowledge"), strings.Contains(lx, "timeout"), strings.Contains(lx, "fail"), strings.Contains(lx, "mismatch"), strings.Contains(lx, "reject"), strings.Contains(lx, "invalid"):
				e.Kind, e.Why = "fail", x
			case strings.Contains(lx, "due to"):
				e.Kind, e.Why = "off", x
			case strings.HasPrefix(lx, "disassociated"), strings.HasPrefix(lx, "deauthenticated"):
				e.Kind, e.Why = "leave", x
			case strings.HasPrefix(lx, "associated"):
				e.Kind = "join"
			default:
				continue
			}
		} else {
			continue
		}
		if len(e.MAC) != 17 {
			continue
		}
		out = append(out, e)
	}
	return
}

// boxEvents puts the logs of all boxes on one clock, oldest first. Caller holds the lock.
func (a *App) boxEvents() []BoxEvent {
	key := fmt.Sprint(len(a.d.Devices), a.net.Gateway)
	for _, f := range a.d.Fritz {
		key += fmt.Sprint(" ", f.IP, f.Fetched, len(f.Log))
	}
	if u := a.d.UniFi; u != nil {
		key += fmt.Sprint(" ", u.Fetched, len(u.Log))
	}
	if key == a.evKey { // the page asks every few seconds, the logs change once a minute
		return a.ev
	}
	var all []BoxEvent
	for _, f := range a.d.Fritz {
		all = append(all, parseFritzLog(f.Log, boxName(f.Model, f.IP == a.net.Gateway))...)
	}
	if u := a.d.UniFi; u != nil {
		all = append(all, parseUniLog(u.Log, u.Vaps, time.UnixMilli(u.Fetched), time.Duration(u.ClockOff)*time.Second)...)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].T < all[j].T })
	names := a.macNames()
	for _, e := range all { // failures come without a name, but another line may have it
		if names[e.MAC] == "" && e.Name != "" {
			names[e.MAC] = e.Name
		}
	}
	var out []BoxEvent
	last := map[string]int64{}
	for _, e := range all {
		if e.Name == "" {
			e.Name = names[e.MAC]
		}
		// The router repeats what its repeaters write, and the Ubiquiti notes one join in several ways.
		if e.MAC != "" && e.N == 1 {
			k := e.MAC + e.Kind + e.Why
			if e.Box == "Ubiquiti" {
				k = e.MAC + e.Kind + "ubnt"
			}
			if t, ok := last[k]; ok && e.T-t <= 2000 {
				continue
			}
			last[k] = e.T
		}
		out = append(out, e)
	}
	a.evKey, a.ev = key, out
	return out
}

func boxName(model string, router bool) string {
	if router {
		return nz(model, "Router")
	}
	return nz(model, "FRITZ! device")
}

func (a *App) macNames() map[string]string {
	n := map[string]string{}
	for _, f := range a.d.Fritz {
		for _, h := range f.Hosts {
			if h.MAC != "" && h.Name != "" {
				n[h.MAC] = h.Name
			}
		}
	}
	for _, x := range a.d.Devices {
		if x.MAC != "" && x.Name != "" && !a.behindRouter(x) {
			n[strings.ToLower(x.MAC)] = x.Name
		}
	}
	if u := a.d.UniFi; u != nil {
		for _, c := range u.Clients {
			if m := strings.ToLower(c.MAC); n[m] == "" && c.Name != "" {
				n[m] = c.Name
			}
		}
	}
	return n
}

// seenOn updates who is on which radio of one box. Caller holds the lock.
func (a *App) seenOn(box, unit string, l []WifiClient, now int64) {
	names := a.macNames()
	here := map[string]bool{}
	for _, c := range l {
		mac := strings.ToLower(c.MAC)
		if mac == "" {
			continue
		}
		here[mac+c.Band] = true
		found := false
		for i := len(a.d.Stays) - 1; i >= 0 && !found; i-- {
			s := &a.d.Stays[i]
			// After a long pause nobody knows what happened in between, so a new stay begins.
			if s.Open && s.MAC == mac && s.Box == box && s.Band == c.Band && now-s.End < 5*60*1000 {
				found = true
				s.End, s.Last = now, c.Signal
				s.Name = nz(names[mac], s.Name)
				if c.Signal != 0 {
					if s.Min == 0 {
						s.Min, s.Max = c.Signal, c.Signal
					}
					s.Min, s.Max = min(s.Min, c.Signal), max(s.Max, c.Signal)
				}
				if c.Mbit > 0 && (s.Mbit == 0 || c.Mbit < s.Mbit) {
					s.Mbit = c.Mbit
				}
			}
		}
		if !found {
			for i := range a.d.Stays {
				if s := &a.d.Stays[i]; s.Open && s.MAC == mac && s.Box == box && s.Band == c.Band {
					s.Open = false
				}
			}
			a.d.Stays = append(a.d.Stays, Stay{MAC: mac, Name: names[mac], IP: c.IP, Box: box, Band: c.Band, Start: now, End: now, Open: true, Unit: unit, Min: c.Signal, Max: c.Signal, Last: c.Signal, Mbit: c.Mbit})
		}
	}
	for i := range a.d.Stays {
		if s := &a.d.Stays[i]; s.Open && s.Box == box && !here[s.MAC+s.Band] {
			s.Open = false
		}
	}
	if n := len(a.d.Stays); n > maxStays {
		a.d.Stays = append([]Stay(nil), a.d.Stays[n-maxStays:]...)
	}
}

// DeviceTrouble sums up what the boxes say about one device.
type DeviceTrouble struct {
	MAC     string         `json:"mac"`
	Name    string         `json:"name"`
	IP      string         `json:"ip"`
	Joins   int            `json:"joins"`
	Fails   int            `json:"fails"`
	Off     int            `json:"off"`
	Leaves  int            `json:"leaves"`
	Steers  int            `json:"steers"`
	Moves   int            `json:"moves"`
	Now     string         `json:"now"`
	Worst   string         `json:"worst"`
	Why     map[string]int `json:"why"`
	FailAt  map[string]int `json:"failAt"`
	JoinAt  map[string]int `json:"joinAt"`
	lastBox string
	worst   int // 0 to 100, comparable between brands
}

func quality(v int, unit string) int {
	if v == 0 {
		return 101
	}
	if unit == "%" {
		return v
	}
	return max(0, min(100, 2*(v+100))) // the usual conversion
}

func (a *App) troubles(ev []BoxEvent) []*DeviceTrouble {
	by := map[string]*DeviceTrouble{}
	names := a.macNames()
	get := func(mac, name, ip string) *DeviceTrouble {
		k := nz(mac, ip)
		if k == "" {
			k = name
		}
		x := by[k]
		if x == nil {
			x = &DeviceTrouble{MAC: mac, Why: map[string]int{}, FailAt: map[string]int{}, JoinAt: map[string]int{}, worst: 101}
			by[k] = x
		}
		x.Name, x.IP = nz(nz(names[mac], name), x.Name), nz(ip, x.IP)
		return x
	}
	for _, e := range ev {
		if e.Kind == "uplink" || e.MAC == "" && e.Name == "" && e.IP == "" {
			continue
		}
		x := get(e.MAC, e.Name, e.IP)
		at := strings.TrimSpace(e.Box + " " + e.Band)
		switch e.Kind {
		case "join", "rejoin":
			x.Joins += e.N
			x.JoinAt[at] += e.N
			if x.lastBox != "" && x.lastBox != at {
				x.Moves++
			}
			x.lastBox = at
		case "fail":
			x.Fails += e.N
			x.FailAt[at] += e.N
			x.Why[e.Why] += e.N
		case "off":
			x.Off += e.N
			if e.Why != "" {
				x.Why[e.Why] += e.N
			}
		case "leave":
			x.Leaves += e.N
		case "steer":
			x.Steers += e.N
		}
	}
	// Without log-ins in the logs, the readings once a minute still show the moves.
	stays := append([]Stay(nil), a.d.Stays...)
	sort.SliceStable(stays, func(i, j int) bool { return stays[i].Start < stays[j].Start })
	prev, moves := map[string]string{}, map[string]int{}
	for _, s := range stays {
		x := get(s.MAC, s.Name, s.IP)
		at := s.Box + " " + s.Band
		if p := prev[s.MAC]; p != "" && p != at {
			moves[s.MAC]++
		}
		prev[s.MAC] = at
		if q := quality(s.Min, s.Unit); q < x.worst {
			x.worst, x.Worst = q, fmt.Sprintf("%d %s at %s", s.Min, s.Unit, at)
		}
		if s.Open {
			x.Now = fmt.Sprintf("%s, %d %s", at, s.Last, s.Unit)
		}
		if x.JoinAt[at] == 0 {
			x.JoinAt[at] = 1
		}
	}
	var out []*DeviceTrouble
	for _, x := range by {
		x.Moves = max(x.Moves, moves[x.MAC])
		out = append(out, x)
	}
	score := func(x *DeviceTrouble) int { return 5*x.Fails + 3*x.Off + x.Moves + x.Steers }
	sort.Slice(out, func(i, j int) bool {
		if p, q := score(out[i]), score(out[j]); p != q {
			return p > q
		}
		return out[i].MAC+out[i].IP < out[j].MAC+out[j].IP
	})
	return out
}

func (x *DeviceTrouble) label() string { return nz(nz(x.Name, maskMAC(x.MAC)), x.IP) }

func topWhy(m map[string]int) string {
	var k []string
	for w := range m {
		k = append(k, w)
	}
	sort.Slice(k, func(i, j int) bool {
		if m[k[i]] != m[k[j]] {
			return m[k[i]] > m[k[j]]
		}
		return k[i] < k[j]
	})
	var out []string
	for i, w := range k {
		if i == 3 {
			break
		}
		out = append(out, fmt.Sprintf("%s (%d)", w, m[w]))
	}
	return strings.Join(out, "; ")
}

// Mass is a moment when several devices lost the same box together.
type Mass struct {
	T   int64  `json:"t"`
	Box string `json:"box"`
	N   int    `json:"n"`
}

func massDrops(ev []BoxEvent) (out []Mass) {
	by := map[string][]BoxEvent{}
	for _, e := range ev {
		if (e.Kind == "leave" || e.Kind == "off") && e.MAC != "" {
			by[e.Box] = append(by[e.Box], e)
		}
	}
	for box, l := range by {
		for i := 0; i < len(l); {
			macs, j := map[string]bool{}, i
			for ; j < len(l) && l[j].T-l[i].T <= massWindow; j++ {
				macs[l[j].MAC] = true
			}
			if len(macs) >= 3 {
				out = append(out, Mass{l[i].T, box, len(macs)})
				i = j
			} else {
				i++
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].T < out[j].T })
	return
}

// --- reading the boxes

type wlanListXML struct {
	Item []struct {
		MAC     string `xml:"AssociatedDeviceMACAddress"`
		IP      string `xml:"AssociatedDeviceIPAddress"`
		Channel string `xml:"AssociatedDeviceChannel"`
		Speed   string `xml:"X_AVM-DE_Speed"`
		Signal  string `xml:"X_AVM-DE_SignalStrength"`
		Width   string `xml:"X_AVM-DE_ChannelWidth"`
	} `xml:"Item"`
}

func parseWLANList(b []byte, band, channel string) (out []WifiClient, ok bool) {
	var l wlanListXML
	if xml.Unmarshal(b, &l) != nil {
		return nil, false
	}
	for _, i := range l.Item {
		if i.MAC == "" {
			continue
		}
		out = append(out, WifiClient{MAC: strings.ToLower(i.MAC), IP: i.IP, Band: fritzBand(band, nz(i.Channel, channel)), Signal: int(atoi64(i.Signal)), Mbit: int(atoi64(i.Speed)), Width: int(atoi64(i.Width))})
	}
	return out, true
}

// refresh reads only what changes from minute to minute.
func (f *FritzClient) refresh(ctx context.Context, old FritzInfo) (*FritzInfo, error) {
	n := old
	m, err := f.call(ctx, "DeviceInfo:1", "GetInfo")
	if err != nil {
		return nil, err
	}
	n.Fetched, n.UptimeSec = time.Now().UnixMilli(), atoi64(m["NewUpTime"])
	n.Problems, n.WLAN, n.Clients = nil, nil, nil
	miss := func(what string, err error) {
		if !errors.Is(err, errNoService) {
			n.Problems = append(n.Problems, what+": "+err.Error())
		}
	}
	if m, err := f.call(ctx, "DeviceInfo:1", "GetDeviceLog"); err == nil {
		n.Log = cleanLog(m["NewDeviceLog"])
	} else {
		miss("event log", err)
	}
	f.readWLAN(ctx, &n, miss)
	return &n, nil
}

// storeFritz keeps a reading. Caller holds the lock.
func (a *App) storeFritz(n *FritzInfo) {
	keep := a.d.Fritz[:0:0]
	for _, o := range a.d.Fritz {
		if o.IP != n.IP {
			keep = append(keep, o)
			continue
		}
		n.Log = mergeLog(n.Log, o.Log)
		if n.UptimeSec > 0 && o.UptimeSec > 0 && n.UptimeSec+60 < o.UptimeSec {
			a.addEvent(Event{Start: n.Fetched - n.UptimeSec*1000, End: n.Fetched, Kind: "boxrestart", Text: boxName(n.Model, n.IP == a.net.Gateway) + " was restarted"})
		}
	}
	a.d.Fritz = append(keep, n)
	delete(a.d.FritzFail, n.IP)
	a.applyFritzHosts()
	a.seenOn(boxName(n.Model, n.IP == a.net.Gateway), "%", n.Clients, n.Fetched)
	if p := a.d.Polls[n.IP]; p != nil {
		p.Name = boxName(n.Model, n.IP == a.net.Gateway)
		p.NoLogin = len(n.Clients) > 0
		for _, e := range parseFritzLog(n.Log, "") {
			if e.Kind == "join" || e.Kind == "leave" || e.Kind == "rejoin" || e.Kind == "off" {
				p.NoLogin = false
			}
		}
	}
}

func (a *App) storeUniFi(u *UniFiInfo) {
	if o := a.d.UniFi; o != nil && o.IP == u.IP {
		u.Log = mergeLog(u.Log, o.Log)
		if u.UptimeSec > 0 && o.UptimeSec > 0 && u.UptimeSec+60 < o.UptimeSec {
			a.addEvent(Event{Start: u.Fetched - u.UptimeSec*1000, End: u.Fetched, Kind: "boxrestart", Text: "The Ubiquiti was restarted"})
		}
	}
	a.d.UniFi = u
	var l []WifiClient
	for _, c := range u.Clients {
		l = append(l, WifiClient{MAC: c.MAC, Band: c.Band, Signal: c.Signal})
	}
	a.seenOn("Ubiquiti", "dBm", l, u.Fetched)
}

// follow keeps reading a box until the app closes, the login is refused or the box is followed anew.
func (a *App) follow(ip, kind, name string, every time.Duration, read func(context.Context) (store func(), err error)) {
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	if o := a.logins[ip]; o != nil {
		o.stop()
	}
	if a.logins == nil {
		a.logins = map[string]*boxLogin{}
	}
	me := &boxLogin{stop: cancel}
	a.logins[ip] = me
	now := time.Now().UnixMilli()
	if a.d.Polls == nil {
		a.d.Polls = map[string]*Poll{}
	}
	p := a.d.Polls[ip]
	if p == nil {
		p = &Poll{IP: ip, Since: now}
		a.d.Polls[ip] = p
	}
	p.Kind, p.Name, p.Active, p.Err, p.Last, p.OK = kind, name, true, "", now, p.OK+1
	a.mu.Unlock()
	go func() {
		defer cancel()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(every):
			}
			c, done := context.WithTimeout(ctx, 50*time.Second)
			store, err := read(c)
			done()
			a.mu.Lock()
			if ctx.Err() != nil || a.logins[ip] != me {
				a.mu.Unlock()
				return
			}
			p := a.d.Polls[ip]
			if p == nil { // a new measurement was started
				p = &Poll{IP: ip, Kind: kind, Name: name, Since: time.Now().UnixMilli(), Active: true}
				if a.d.Polls == nil {
					a.d.Polls = map[string]*Poll{}
				}
				a.d.Polls[ip] = p
			}
			if err != nil {
				p.Failed++
				p.Err = err.Error()
				if errors.Is(err, errFritzAuth) || errors.Is(err, errUniAuth) {
					// Trying a refused password again and again would lock the login.
					p.Active, p.Err = false, "The login is no longer accepted, so the regular reading stopped. Please log in again."
					delete(a.logins, ip)
					a.mu.Unlock()
					return
				}
			} else {
				store()
				p.OK, p.Last, p.Err = p.OK+1, time.Now().UnixMilli(), ""
			}
			a.mu.Unlock()
		}
	}()
}

func (a *App) followFritz(f *FritzClient, first *FritzInfo) {
	last, n := *first, 0
	a.follow(first.IP, "fritz", first.Model, pollEvery, func(ctx context.Context) (func(), error) {
		x, err := f.refresh(ctx, last)
		if err != nil {
			return nil, err
		}
		if n++; n%10 == 0 { // names and mesh links change rarely
			f.readHosts(ctx, x, func(string, error) {})
		}
		last = *x
		return func() { a.storeFritz(x) }, nil
	})
}

func (a *App) followUniFi(ip, user, pass string, first *UniFiInfo) {
	a.follow(ip, "unifi", "Ubiquiti "+first.Model, pollEvery, func(context.Context) (func(), error) {
		u, err := fetchUniFi(ip, user, pass)
		if err != nil {
			return nil, err
		}
		return func() { a.storeUniFi(u) }, nil
	})
}

// --- telling about it

var kindText = map[string]string{"join": "joined", "rejoin": "renewed its login", "leave": "left", "off": "was logged off by the box", "fail": "COULD NOT JOIN", "steer": "was moved by the box", "uplink": "repeater link"}

func (a *App) reportBoxes(p func(string, ...any)) {
	d := &a.d
	ev := a.boxEvents()
	if len(d.Polls) == 0 && len(ev) == 0 && len(d.Stays) == 0 {
		return
	}
	p("\n## What every device did, according to the boxes")
	p("Source: the logs of the boxes, plus a reading of all connected devices once a minute. Times are the boxes' own.")
	for _, x := range sortedPolls(d.Polls) {
		p("- %s at %s: read %d times from %s to %s, %d readings failed%s", cell(x.Name), x.IP, x.OK, ts(x.Since), ts(x.Last), x.Failed, pick(x.Err != "", ". Last error: "+mask(x.Err), ""))
		if x.NoLogin {
			p("- NOTE: %s does not write log-ins and log-offs into its log, only failures. This has to be turned on in System > Ereignisse > WLAN.", cell(x.Name))
		}
	}
	tr := a.troubles(ev)
	if len(tr) == 0 {
		p("No Wi-Fi device was named by the boxes.")
		return
	}
	p("\n| Device | Hardware | Joined | Could not join | Logged off by the box | Left | Moved by the box | Changed box or band | Now on | Weakest signal | Reasons |\n|---|---|---|---|---|---|---|---|---|---|---|")
	bad, called := map[string]bool{}, map[string]string{}
	for i, x := range tr {
		called[x.MAC] = x.Name
		if x.Fails+x.Off > 0 || x.Moves > 5 {
			bad[nz(x.MAC, x.IP)] = true
		}
		if i < 60 {
			p("| %s | %s | %d | %d | %d | %d | %d | %d | %s | %s | %s |", cell(mask(nz(x.Name, "?"))), maskMAC(x.MAC), x.Joins, x.Fails, x.Off, x.Leaves, x.Steers, x.Moves, cell(nz(x.Now, "-")), cell(nz(x.Worst, "-")), cell(mask(topWhy(x.Why))))
		}
	}
	if len(tr) > 60 {
		p("| ... | %d more without anything special | | | | | | | | | |", len(tr)-60)
	}
	for _, m := range massDrops(ev) {
		p("- %s: %d devices lost %s within %d s", ts(m.T), m.N, cell(m.Box), massWindow/1000)
	}
	var lines []string
	for _, e := range ev {
		if e.Kind != "fail" && e.Kind != "off" && e.Kind != "uplink" && !bad[nz(e.MAC, e.IP)] {
			continue
		}
		who := ""
		if e.Kind != "uplink" {
			who = nz(e.Name, "unnamed") + " " + maskMAC(e.MAC) + " "
		}
		s := fmt.Sprintf("%s %s: %s%s", ts(e.T), strings.TrimSpace(e.Box+" "+e.Band), who, kindText[e.Kind])
		if e.Mbit > 0 && e.Kind != "uplink" {
			s += fmt.Sprintf(", %d Mbit/s", e.Mbit)
		}
		if e.Why != "" {
			s += " (" + e.Why + ")"
		}
		if e.N > 1 {
			s += fmt.Sprintf(", %d times up to then", e.N)
		}
		lines = append(lines, strings.ReplaceAll(mask(s), "```", "'''"))
	}
	if len(lines) > 0 {
		cut := max(0, len(lines)-300)
		p("\nTimeline of the devices with trouble, oldest first (%d of %d lines):\n```", len(lines)-cut, len(lines))
		for _, s := range lines[cut:] {
			p("%s", s)
		}
		p("```")
	}
	var st []string
	for _, s := range d.Stays {
		if bad[s.MAC] {
			st = append(st, fmt.Sprintf("| %s | %s | %s | %s | %s | %d to %d %s | %s |", cell(mask(nz(nz(called[s.MAC], s.Name), maskMAC(s.MAC)))), cell(s.Box), s.Band, ts(s.Start), pick(s.Open, "still on", ts(s.End)), s.Min, s.Max, s.Unit, opt0(s.Mbit)))
		}
	}
	if len(st) > 0 {
		cut := max(0, len(st)-150)
		p("\nWhere the devices with trouble were, from the readings once a minute:\n\n| Device | Box | Band | From | Last seen | Signal | Lowest Mbit/s |\n|---|---|---|---|---|---|---|")
		for _, s := range st[cut:] {
			p("%s", s)
		}
	}
}

func opt0(n int) string {
	if n <= 0 {
		return "?"
	}
	return fmt.Sprint(n)
}

func sortedPolls(m map[string]*Poll) (out []*Poll) {
	for _, p := range m {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return
}

var (
	whyPMF = regexp.MustCompile(`(?i)PMF|geschützte|protected`)
	whyKey = regexp.MustCompile(`(?i)schlüssel|kennwort|password|passwor|key\b|psk`)
)

// boxFindings are the rules on top of the boxes' own logs.
func (a *App) boxFindings(add func(level, title, ev, fix string)) {
	ev := a.boxEvents()
	if m := massDrops(ev); len(m) > 0 {
		l := m[len(m)-1]
		add(pick(len(m) >= 3, "critical", "warning"), "A box lost several devices at the same moment", fmt.Sprintf("%s. Latest: %s lost %d devices at %s.", plural(len(m), "time"), l.Box, l.N, ts(l.T)),
			"The fault is in that box or what feeds it, not in the devices. Compare the times with restarts, channel changes and radar entries, then check its power supply and LAN cable.")
	}
	var hours float64
	if len(ev) > 1 {
		hours = max(1, float64(ev[len(ev)-1].T-ev[0].T)/3600000)
	}
	var pmf, key, other, silent, hop []string
	for _, x := range a.troubles(ev) {
		if x.Fails > 0 {
			nP, nK := 0, 0
			for w, n := range x.Why {
				if whyPMF.MatchString(w) {
					nP += n
				} else if whyKey.MatchString(w) {
					nK += n
				}
			}
			joinedElse := ""
			for at := range x.JoinAt {
				if x.FailAt[at] == 0 {
					joinedElse = at
				}
			}
			s := fmt.Sprintf("%s: %d times at %s", x.label(), x.Fails, topAt(x.FailAt))
			switch {
			case nP > 0:
				pmf = append(pmf, s)
			case nK > 0 && joinedElse != "" && x.Joins > 0:
				key = append(key, s+", but it works at "+joinedElse)
			case x.Fails >= 3 || x.Joins > 0:
				other = append(other, s+" ("+topWhy(x.Why)+")")
			}
		}
		if x.Off >= 5 {
			silent = append(silent, fmt.Sprintf("%s: %d times (%s)", x.label(), x.Off, nz(topWhy(x.Why), "no reason given")))
		}
		if n := x.Moves + x.Steers; n >= 10 && float64(n)/hours >= 2 {
			hop = append(hop, fmt.Sprintf("%s: %d changes", x.label(), n))
		}
	}
	few := func(l []string) string {
		if len(l) > 6 {
			l = append(l[:6:6], fmt.Sprintf("and %d more", len(l)-6))
		}
		return strings.Join(l, ". ") + "."
	}
	if len(pmf) > 0 {
		add("critical", "Devices are kept out because of protected logins (PMF)", few(pmf), "The box still counts the device as connected and refuses the new login, so it hangs on connecting. As a test, set WLAN > Sicherheit to WPA2 (CCMP) and turn off PMF there, the same on every box.")
	}
	if len(key) > 0 {
		add("critical", "One box refuses a password that works on another", few(key), "Type the Wi-Fi password in again on the box that refuses, and use the same security mode on all of them.")
	}
	if len(other) > 0 {
		add("warning", "The boxes report failed joins", few(other), "Look at the time and the box of each failure in the report.")
	}
	if len(silent) > 0 {
		add("warning", "The boxes drop devices that stop answering", few(silent), "Check the signal of these devices at that box. A good signal points to power saving in the device, a weak one to a device that hangs on from too far away.")
	}
	if len(hop) > 0 {
		add("warning", "Devices keep changing between boxes or bands", few(hop), "Turn off band steering and AP steering for a test, and lower the transmit power where two boxes overlap.")
	}
	for _, x := range sortedPolls(a.d.Polls) {
		if x.NoLogin {
			add("info", x.Name+" does not log who joins and leaves", "Its event log only holds failures, although devices are connected.", "Turn it on in the FRITZ!Box under System > Ereignisse, category WLAN. Without it, short drops of other devices stay invisible.")
		}
	}
}

func topAt(m map[string]int) string {
	var l []string
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return strings.Join(l, " and ")
}
