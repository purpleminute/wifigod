package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	tickEvery = 2 * time.Second
	maxTicks  = 43200 // 24 hours
	failAfter = 3     // lost answers in a row before we call it an outage
)

type Target struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	IP     string    `json:"ip"`
	Kind   string    `json:"kind"` // router, ap, repeater, internet, device
	Series []float32 `json:"series"`
	streak int
}

// Spike is a slow answer of the router and what the radio was doing then.
type Spike struct {
	T       int64   `json:"t"`
	Ms      float32 `json:"ms"`
	Signal  int     `json:"signal"`
	Band    string  `json:"band"`
	Channel int     `json:"channel"`
	BSSID   string  `json:"bssid"`
	Scan    bool    `json:"scan"`
	Roam    bool    `json:"roam"`
}

const spikeMs = 50

type Failure struct {
	T   int64  `json:"t"`
	Err string `json:"err"`
}

type Event struct {
	Start  int64  `json:"start"`
	End    int64  `json:"end"` // 0 = still going
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
	Text   string `json:"text"`
}

type Device struct {
	IP      string   `json:"ip"`
	MAC     string   `json:"mac"`
	Name    string   `json:"name"`
	Vendor  string   `json:"vendor"`
	Model   string   `json:"model"`
	Version string   `json:"version"`
	Via     string   `json:"via"`
	First   int64    `json:"first"`
	Last    int64    `json:"last"`
	OldMACs []string `json:"oldMacs,omitempty"`
	Radio   string   `json:"radio,omitempty"` // only filled for the page
}

type SurveyNet struct {
	BSSID   string `json:"bssid"`
	SSID    string `json:"ssid"`
	Band    string `json:"band"`
	Channel int    `json:"channel"`
	Signal  int    `json:"signal"`
	Vendor  string `json:"vendor"`
}
type SurveyPoint struct {
	ID        int64       `json:"id"`
	Floor     string      `json:"floor"`
	Room      string      `json:"room"`
	X         float64     `json:"x"`
	Y         float64     `json:"y"`
	Connected bool        `json:"connected"`
	SSID      string      `json:"ssid"`
	BSSID     string      `json:"bssid"`
	Band      string      `json:"band"`
	Signal    int         `json:"signal"`
	MinSignal int         `json:"minSignal"`
	TxRate    float64     `json:"txRate"`
	PingAvg   float64     `json:"pingAvg"`
	Loss      float64     `json:"loss"` // percent, -1 = not measured
	OnCable   bool        `json:"onCable"`
	LinkMbit  int         `json:"linkMbit"` // LAN socket speed when on cable
	Nets      []SurveyNet `json:"nets"`
	Note      string      `json:"note"`
}
type Floor struct {
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
}
type SpeedResult struct {
	T          int64   `json:"t"`
	DownMbit   float64 `json:"downMbit"`
	UpMbit     float64 `json:"upMbit"`
	IdlePing   float64 `json:"idlePing"`
	LoadPing   float64 `json:"loadPing"`
	RouterIdle float64 `json:"routerIdle"`
	RouterLoad float64 `json:"routerLoad"`
	OnWifi     bool    `json:"onWifi"`
	Err        string  `json:"err,omitempty"`
}
type Settings struct {
	SSIDs   []string          `json:"ssids"`
	Answers map[string]string `json:"answers"`
}

// Data is everything that is saved to disk. Passwords are never in here.
type Data struct {
	Started   int64              `json:"started"`
	Ticks     []int64            `json:"ticks"`
	Targets   []*Target          `json:"targets"`
	Signal    []int16            `json:"signal"` // 0 = not on Wi-Fi
	OnCable   []bool             `json:"onCable"`
	Events    []Event            `json:"events"`
	DNSRuns   int                `json:"dnsRuns"`
	DNSFails  int                `json:"dnsFails"`
	PubFails  int                `json:"pubFails"` // same moments, public DNS server also failed
	DNSms     []float32          `json:"dnsMs"`
	Devices   map[string]*Device `json:"devices"`
	APs       []AP               `json:"aps"`
	APTime    int64              `json:"apTime"`
	Seen      map[string]AP      `json:"seen"` // every own radio seen this session
	WAN       *WANInfo           `json:"wan"`
	Fritz     []*FritzInfo       `json:"fritz"`
	FritzFail map[string]Failure `json:"fritzFail"` // last failed login per address
	UniFi     *UniFiInfo         `json:"unifi"`
	DHCP      *DHCPResult        `json:"dhcp"`
	WifiLog   []string           `json:"wifiLog"`
	Spikes    []Spike            `json:"spikes"`
	Scans     int                `json:"scans"`
	SeenN     map[string]int     `json:"seenN"`  // in how many scans each own radio was heard
	Missed    map[string]int     `json:"missed"` // scans in a row without it, while the same box's other band was strong
	Polls     map[string]*Poll   `json:"polls"`
	Stays     []Stay             `json:"stays"`
	StaysV    int                `json:"staysV"` // 0 = written by 1.3, which got the bands wrong
	Survey    []SurveyPoint      `json:"survey"`
	Floors    []Floor            `json:"floors"`
	Speed     []SpeedResult      `json:"speed"`
	Settings  Settings           `json:"settings"`
}

type App struct {
	mu        sync.Mutex
	d         Data
	plat      Platform
	link      Link
	linkErr   string
	net       NetInfo
	netErr    string
	pingErr   string
	scanErr   string
	cond      string // ok, wifi, router, internet, dns
	condEv    int
	devEv     map[string]int
	dnsBad    int
	webOK     bool // a web request worked although pings to the internet got lost
	lastTick  time.Time
	demo      bool
	mcastPeak int // broadcast packets per second, highest 10 s average
	mcastLast uint64
	mcastAt   time.Time
	mcastIf   string
	dir       string
	scanMu    sync.Mutex // one Wi-Fi scan at a time
	sweepMu   sync.Mutex
	busy      atomic.Bool  // a speed test is running
	scanning  atomic.Int64 // end of the latest scan in ms, MaxInt64 while one runs
	lastRoam  int64
	logins    map[string]*boxLogin // boxes being read again and again
	ev        []BoxEvent
	evKey     string // what ev was made from
	lastSSID  string
	settle    int64 // until then the laptop is still arriving in another network
	refresh   int   // read the addresses again on this many ticks
}

func newData() Data {
	return Data{StaysV: 1, Started: time.Now().UnixMilli(), Devices: map[string]*Device{}, Seen: map[string]AP{},
		Floors:   []Floor{{Name: "Ground floor"}},
		Settings: Settings{Answers: map[string]string{}},
		Targets: []*Target{{ID: "router", Name: "Router", Kind: "router"},
			{ID: "cf", Name: "Internet (Cloudflare)", IP: "1.1.1.1", Kind: "internet"},
			{ID: "goog", Name: "Internet (Google)", IP: "8.8.8.8", Kind: "internet"}}}
}

func newApp(p Platform, dir string) *App {
	a := &App{plat: p, dir: dir, cond: "ok", condEv: -1, devEv: map[string]int{}, d: newData()}
	if dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, "session.json")); err == nil {
			var d Data
			if json.Unmarshal(b, &d) == nil && d.Devices != nil && d.Seen != nil && len(d.Targets) > 0 && consistent(&d) {
				if d.Settings.Answers == nil {
					d.Settings.Answers = map[string]string{}
				}
				now := time.Now().UnixMilli()
				for i := range d.Events {
					if d.Events[i].End == 0 {
						d.Events[i].End = lastOr(d.Ticks, now)
					}
				}
				for _, p := range d.Polls { // the passwords were never saved
					p.Active = false
				}
				if d.StaysV == 0 {
					d.Stays, d.StaysV = nil, 1
					for _, f := range d.Fritz {
						f.Clients = nil // read again at the next login
					}
				}
				a.d = d
				a.addEvent(Event{Start: now, End: now, Kind: "start", Text: "Wi-Fi Doctor was started again. Nothing was measured since the last entry before this"})
			}
		}
	}
	return a
}

func consistent(d *Data) bool {
	n := len(d.Ticks)
	for _, t := range d.Targets {
		if len(t.Series) != n {
			return false
		}
	}
	return len(d.Signal) == n && len(d.OnCable) == n
}

func lastOr(t []int64, def int64) int64 {
	if len(t) == 0 {
		return def
	}
	return t[len(t)-1]
}

func (a *App) save() error {
	if a.dir == "" {
		return nil
	}
	a.mu.Lock()
	b, err := json.Marshal(&a.d)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(a.dir, "session.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(a.dir, "session.json"))
}

func (a *App) run(ctx context.Context) {
	every := func(d time.Duration, first bool, f func()) {
		go func() {
			if first {
				f()
			}
			t := time.NewTicker(d)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					f()
				}
			}
		}()
	}
	a.refreshNet()
	every(tickEvery, true, a.tick)
	every(10*time.Second, false, a.refreshNet)
	n := 0
	every(15*time.Second, true, func() { a.checkDNS(n); n++ })
	every(30*time.Second, true, a.checkWAN)
	every(2*time.Minute, true, func() { a.scan(true) })
	every(5*time.Minute, true, a.sweep)
	every(10*time.Minute, true, a.checkDHCP)
	every(time.Minute, true, a.readWifiLog)
	every(time.Minute, false, func() { a.save() })
}

func (a *App) refreshNet() {
	n, err := a.plat.NetInfo()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.netErr = err.Error() // keep the last known router, so an outage is still measured
		return
	}
	a.netErr = ""
	a.net = n
	if c, ok := multicastCount(n.Iface); ok {
		if sec := time.Since(a.mcastAt).Seconds(); a.mcastIf == n.Iface && c >= a.mcastLast && sec > 5 && sec < 30 {
			a.mcastPeak = max(a.mcastPeak, int(float64(c-a.mcastLast)/sec))
		}
		a.mcastLast, a.mcastAt, a.mcastIf = c, time.Now(), n.Iface
	}
	for _, t := range a.d.Targets {
		if t.ID == "router" && n.Gateway != "" {
			t.IP = n.Gateway
		}
	}
}

func (a *App) addEvent(e Event) int {
	a.d.Events = append(a.d.Events, e)
	return len(a.d.Events) - 1
}

// reachable: from the guest network the boxes and devices of the main network cannot answer.
func (a *App) reachable(t *Target) bool {
	if t.Kind == "router" || t.Kind == "internet" || a.net.IP == "" || a.net.PrefixLen <= 0 {
		return true
	}
	_, n, err := net.ParseCIDR(fmt.Sprintf("%s/%d", a.net.IP, a.net.PrefixLen))
	return err != nil || n.Contains(net.ParseIP(t.IP))
}

func (a *App) tick() {
	now := time.Now()
	a.mu.Lock()
	again := a.refresh > 0
	if again {
		a.refresh--
	}
	a.mu.Unlock()
	if again {
		a.refreshNet()
	}
	a.mu.Lock()
	type job struct{ ip string }
	jobs := make([]job, len(a.d.Targets))
	for i, t := range a.d.Targets {
		if a.reachable(t) {
			jobs[i] = job{t.IP}
		}
	}
	a.mu.Unlock()

	res := make([]float32, len(jobs))
	var perr error
	var pmu sync.Mutex
	var wg sync.WaitGroup
	for i, j := range jobs {
		if j.ip == "" {
			res[i] = pingMissing
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ms, ok, err := a.plat.Ping(j.ip, time.Second)
			switch {
			case err != nil:
				pmu.Lock()
				perr = err
				pmu.Unlock()
				res[i] = pingMissing
			case ok:
				res[i] = float32(ms)
			default:
				res[i] = pingLost
			}
		}()
	}
	link, lerr := a.plat.WifiLink()
	wg.Wait()

	// Some networks block pings to the internet. Before calling it an outage, try a real web request.
	a.mu.Lock()
	suspect, routerOK := 0, false
	for i, t := range a.d.Targets {
		if i < len(res) && t.Kind == "internet" && res[i] == pingLost && t.streak >= failAfter-1 {
			suspect++
		}
		if i < len(res) && t.Kind == "router" && res[i] != pingLost {
			routerOK = true
		}
	}
	a.mu.Unlock()
	webOK := !a.demo && routerOK && suspect >= 2 && httpCheck()

	a.mu.Lock()
	defer a.mu.Unlock()
	a.pingErr = ""
	if perr != nil {
		a.pingErr = perr.Error()
	}
	a.linkErr = ""
	if lerr != nil {
		a.linkErr = lerr.Error()
	}
	a.webOK = webOK
	a.record(now, res, link, lerr != nil)
}

// record stores one round of measurements and updates outages. Caller holds the lock.
func (a *App) record(now time.Time, res []float32, link Link, linkUnknown bool) {
	ms := now.UnixMilli()
	if !a.lastTick.IsZero() && now.Round(0).Sub(a.lastTick.Round(0)) > 20*time.Second {
		a.closeAll(a.lastTick.UnixMilli())
		a.addEvent(Event{Start: a.lastTick.UnixMilli(), End: ms, Kind: "gap", Text: "This laptop was asleep or paused, nothing was measured"})
	}
	a.lastTick = now

	d := &a.d
	if len(d.Ticks) >= maxTicks {
		cut := maxTicks / 12
		d.Ticks = append([]int64(nil), d.Ticks[cut:]...)
		d.Signal = append([]int16(nil), d.Signal[cut:]...)
		d.OnCable = append([]bool(nil), d.OnCable[cut:]...)
		for _, t := range d.Targets {
			t.Series = append([]float32(nil), t.Series[cut:]...)
		}
	}
	changed := link.Connected && link.SSID != "" && a.lastSSID != "" && link.SSID != a.lastSSID
	oldSSID := a.lastSSID
	if link.Connected && link.SSID != "" {
		a.lastSSID = link.SSID
	}
	if changed {
		a.settle, a.refresh = ms+15000, 5
	}
	if ms < a.settle { // the new address takes a few seconds, which is no outage
		for i := range res {
			if res[i] == pingLost {
				res[i] = pingMissing
			}
		}
	}
	d.Ticks = append(d.Ticks, ms)
	inetBad, inetN, routerBad := 0, 0, false
	for i, t := range d.Targets {
		v := float32(pingMissing)
		if i < len(res) {
			v = res[i]
		}
		t.Series = append(t.Series, v)
		if v == pingLost {
			t.streak++
		} else {
			t.streak = 0
		}
		switch t.Kind {
		case "router":
			routerBad = t.streak >= failAfter
			if v > spikeMs && len(d.Spikes) < 5000 {
				sp := Spike{T: ms, Ms: v, Scan: ms-a.scanning.Load() < 3000}
				if a.net.OnWifi {
					sp.Signal, sp.Band, sp.Channel, sp.BSSID = link.Signal, link.Band, link.Channel, link.BSSID
					sp.Roam = ms-a.lastRoam < 5000 || a.link.BSSID != "" && a.link.BSSID != link.BSSID
				}
				d.Spikes = append(d.Spikes, sp)
			}
		case "internet":
			inetN++
			if t.streak >= failAfter {
				inetBad++
			}
		}
	}
	sig := int16(0)
	if link.Connected {
		sig = int16(link.Signal)
	}
	d.Signal = append(d.Signal, sig)
	d.OnCable = append(d.OnCable, !a.net.OnWifi)

	prev := a.link
	a.link = link
	if !changed && prev.Connected && link.Connected && prev.BSSID != "" && link.BSSID != "" && prev.BSSID != link.BSSID {
		a.lastRoam = ms
		a.addEvent(Event{Start: ms, End: ms, Kind: "roam", Text: fmt.Sprintf("Laptop switched from %s (%d dBm) to %s (%d dBm)", a.apLabel(prev.BSSID), prev.Signal, a.apLabel(link.BSSID), link.Signal)})
	}

	if !changed && !prev.Connected && link.Connected && a.cond == "wifi" {
		a.addEvent(Event{Start: ms, End: ms, Kind: "joined", Text: fmt.Sprintf("Laptop is back on the Wi-Fi through %s (%d dBm)", a.apLabel(link.BSSID), link.Signal)})
	}

	cond, text := "ok", ""
	switch {
	case a.net.OnWifi && !link.Connected && !linkUnknown && link.Present:
		cond, text = "wifi", "The laptop lost the Wi-Fi connection"
		if prev.Connected {
			text += fmt.Sprintf(" (last signal %d dBm)", prev.Signal)
		}
	case routerBad && a.net.OnWifi:
		cond, text = "router", fmt.Sprintf("Wi-Fi looked connected, but the router did not answer (signal %d dBm)", link.Signal)
	case routerBad:
		cond, text = "router", "The router did not answer over the cable"
	case inetN > 0 && inetBad == inetN && !a.webOK:
		cond, text = "internet", "The router answered, but the internet did not"
	case a.dnsBad >= 2:
		cond, text = "dns", "The connection worked, but website names could not be looked up (DNS)"
	}
	if cond != a.cond {
		if a.condEv >= 0 && a.condEv < len(d.Events) {
			d.Events[a.condEv].End = ms
		}
		a.condEv = -1
		if cond != "ok" {
			start := ms
			if cond == "router" || cond == "internet" { // began when the first answer was missing
				start -= int64((failAfter - 1) * int(tickEvery/time.Millisecond))
			}
			a.condEv = a.addEvent(Event{Start: start, Kind: cond, Text: text})
		}
		a.cond = cond
	}
	if changed {
		text := fmt.Sprintf("Laptop changed from \"%s\" to \"%s\" (%s, %d dBm)", oldSSID, link.SSID, a.apLabel(link.BSSID), link.Signal)
		n := len(d.Events) - 1
		if n >= 0 && d.Events[n].Kind == "wifi" && d.Events[n].End == ms && ms-d.Events[n].Start <= 30000 {
			d.Events[n].Kind, d.Events[n].Text = "network", text // the short gap belongs to the change
		} else {
			a.addEvent(Event{Start: ms, End: ms, Kind: "network", Text: text})
		}
	}
	for _, t := range d.Targets {
		if t.Kind != "ap" && t.Kind != "repeater" && t.Kind != "device" {
			continue
		}
		i, open := a.devEv[t.ID]
		bad := t.streak >= failAfter && cond != "wifi" && cond != "router" && !a.behindRouter(d.Devices[t.IP])
		if bad && !open {
			a.devEv[t.ID] = a.addEvent(Event{Start: ms - int64((failAfter-1)*int(tickEvery/time.Millisecond)), Kind: "device", Target: t.Name, Text: t.Name + " stopped answering while the router still worked"})
		} else if t.streak == 0 && open {
			d.Events[i].End = ms
			delete(a.devEv, t.ID)
		}
	}
	if len(d.Events) > 4000 && a.condEv < 0 && len(a.devEv) == 0 {
		d.Events = append([]Event(nil), d.Events[1000:]...)
	}
}

func (a *App) closeAll(ms int64) {
	for i := range a.d.Events {
		if a.d.Events[i].End == 0 {
			a.d.Events[i].End = ms
		}
	}
	a.cond, a.condEv, a.devEv = "ok", -1, map[string]int{}
	a.dnsBad = 0
	for _, t := range a.d.Targets {
		t.streak = 0
	}
	a.link = Link{}
}

func (a *App) apLabel(bssid string) string {
	for _, ap := range a.d.APs {
		if ap.BSSID == bssid {
			v := ap.Vendor
			if v == "" {
				v = "access point"
			}
			return fmt.Sprintf("%s %s %s", v, ap.Band, shortMAC(bssid))
		}
	}
	return shortMAC(bssid)
}

func shortMAC(m string) string {
	if len(m) == 17 {
		return "…" + m[12:]
	}
	return m
}

func (a *App) checkDNS(n int) {
	a.mu.Lock()
	srv := a.net.Gateway
	if len(a.net.DNS) > 0 && net.ParseIP(a.net.DNS[0]) != nil {
		srv = a.net.DNS[0]
	}
	demo, skip := a.demo, a.cond == "wifi" || a.cond == "router" || a.cond == "internet"
	a.mu.Unlock()
	if srv == "" || demo || skip {
		return
	}
	ms, ok := dnsCheck(srv, n)
	pubOK := true
	if !ok {
		_, pubOK = dnsCheck("1.1.1.1", n)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.d.DNSRuns++
	if ok {
		a.dnsBad = 0
		a.d.DNSms = append(a.d.DNSms, float32(ms))
		if len(a.d.DNSms) > 6000 {
			a.d.DNSms = append([]float32(nil), a.d.DNSms[1000:]...)
		}
	} else {
		a.d.DNSFails++
		a.dnsBad++
		if !pubOK {
			a.d.PubFails++
		}
	}
}

func (a *App) checkWAN() {
	a.mu.Lock()
	gw, demo := a.net.Gateway, a.demo
	a.mu.Unlock()
	if gw == "" || demo {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	w, err := fritzWAN(ctx, gw)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if o := a.d.WAN; o != nil && w.UptimeSec > 0 && w.UptimeSec+60 < o.UptimeSec {
		t := time.Now().UnixMilli() - w.UptimeSec*1000
		a.addEvent(Event{Start: t, End: t, Kind: "reconnect", Text: "The router dialled in to the internet again (its connection had dropped)"})
	}
	a.d.WAN = w
}

// sameBox tells whether two radios sit in one device: their addresses differ only at the ends.
func sameBox(a, b string) bool { return len(a) == 17 && len(b) == 17 && a[3:14] == b[3:14] }

// trackRadios notices a radio that disappears while the other band of the same box is still strong.
func (a *App) trackRadios(aps []AP) {
	d := &a.d
	if d.SeenN == nil {
		d.SeenN, d.Missed = map[string]int{}, map[string]int{}
	}
	d.Scans++
	now := map[string]AP{}
	for _, p := range aps {
		if !p.Own {
			continue
		}
		now[p.BSSID] = p
		d.SeenN[p.BSSID]++
		if d.Missed[p.BSSID] >= 2 {
			t := time.Now().UnixMilli()
			a.addEvent(Event{Start: t, End: t, Kind: "radio", Text: "Radio is back: " + apName(p)})
		}
		delete(d.Missed, p.BSSID)
	}
	for id, old := range d.Seen {
		if _, ok := now[id]; ok || old.Signal < -65 {
			continue
		}
		for _, p := range now {
			if p.Band != old.Band && p.Signal >= -65 && sameBox(id, p.BSSID) {
				d.Missed[id]++
				if d.Missed[id] == 2 {
					t := time.Now().UnixMilli()
					a.addEvent(Event{Start: t, End: t, Kind: "radiogone", Text: "Radio vanished: " + apName(old) + ", although the other band of the same box is still strong"})
				}
				break
			}
		}
	}
}

// readWifiLog fetches the system's Wi-Fi notes since the session began, at most one day back.
func (a *App) readWifiLog() {
	a.mu.Lock()
	since := time.UnixMilli(a.d.Started)
	a.mu.Unlock()
	if d := time.Now().Add(-24 * time.Hour); since.Before(d) {
		since = d
	}
	l := a.plat.WifiLog(since.Add(-time.Hour)) // the hour before helps too
	if len(l) > 3000 {
		l = l[len(l)-3000:]
	}
	if len(l) > 0 {
		a.mu.Lock()
		a.d.WifiLog = l
		a.mu.Unlock()
	}
}

func (a *App) isOwn(ssid string) bool {
	if ssid == "" {
		return false
	}
	if ssid == a.link.SSID {
		return true
	}
	for _, s := range a.d.Settings.SSIDs {
		if s == ssid {
			return true
		}
	}
	for _, f := range a.d.Fritz {
		for _, w := range f.WLAN {
			if w.Enabled && w.SSID == ssid { // a guest network that is off often has the same default name as a neighbour's
				return true
			}
		}
	}
	return false
}

func (a *App) scan(trigger bool) ([]AP, error) {
	if a.busy.Load() {
		return nil, nil
	}
	a.scanMu.Lock()
	defer a.scanMu.Unlock()
	return a.scanLocked(trigger, 60*time.Second)
}

func (a *App) scanLocked(trigger bool, age time.Duration) ([]AP, error) {
	if trigger {
		a.scanning.Store(math.MaxInt64)
	}
	aps, err := a.plat.WifiScan(trigger, age)
	if trigger {
		a.scanning.Store(time.Now().UnixMilli())
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		a.scanErr = err.Error()
		return nil, err
	}
	a.scanErr = ""
	// Remember the network the laptop uses, also for times when it is on the cable.
	if s := a.link.SSID; s != "" && !contains(a.d.Settings.SSIDs, s) {
		a.d.Settings.SSIDs = append(a.d.Settings.SSIDs, s)
	}
	for i := range aps {
		aps[i].Own = a.isOwn(aps[i].SSID)
		if aps[i].Own {
			// Settings such as channel and security as they are now, the signal as the best so far.
			x := aps[i]
			if o, ok := a.d.Seen[x.BSSID]; ok {
				x.Signal = max(x.Signal, o.Signal)
			}
			a.d.Seen[x.BSSID] = x
		}
	}
	a.trackRadios(aps)
	sort.Slice(aps, func(i, j int) bool { return aps[i].Signal > aps[j].Signal })
	a.d.APs, a.d.APTime = aps, time.Now().UnixMilli()
	return aps, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (a *App) sweep() {
	a.sweepMu.Lock()
	defer a.sweepMu.Unlock()
	a.mu.Lock()
	n, demo := a.net, a.demo
	a.mu.Unlock()
	if n.IP == "" || demo {
		return
	}
	ips := subnetHosts(n.IP, n.PrefixLen)
	poke(ips)
	arp, err := a.plat.ARP()
	if err != nil {
		return
	}
	in := map[string]bool{}
	for _, ip := range ips {
		in[ip] = true
	}
	var found []string
	for ip := range arp {
		if in[ip] {
			found = append(found, ip)
		}
	}
	sortIPs(found)
	names := reverseNames(n.Gateway, found)
	models := map[string][2]string{}
	for _, ip := range found {
		if vendorOf(arp[ip], false) == "FRITZ!" || ip == n.Gateway {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			m, fw := probeFritz(ctx, ip)
			cancel()
			if m != "" {
				models[ip] = [2]string{m, fw}
			}
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().UnixMilli()
	for _, ip := range found {
		a.noteDevice(ip, arp[ip], now)
		dev := a.d.Devices[ip]
		if v := names[ip]; v != "" {
			dev.Name = v
		}
		if m, ok := models[ip]; ok {
			dev.Model, dev.Version = m[0], m[1]
			if dev.Vendor == "" {
				dev.Vendor = "FRITZ!"
			}
		}
	}
	a.applyFritzHosts()
	a.autoWatch()
}

// noteDevice records who answers at an address. Caller holds the lock.
func (a *App) noteDevice(ip, mac string, now int64) {
	dev := a.d.Devices[ip]
	if dev == nil {
		dev = &Device{IP: ip, First: now}
		a.d.Devices[ip] = dev
	}
	// Two devices fighting over one address show up as an address that flips back and forth.
	if dev.MAC != "" && dev.MAC != mac && now-dev.Last < 30*60*1000 {
		if contains(dev.OldMACs, mac) {
			a.addEvent(Event{Start: now, End: now, Kind: "ipconflict", Text: "Two devices seem to use the same address " + ip})
		}
		if !contains(dev.OldMACs, dev.MAC) {
			dev.OldMACs = append(dev.OldMACs, dev.MAC)
		}
	}
	dev.MAC, dev.Last, dev.Vendor = mac, now, vendorOf(mac, false)
}

// behindRouter: the router answers for this address with its own hardware address, as it does for VPN clients.
func (a *App) behindRouter(x *Device) bool {
	gw := a.d.Devices[a.net.Gateway]
	return x != nil && gw != nil && x.IP != gw.IP && x.MAC != "" && x.MAC == gw.MAC
}

func (a *App) applyFritzHosts() {
	for _, f := range a.d.Fritz {
		if f.IP != a.net.Gateway {
			continue
		}
		for _, h := range f.Hosts {
			if d := a.d.Devices[h.IP]; d != nil && strings.EqualFold(d.MAC, h.MAC) {
				if h.Name != "" {
					d.Name = h.Name
				}
				switch h.Iface {
				case "802.11":
					d.Via = "Wi-Fi (FRITZ!)"
				case "Ethernet":
					d.Via = "LAN port"
				}
			}
		}
	}
}

func (a *App) autoWatch() {
	var ips []string
	for ip := range a.d.Devices {
		ips = append(ips, ip)
	}
	sortIPs(ips)
	for _, ip := range ips {
		d := a.d.Devices[ip]
		if a.behindRouter(d) {
			continue
		}
		if ip == a.net.Gateway {
			for _, t := range a.d.Targets {
				if t.ID == "router" && d.Model != "" {
					t.Name = "Router (" + d.Model + ")"
				}
			}
			continue
		}
		switch {
		case d.Vendor == "Ubiquiti":
			a.watch(ip, "Ubiquiti access point", "ap")
		case d.Vendor == "FRITZ!" && strings.Contains(strings.ToLower(d.Model+d.Name), "repeater"):
			n := d.Model
			if n == "" {
				n = "FRITZ!Repeater"
			}
			a.watch(ip, n, "repeater")
		}
	}
}

func (a *App) watch(ip, name, kind string) bool {
	if len(a.d.Targets) >= 10 {
		return false
	}
	same := 0
	for _, t := range a.d.Targets {
		if t.IP == ip {
			return true
		}
		if t.Name == name {
			same++
		}
	}
	if same > 0 {
		name += " " + ip[strings.LastIndex(ip, ".")+1:]
	}
	s := make([]float32, len(a.d.Ticks))
	for i := range s {
		s[i] = pingMissing
	}
	a.d.Targets = append(a.d.Targets, &Target{ID: ip, Name: name, IP: ip, Kind: kind, Series: s})
	return true
}

func (a *App) checkDHCP() {
	a.mu.Lock()
	ip, demo := a.net.IP, a.demo
	a.mu.Unlock()
	if ip == "" || demo {
		return
	}
	r := findDHCP(ip, "255.255.255.255", 68, 67, 3*time.Second)
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.OK || a.d.DHCP == nil || !a.d.DHCP.OK {
		a.d.DHCP = &r
	}
}

// measure takes one survey reading at the current spot (about 9 seconds).
func (a *App) measure(floor, room, note string, x, y float64) (SurveyPoint, error) {
	p := SurveyPoint{ID: time.Now().UnixMilli(), Floor: floor, Room: room, Note: note, X: x, Y: y, Loss: -1}
	a.refreshNet() // the cable may have been plugged in or out a moment ago
	a.scanMu.Lock()
	aps, serr := a.scanLocked(true, 12*time.Second)
	a.scanMu.Unlock()
	a.mu.Lock()
	gw := a.net.Gateway
	p.OnCable, p.LinkMbit = !a.net.OnWifi, a.net.LinkMbit
	a.mu.Unlock()
	var sum, n, lost, sent int
	var psum float64
	var last Link
	for i := 0; i < 12; i++ {
		l, err := a.plat.WifiLink()
		if err != nil && i == 0 && serr != nil && !p.OnCable {
			return p, err
		}
		if l.Connected && l.Signal < 0 {
			sum, n, last = sum+l.Signal, n+1, l
			if n == 1 || l.Signal < p.MinSignal {
				p.MinSignal = l.Signal
			}
		}
		if gw != "" {
			ms, ok, err := a.plat.Ping(gw, 800*time.Millisecond)
			if err == nil {
				sent++
				if ok {
					psum += ms
				} else {
					lost++
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	if n > 0 {
		p.Connected, p.Signal = true, int(math.Round(float64(sum)/float64(n)))
		p.SSID, p.BSSID, p.Band, p.TxRate = last.SSID, last.BSSID, last.Band, last.TxRate
	}
	if sent > 0 {
		p.Loss = 100 * float64(lost) / float64(sent)
		if sent > lost {
			p.PingAvg = psum / float64(sent-lost)
		}
	}
	for _, ap := range aps {
		if ap.Own {
			p.Nets = append(p.Nets, SurveyNet{ap.BSSID, ap.SSID, ap.Band, ap.Channel, ap.Signal, ap.Vendor})
		}
	}
	if n == 0 && len(p.Nets) == 0 && serr != nil && !p.OnCable {
		return p, serr
	}
	a.mu.Lock()
	a.d.Survey = append(a.d.Survey, p)
	a.mu.Unlock()
	a.save()
	return p, nil
}

func (a *App) speedTest() SpeedResult {
	a.busy.Store(true)
	defer a.busy.Store(false)
	a.mu.Lock()
	gw, wifi := a.net.Gateway, a.net.OnWifi
	a.mu.Unlock()
	r := SpeedResult{T: time.Now().UnixMilli(), OnWifi: wifi}
	avg := func(ip string, stop <-chan struct{}, n int) float64 {
		var s float64
		var k int
		for i := 0; i < n; i++ {
			select {
			case <-stop:
				i = n
				continue
			default:
			}
			if ms, ok, _ := a.plat.Ping(ip, time.Second); ok {
				s += ms
				k++
			}
			time.Sleep(200 * time.Millisecond)
		}
		if k == 0 {
			return 0
		}
		return s / float64(k)
	}
	never := make(chan struct{})
	r.IdlePing, r.RouterIdle = avg("1.1.1.1", never, 6), avg(gw, never, 6)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.LoadPing = avg("1.1.1.1", stop, 200) }()
	go func() { defer wg.Done(); r.RouterLoad = avg(gw, stop, 200) }()
	var err error
	r.DownMbit, err = transfer(false)
	if err == nil {
		r.UpMbit, err = transfer(true)
	}
	close(stop)
	wg.Wait()
	if err != nil {
		r.Err = "speed test failed: " + err.Error()
	}
	a.mu.Lock()
	a.d.Speed = append(a.d.Speed, r)
	a.mu.Unlock()
	return r
}

var speedURL, speedTime = "https://speed.cloudflare.com", 7 * time.Second

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { return len(b), nil }

// transfer runs 4 parallel streams against Cloudflare's public speed test for about 7 seconds.
func transfer(up bool) (float64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), speedTime)
	defer cancel()
	var total atomic.Int64
	var first atomic.Value
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				var req *http.Request
				if up {
					req, _ = http.NewRequestWithContext(ctx, "POST", speedURL+"/__up", &counter{io.LimitReader(zeros{}, 10e6), &total})
					req.ContentLength = 10e6
				} else {
					req, _ = http.NewRequestWithContext(ctx, "GET", speedURL+"/__down?bytes=25000000", nil)
				}
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					if ctx.Err() == nil {
						first.CompareAndSwap(nil, err.Error())
					}
					return
				}
				if res.StatusCode != 200 {
					res.Body.Close()
					first.CompareAndSwap(nil, "server said "+res.Status)
					return
				}
				if up {
					io.Copy(io.Discard, res.Body)
				} else {
					io.Copy(io.Discard, &counter{res.Body, &total})
				}
				res.Body.Close()
			}
		}()
	}
	wg.Wait()
	if e := first.Load(); e != nil && total.Load() < 1e6 {
		return 0, fmt.Errorf("%s", e)
	}
	return float64(total.Load()) * 8 / 1e6 / time.Since(t0).Seconds(), nil
}

type counter struct {
	r io.Reader
	n *atomic.Int64
}

func (c *counter) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n.Add(int64(n))
	return n, err
}
