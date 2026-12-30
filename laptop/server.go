package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

//go:embed ui
var uiFS embed.FS

func (a *App) handler(host string) http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(uiFS, "ui")
	mux.Handle("GET /", http.FileServerFS(sub))
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		mins := 30
		fmt.Sscan(r.URL.Query().Get("min"), &mins)
		writeJSON(w, a.state(mins))
	})
	mux.HandleFunc("GET /api/floors", func(w http.ResponseWriter, _ *http.Request) {
		a.mu.Lock()
		f := append([]Floor(nil), a.d.Floors...)
		a.mu.Unlock()
		writeJSON(w, f)
	})
	mux.HandleFunc("GET /api/report", func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		s := a.report()
		a.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if r.URL.Query().Get("download") != "" {
			w.Header().Set("Content-Disposition", `attachment; filename="wifi-report-`+time.Now().Format("2006-01-02-1504")+`.md"`)
		}
		w.Write([]byte(s))
	})
	post := func(path string, f func(r *http.Request) (any, error)) {
		mux.HandleFunc("POST /api/"+path, func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
			v, err := f(r)
			if err != nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			if v == nil {
				v = map[string]bool{"ok": true}
			}
			writeJSON(w, v)
		})
	}
	in := func(r *http.Request, v any) error { return json.NewDecoder(r.Body).Decode(v) }
	demoNo := errors.New("not available in the demo")

	post("scan", func(*http.Request) (any, error) { _, err := a.scan(true); return nil, err })
	post("sweep", func(*http.Request) (any, error) { a.sweep(); a.checkDHCP(); return nil, nil })
	post("speed", func(*http.Request) (any, error) {
		if a.demo {
			return nil, demoNo
		}
		if a.busy.Load() {
			return nil, errors.New("a speed test is already running")
		}
		r := a.speedTest()
		if r.Err != "" {
			return nil, errors.New(r.Err)
		}
		return r, nil
	})
	post("location", func(*http.Request) (any, error) { return nil, openLocationSettings() })
	type login struct {
		IP, User, Pass string
		Keep           bool // keep reading while the app runs
	}
	post("fritz", func(r *http.Request) (any, error) {
		var q login
		if err := in(r, &q); err != nil {
			return nil, err
		}
		if a.demo {
			return nil, demoNo
		}
		if !localIP(q.IP) {
			return nil, errors.New("enter the address of a device in the home network, for example 192.168.178.1")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
		defer cancel()
		c := newFritz(q.IP, strings.TrimSpace(q.User), q.Pass)
		f, err := fetchFritz(ctx, c, q.IP)
		if err != nil {
			a.mu.Lock()
			if a.d.FritzFail == nil {
				a.d.FritzFail = map[string]Failure{}
			}
			a.d.FritzFail[q.IP] = Failure{time.Now().UnixMilli(), err.Error()}
			a.mu.Unlock()
			return nil, err
		}
		a.mu.Lock()
		a.storeFritz(f)
		a.mu.Unlock()
		if q.Keep {
			a.followFritz(c, f)
		}
		a.save()
		return map[string]any{"model": f.Model, "log": len(f.Log), "problems": f.Problems}, nil
	})
	post("unifi", func(r *http.Request) (any, error) {
		var q login
		if err := in(r, &q); err != nil {
			return nil, err
		}
		if a.demo {
			return nil, demoNo
		}
		if !localIP(q.IP) {
			return nil, errors.New("enter the address of the access point, for example 192.168.178.20")
		}
		u, err := fetchUniFi(q.IP, strings.TrimSpace(q.User), q.Pass)
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		a.storeUniFi(u)
		a.mu.Unlock()
		if q.Keep {
			a.followUniFi(q.IP, strings.TrimSpace(q.User), q.Pass, u)
		}
		a.save()
		return map[string]any{"model": u.Model, "clients": len(u.Clients)}, nil
	})
	post("survey", func(r *http.Request) (any, error) {
		var q struct {
			Floor, Room, Note string
			X, Y              float64
		}
		if err := in(r, &q); err != nil {
			return nil, err
		}
		if a.busy.Load() {
			return nil, errors.New("wait until the speed test is finished")
		}
		return a.measure(q.Floor, strings.TrimSpace(q.Room), strings.TrimSpace(q.Note), q.X, q.Y)
	})
	post("survey/delete", func(r *http.Request) (any, error) {
		var q struct{ ID int64 }
		if err := in(r, &q); err != nil {
			return nil, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		for i, p := range a.d.Survey {
			if p.ID == q.ID {
				a.d.Survey = append(a.d.Survey[:i:i], a.d.Survey[i+1:]...)
				break
			}
		}
		return nil, nil
	})
	post("floor", func(r *http.Request) (any, error) {
		var q Floor
		if err := in(r, &q); err != nil {
			return nil, err
		}
		q.Name = strings.TrimSpace(q.Name)
		if q.Name == "" {
			return nil, errors.New("the floor needs a name")
		}
		if q.Image != "" && !strings.HasPrefix(q.Image, "data:image/") {
			return nil, errors.New("that file is not a picture")
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		for i := range a.d.Floors {
			if a.d.Floors[i].Name == q.Name {
				a.d.Floors[i].Image = q.Image
				return nil, nil
			}
		}
		a.d.Floors = append(a.d.Floors, q)
		return nil, nil
	})
	post("settings", func(r *http.Request) (any, error) {
		var q Settings
		if err := in(r, &q); err != nil {
			return nil, err
		}
		a.mu.Lock()
		if q.SSIDs != nil {
			a.d.Settings.SSIDs = q.SSIDs
		}
		for k, v := range q.Answers {
			a.d.Settings.Answers[k] = v
		}
		for i := range a.d.APs {
			a.d.APs[i].Own = a.isOwn(a.d.APs[i].SSID)
			if a.d.APs[i].Own {
				a.d.Seen[a.d.APs[i].BSSID] = a.d.APs[i]
			}
		}
		a.mu.Unlock()
		return nil, a.save()
	})
	post("watch", func(r *http.Request) (any, error) {
		var q struct {
			IP, Name string
			Remove   bool
		}
		if err := in(r, &q); err != nil {
			return nil, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if q.Remove {
			for i, t := range a.d.Targets {
				if t.IP == q.IP && t.Kind != "router" && t.Kind != "internet" {
					if e, ok := a.devEv[t.ID]; ok {
						a.d.Events[e].End = time.Now().UnixMilli()
						delete(a.devEv, t.ID)
					}
					a.d.Targets = append(a.d.Targets[:i:i], a.d.Targets[i+1:]...)
					break
				}
			}
			return nil, nil
		}
		if !localIP(q.IP) {
			return nil, errors.New("not an address in the home network")
		}
		if !a.watch(q.IP, nz(q.Name, q.IP), "device") {
			return nil, errors.New("at most 10 devices can be watched at once")
		}
		return nil, nil
	})
	post("reset", func(*http.Request) (any, error) {
		a.mu.Lock()
		if a.dir != "" { // keep the old session, never delete it
			old := filepath.Join(a.dir, "session.json")
			if _, err := os.Stat(old); err == nil {
				os.Rename(old, filepath.Join(a.dir, "session-"+time.Now().Format("2006-01-02-150405")+".json"))
			}
		}
		s, fl := a.d.Settings, a.d.Floors
		a.d = newData()
		a.d.Settings, a.d.Floors = s, fl
		a.cond, a.condEv, a.devEv, a.dnsBad, a.mcastPeak, a.lastTick, a.link = "ok", -1, map[string]int{}, 0, 0, time.Time{}, Link{}
		a.lastSSID, a.settle, a.refresh = "", 0, 0
		a.mu.Unlock()
		a.refreshNet()
		go a.sweep()
		return nil, nil
	})

	// Only this app's own page on this computer may talk to the app.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o := r.Header.Get("Origin")
		if r.Host != host || (o != "" && o != "http://"+host) || (r.Method == "POST" && r.Header.Get("X-WiFi-Doctor") != "1") {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data: blob:")
		mux.ServeHTTP(w, r)
	})
}

func localIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil && (ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

type chartSeries struct {
	Name string    `json:"name"`
	ID   string    `json:"id"`
	Kind string    `json:"kind"`
	IP   string    `json:"ip"`
	Ms   []float32 `json:"ms"`   // average per bucket, -2 = nothing measured, -1 = all lost
	Loss []float32 `json:"loss"` // percent, -2 = nothing measured
}

// state is what the page shows, with the series thinned out to at most 240 points.
func (a *App) state(mins int) map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	d := &a.d
	from := 0
	if mins > 0 && len(d.Ticks) > 0 {
		cut := d.Ticks[len(d.Ticks)-1] - int64(mins)*60000
		for from < len(d.Ticks) && d.Ticks[from] < cut {
			from++
		}
	}
	n := len(d.Ticks) - from
	size := max(1, (n+239)/240)
	var t []int64
	var sig []int
	var ser []chartSeries
	var stats []Stat
	for i := from; i < len(d.Ticks); i += size {
		t = append(t, d.Ticks[i])
		sum, c := 0, 0
		for _, s := range d.Signal[i:min(len(d.Ticks), i+size)] {
			if s != 0 {
				sum, c = sum+int(s), c+1
			}
		}
		if c > 0 {
			sum /= c
		}
		sig = append(sig, sum)
	}
	for _, g := range d.Targets {
		s := chartSeries{Name: g.Name, ID: g.ID, Kind: g.Kind, IP: g.IP}
		for i := from; i < len(g.Series); i += size {
			x := statOf(&Target{Series: g.Series[i:min(len(g.Series), i+size)]}, 0)
			ms, loss := float32(x.Avg), float32(x.LossPct)
			if x.Sent == 0 {
				ms, loss = pingMissing, pingMissing
			} else if x.LossPct == 100 {
				ms = pingLost
			}
			s.Ms, s.Loss = append(s.Ms, ms), append(s.Loss, loss)
		}
		ser = append(ser, s)
		stats = append(stats, statOf(g, from))
	}
	ev := d.Events
	if len(ev) > 100 {
		ev = ev[len(ev)-100:]
	}
	devs := []*Device{}
	var ips []string
	for ip := range d.Devices {
		ips = append(ips, ip)
	}
	sortIPs(ips)
	for _, ip := range ips {
		x := *d.Devices[ip]
		x.Radio = a.radioOf(&x)
		if a.behindRouter(&x) {
			x.Vendor, x.Via = "", "Answered by the router, probably a VPN client"
		}
		devs = append(devs, &x)
	}
	fr := []map[string]any{}
	for _, f := range d.Fritz {
		fr = append(fr, map[string]any{"ip": f.IP, "model": f.Model, "firmware": f.Firmware, "fetched": f.Fetched, "log": f.Log[:min(len(f.Log), 60)], "logTotal": len(f.Log), "problems": f.Problems})
	}
	last := int64(0)
	if !a.lastTick.IsZero() {
		last = a.lastTick.UnixMilli()
	}
	bev := a.boxEvents()
	tr := a.troubles(bev)
	mass := massDrops(bev)
	if len(bev) > 400 {
		bev = bev[len(bev)-400:]
	}
	if len(tr) > 100 {
		tr = tr[:100]
	}
	set := d.Settings
	set.Answers = map[string]string{}
	for k, v := range d.Settings.Answers {
		set.Answers[k] = v
	}
	return map[string]any{"version": appVersion, "demo": a.demo, "platform": a.plat.Name(), "started": d.Started, "lastTick": last, "measured": int64(len(d.Ticks)) * tickEvery.Milliseconds(),
		"cond": a.cond, "link": a.link, "linkErr": a.linkErr, "net": a.net, "netErr": a.netErr, "pingErr": a.pingErr, "scanErr": a.scanErr,
		"t": t, "signal": sig, "series": ser, "stats": stats, "events": append([]Event{}, ev...), "devices": devs, "aps": append([]AP{}, d.APs...), "apTime": d.APTime,
		"wan": d.WAN, "dhcp": d.DHCP, "fritz": fr, "unifi": d.UniFi, "survey": append([]SurveyPoint{}, d.Survey...), "speed": append([]SpeedResult{}, d.Speed...),
		"polls": sortedPolls(d.Polls), "boxEvents": bev, "troubles": tr, "mass": mass, "settings": set, "questions": questions, "findings": a.diagnose()}
}

// runningVersion asks whoever holds our port. Empty means it is not Wi-Fi Doctor.
func runningVersion(url string) string {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	r, err := c.Get(url + "api/state?min=10")
	if err != nil {
		return ""
	}
	defer r.Body.Close()
	var s struct {
		Version  string `json:"version"`
		Platform string `json:"platform"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 32<<20)).Decode(&s) != nil || s.Platform == "" {
		return ""
	}
	return nz(s.Version, "unknown")
}

func main() {
	demo := flag.Bool("demo", false, "show invented data instead of a real network")
	port := flag.Int("port", 8377, "local port")
	noOpen := flag.Bool("no-browser", false, "do not open the browser")
	rep := flag.String("report", "", "measure for this long, print the report and exit, e.g. -report 5m")
	flag.Parse()
	log.SetFlags(0)

	var a *App
	if *demo {
		a = newDemo()
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			home = "."
		}
		a = newApp(newPlatform(), filepath.Join(home, "WiFiDoctor"))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	if *rep != "" {
		dl, err := time.ParseDuration(*rep)
		if err != nil {
			log.Fatal("-report needs a time such as 5m")
		}
		a.run(ctx)
		select {
		case <-ctx.Done():
		case <-time.After(dl):
		}
		a.mu.Lock()
		fmt.Print(a.report())
		a.mu.Unlock()
		a.save()
		return
	}

	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	url := "http://" + addr + "/"
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		v := runningVersion(url)
		switch v {
		case appVersion:
			log.Printf("Wi-Fi Doctor %s is running already. Open %s in your browser.", v, url)
			if !*noOpen {
				openURL(url)
			}
		case "":
			log.Printf("Another program uses port %d. Close it, or start with -port %d.", *port, *port+1)
		default:
			log.Printf("NOT STARTED. This is version %s, but version %s is still running.\nClose the window of the old one or press Ctrl+C there, then start this one again.", appVersion, v)
			if runtime.GOOS == "linux" {
				log.Print("If you cannot find that window: pkill -x wifi-doctor")
			}
		}
		time.Sleep(4 * time.Second) // on Windows the window closes right after this
		os.Exit(1)
	}
	a.run(ctx)
	srv := &http.Server{Handler: a.handler(addr), ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	log.Printf("Wi-Fi Doctor %s is running.\n\n  Open %s in your browser.\n\nKeep this window open while measuring. Press Ctrl+C to stop.", appVersion, url)
	if !*noOpen {
		if err := openURL(url); err != nil {
			log.Print("The browser could not be opened automatically.")
		}
	}
	<-ctx.Done()
	if err := a.save(); err != nil {
		log.Print("Could not save the session: ", err)
	}
	log.Print("Stopped. The measurements are saved in the folder WiFiDoctor in your home folder.")
}
