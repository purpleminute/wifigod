package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Outage is one internet drop as the router's own log tells it.
type Outage struct {
	Start, End int64 // End 0 = the log does not show when it came back
	Cause      string
}

var (
	outEnd = regexp.MustCompile(`(?i)^(internetverbindung wurde erfolgreich (hergestellt|erneuert)|internet connection (was )?(established|renewed) successfully|internet connection established)`)
	// The router checks a 5 GHz channel for radar before it uses it, at every start. That is not a radar hit.
	logRadarCheck = regexp.MustCompile(`(?i)zero wait dfs|bis die prüfung|until the (check|test)`)
	rePoP         = regexp.MustCompile(`(?i)(Breitband-PoP|Broadband PoP): [^,\s]+`)
)

func fritzTime(s string) (int64, bool) {
	t, err := time.ParseInLocation("02.01.06 15:04:05", s, time.Local)
	return t.UnixMilli(), err == nil
}

// lineOutages pairs each drop with the moment the connection was back. The log is newest first.
func lineOutages(l []string) (out []Outage) {
	var open *Outage
	for i := len(l) - 1; i >= 0; i-- {
		m := fbTime.FindStringSubmatch(l[i])
		if m == nil {
			continue
		}
		t, ok := fritzTime(m[1] + " " + m[2])
		if !ok {
			continue
		}
		s := m[3]
		switch {
		case outEnd.MatchString(s):
			if open != nil {
				open.End = t
				out = append(out, *open)
				open = nil
			}
		case logDSL.MatchString(s):
			if open == nil {
				if f := fbMore.FindStringSubmatch(s); f != nil { // "8 messages since", so it began earlier
					if x, ok := fritzTime(f[2]); ok {
						t = x
					}
				}
				open = &Outage{Start: t}
			}
			open.Cause = strings.TrimRight(fbMore.ReplaceAllString(s, ""), " .")
		}
	}
	if open != nil {
		out = append(out, *open)
	}
	return
}

// rateOutages: what happened this week counts, a single drop weeks ago does not explain today's trouble.
func rateOutages(l []Outage, now int64) (level, evidence string) {
	if len(l) == 0 {
		return "", ""
	}
	recent, total, unknown := 0, int64(0), 0
	for _, o := range l {
		if now-o.Start < 7*24*3600*1000 {
			recent++
		}
		if o.End > 0 {
			total += o.End - o.Start
		} else {
			unknown++
		}
	}
	last := l[len(l)-1]
	level = "info"
	if recent >= 3 {
		level = "critical"
	} else if recent > 0 {
		level = "warning"
	}
	evidence = fmt.Sprintf("%s in the log, %d of them in the last 7 days", plural(len(l), "drop"), recent)
	if total > 0 {
		evidence += ", " + dur(total) + " without internet in total"
	}
	evidence += fmt.Sprintf(". Latest: %s, ", ts(last.Start))
	if last.End > 0 {
		evidence += "back after " + dur(last.End-last.Start)
	} else {
		evidence += "the log does not show when it came back"
	}
	return level, evidence + " (" + last.Cause + ")."
}

// noLogins: devices are connected, but the box's log never says that one joined or left.
func (f *FritzInfo) noLogins() bool {
	n := len(f.Clients)
	for _, w := range f.WLAN {
		n += w.Clients
	}
	if n == 0 {
		return false
	}
	for _, e := range parseFritzLog(f.Log, "") {
		if e.Kind == "join" || e.Kind == "leave" || e.Kind == "rejoin" || e.Kind == "off" {
			return false
		}
	}
	return true
}

const loginLogPath = `System > Ereignisse > Zusätzliche WLAN-Informationen > "An- und Abmeldungen protokollieren"`

// osVersion turns "154.08.55" or "8.55" into 855.
func osVersion(s string) int {
	s, _, _ = strings.Cut(s, "-")
	p := strings.Split(s, ".")
	if len(p) < 2 {
		return 0
	}
	a, e1 := strconv.Atoi(p[len(p)-2])
	b, e2 := strconv.Atoi(p[len(p)-1])
	if e1 != nil || e2 != nil {
		return 0
	}
	return a*100 + b
}

// overrideFinding: newer boxes in the mixed WPA2+WPA3 mode send a second set of security
// data (RSN Override). Some devices stumble over it and then cannot join.
func (a *App) overrideFinding(add func(level, title, ev, fix string)) {
	var ev []string
	for _, p := range a.ownAPs() {
		if len(p.Override) > 0 {
			ev = append(ev, apName(p)+" sends it")
		}
	}
	if len(ev) == 0 {
		for _, f := range a.d.Fritz {
			v := osVersion(f.Firmware)
			for _, w := range f.WLAN {
				if w.Enabled && strings.Contains(w.Encryption, "WPA3") && v >= 850 && v < 2000 {
					ev = append(ev, fmt.Sprintf("%s runs FRITZ!OS %d.%02d with WPA2+WPA3, a combination that can use it", nz(f.Model, "The FRITZ! device"), v/100, v%100))
					break
				}
			}
		}
	}
	if len(ev) == 0 {
		return
	}
	trouble := false
	for _, e := range a.boxEvents() {
		trouble = trouble || e.Kind == "fail" || e.Kind == "uplink"
	}
	n, _ := a.outages("wifi")
	add(pick(trouble || n > 0, "warning", "info"), "RSN Override can keep devices out", strings.Join(ev, ". ")+".",
		"Only act if devices hang on connecting. As a test, set WLAN > Sicherheit to WPA2 (CCMP) on that box and restart it. If that cures it, you can go back to WPA2+WPA3 and untick \"RSN Override aktivieren\" on fritz.box/support.lua instead.")
}

// isRouter also holds while the laptop is in the guest network, where the router has another address.
func (f *FritzInfo) isRouter(gw string) bool { return f.IP == gw || f.DHCP["enabled"] == "1" }
