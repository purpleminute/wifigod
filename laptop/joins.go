package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Join is one attempt of this laptop to get onto a Wi-Fi, put together from the Linux system log.
type Join struct {
	T      int64  `json:"t"`
	BSSID  string `json:"bssid"`
	Freq   int    `json:"freq"`
	Own    bool   `json:"own"`
	Auth   int64  `json:"auth"`  // ms from the start until the box accepted the radio, -1 = never
	Assoc  int64  `json:"assoc"` // ... until associated
	Keys   int64  `json:"keys"`  // ... until the password handshake was done
	DHCP   int64  `json:"dhcp"`  // ... until an address arrived
	End    int64  `json:"end"`   // when the connection ended, 0 = still on or unknown
	Result string `json:"result"`
	EndWhy string `json:"endWhy"`
}

// Mark is a moment that explains a gap: suspend, resume, restart of the network service or of the laptop.
type Mark struct {
	T    int64
	Text string
}

var (
	jTime   = regexp.MustCompile(`^(\d{4}-\d\d-\d\dT\S+) \S+ ([\w.-]+)(?:\[(\d+)\])?: (.*)$`)
	jAuth   = regexp.MustCompile(`(?i)(?:trying to authenticate|: authenticate) with ([0-9a-f:]{17})`)
	jSSID   = regexp.MustCompile(`SSID='(.*)' freq=(\d+)`)
	jReason = regexp.MustCompile(`(?i)reason[:=] ?(\S+?)\)?$`)
	jLease  = regexp.MustCompile(`dhcp4 .*(state changed .*(new lease|bound)|address=\d)`)
	jFail   = regexp.MustCompile(`(?i)ASSOC-REJECT|AUTH-REJECT|SSID-TEMP-DISABLED|timed out|denied|4-way handshake failed|-> (timeout|fail)|ip-config-unavailable|no-secrets`)
)

func logTime(s string) (int64, bool) {
	for _, l := range []string{"2006-01-02T15:04:05.999999-0700", "2006-01-02T15:04:05-0700", time.RFC3339Nano} {
		if t, err := time.Parse(l, s); err == nil {
			return t.UnixMilli(), true
		}
	}
	return 0, false
}

// parseJoins reads the notes of kernel, wpa_supplicant and NetworkManager.
func parseJoins(lines []string, own func(string) bool) (joins []Join, marks []Mark) {
	var c *Join
	pid := ""
	finish := func(t int64, why string) {
		if c == nil {
			return
		}
		if c.Result == "" {
			switch {
			case c.DHCP >= 0:
				c.Result = "ok"
			case c.Keys >= 0:
				c.Result = "joined, no address seen in the log"
			case c.Assoc >= 0:
				c.Result = "failed at the password handshake"
			case c.Auth >= 0:
				c.Result = "failed at association"
			default:
				c.Result = "failed at authentication"
			}
		}
		c.End, c.EndWhy = t, why
		joins = append(joins, *c)
		c = nil
	}
	for _, l := range lines {
		m := jTime.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		t, ok := logTime(m[1])
		if !ok {
			continue
		}
		prog, text := m[2], m[4]
		low := strings.ToLower(text)
		if prog == "NetworkManager" && m[3] != "" {
			if pid != "" && pid != m[3] {
				marks = append(marks, Mark{t, "The network service of the laptop had been restarted, or the laptop itself"})
			}
			pid = m[3]
		}
		if strings.Contains(low, "pm: suspend entry") {
			marks = append(marks, Mark{t, "The laptop went to sleep"})
		} else if strings.Contains(low, "pm: suspend exit") {
			marks = append(marks, Mark{t, "The laptop woke up"})
		}
		if a := jAuth.FindStringSubmatch(text); a != nil {
			b := strings.ToLower(a[1])
			// The same attempt is noted by several programs. A retry at the same box within 3 s before any progress counts as one.
			if c == nil || c.BSSID != b || c.Keys >= 0 || t-c.T > 3000 {
				finish(t, "")
				c = &Join{T: t, BSSID: b, Auth: -1, Assoc: -1, Keys: -1, DHCP: -1, Own: true}
			}
			if s := jSSID.FindStringSubmatch(text); s != nil {
				c.Freq, _ = strconv.Atoi(s[2])
				c.Own = own(s[1])
			}
			continue
		}
		if c == nil {
			continue
		}
		set := func(v *int64) {
			if *v < 0 {
				*v = max(0, t-c.T)
			}
		}
		switch {
		case prog == "kernel" && strings.HasSuffix(low, ": authenticated"):
			set(&c.Auth)
		case prog == "kernel" && strings.HasSuffix(low, ": associated"), strings.Contains(low, "associated with "+c.BSSID):
			set(&c.Auth)
			set(&c.Assoc)
		case strings.Contains(text, "CTRL-EVENT-CONNECTED"):
			set(&c.Auth)
			set(&c.Assoc)
			set(&c.Keys)
		case c.Keys >= 0 && jLease.MatchString(text):
			set(&c.DHCP)
		case strings.Contains(text, "dhcp4") && jFail.MatchString(text), strings.Contains(low, "ip-config-unavailable"):
			if c.DHCP < 0 {
				c.Result = "no address from DHCP"
			}
		case strings.Contains(low, "deauthenticating from") && strings.Contains(low, "by local choice"), strings.Contains(text, "locally_generated=1"):
			finish(t, "laptop left by itself"+reason(text))
		case strings.Contains(low, "deauthenticated from"), strings.Contains(low, "disassociated from"):
			finish(t, "thrown off by the box"+reason(text))
		case strings.Contains(low, "connection to "+c.BSSID+" lost"):
			finish(t, "box no longer heard")
		case strings.Contains(text, "CTRL-EVENT-DISCONNECTED"):
			finish(t, "disconnected"+reason(text))
		}
	}
	if c != nil {
		finish(0, "")
	}
	return
}

func reason(s string) string {
	if m := jReason.FindStringSubmatch(strings.TrimSpace(s)); m != nil {
		return " (reason " + strings.TrimSuffix(m[1], ")") + ")"
	}
	return ""
}

func (j Join) failed() bool { return j.Result != "ok" && !strings.HasPrefix(j.Result, "joined,") }

// rawLines returns only the log lines that a table row cannot replace: those around failures.
func rawLines(lines []string, joins []Join) (out []string) {
	for _, l := range lines {
		keep := jFail.MatchString(l) || sysReject.MatchString(l) || sysKick.MatchString(l) || sysDHCP.MatchString(l)
		m := jTime.FindStringSubmatch(l)
		if m == nil {
			// Windows events and anything unknown are short already.
			out = append(out, l)
			continue
		}
		if t, ok := logTime(m[1]); ok && !keep {
			for _, j := range joins {
				if (j.failed() || strings.Contains(j.EndWhy, "thrown") || strings.Contains(j.EndWhy, "no longer")) && t >= j.T-1000 && t <= max(j.End, j.T+5000)+1000 && (t < j.T+10000 || j.End > 0 && t > j.End-3000) {
					keep = true
				}
			}
		}
		if keep {
			out = append(out, l)
		}
	}
	return
}

func (a *App) reportJoins(p func(string, ...any)) {
	d := &a.d
	if len(d.WifiLog) == 0 {
		return
	}
	joins, marks := parseJoins(d.WifiLog, a.isOwn)
	if len(joins) > 0 {
		p("\n## How this laptop joined the Wi-Fi (from its system log)")
		p("Milliseconds since the start of each attempt. - means that stage was not seen. This can start up to an hour before the app did.\n")
		p("| Time | Radio | Authenticated | Associated | Password done | Address | Result | Ended |\n|---|---|---|---|---|---|---|---|")
	}
	show := joins
	if len(show) > 60 {
		show = show[len(show)-60:]
		p("| ... | %d earlier attempts left out | | | | | | |", len(joins)-60)
	}
	ms := func(v int64) string {
		if v < 0 {
			return "-"
		}
		return fmt.Sprint(v)
	}
	for _, j := range show {
		r := "a network that is not marked as ours"
		if j.Own {
			ch, band := freqToChannel(j.Freq)
			r = strings.TrimSpace(fmt.Sprintf("%s %s ch %d %s", vendorOf(j.BSSID, true), band, ch, maskMAC(j.BSSID)))
		}
		end := ""
		if j.End > 0 {
			end = ts(j.End) + " " + j.EndWhy
		}
		p("| %s | %s | %s | %s | %s | %s | %s | %s |", ts(j.T), cell(r), ms(j.Auth), ms(j.Assoc), ms(j.Keys), ms(j.DHCP), j.Result, cell(end))
	}
	for _, m := range marks {
		p("- %s: %s", ts(m.T), m.Text)
	}
	raw := tidyLog(rawLines(d.WifiLog, joins))
	if len(raw) > 120 {
		raw = raw[len(raw)-120:]
	}
	if len(raw) == 0 {
		p("\nNo failed attempt, so the raw log lines are left out.")
		return
	}
	p("\nRaw log lines around failures and forced disconnects:\n```")
	for _, x := range raw {
		p("%s", strings.ReplaceAll(mask(jSSID.ReplaceAllString(x, "SSID=... freq=$2")), "```", "'''"))
	}
	p("```")
}
