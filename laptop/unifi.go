package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type UniRadio struct {
	Band    string `json:"band"`
	Channel int    `json:"channel"`
	Width   int    `json:"width"`
	TxPower int    `json:"txPower"`
	Util    int    `json:"util"`    // % of time the channel is busy, -1 unknown
	SelfUse int    `json:"selfUse"` // % caused by this access point itself
}
type UniClient struct {
	Name   string `json:"name"`
	MAC    string `json:"mac"`
	Signal int    `json:"signal"`
	Band   string `json:"band"`
	SSID   string `json:"ssid"`
	Score  int    `json:"score"` // UniFi "satisfaction", -1 unknown
}
type UniFiInfo struct {
	Fetched   int64       `json:"fetched"`
	IP        string      `json:"ip"`
	Model     string      `json:"model"`
	Version   string      `json:"version"`
	UptimeSec int64       `json:"uptimeSec"`
	LANSpeed  int         `json:"lanSpeed"`
	Radios    []UniRadio  `json:"radios"`
	Clients   []UniClient `json:"clients"`
	RetryPct  float64     `json:"retryPct"` // -1 unknown
}

// fetchUniFi logs in to the access point and reads its status dump. It changes nothing.
func fetchUniFi(ip, user, pass string) (*UniFiInfo, error) {
	cfg := &ssh.ClientConfig{User: user, Timeout: 8 * time.Second,
		// Local device with a self-made key that nobody could compare against anything.
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Auth: []ssh.AuthMethod{ssh.Password(pass), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range a {
				a[i] = pass
			}
			return a, nil
		})}}
	c, err := ssh.Dial("tcp", net.JoinHostPort(ip, "22"), cfg)
	if err != nil {
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, errors.New("the access point rejected the login. It wants the device (SSH) login, which is not the same as the Ubiquiti account")
		}
		return nil, fmt.Errorf("could not reach the access point by SSH: %w", err)
	}
	defer c.Close()
	t := time.AfterFunc(20*time.Second, func() { c.Close() })
	defer t.Stop()
	s, err := c.NewSession()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	b, err := s.Output("mca-dump")
	if err != nil {
		return nil, fmt.Errorf("the access point did not return its status: %w", err)
	}
	return parseMCA(b, ip)
}

type obj = map[string]any

func num(o obj, keys ...string) float64 {
	for _, k := range keys {
		switch v := o[k].(type) {
		case float64:
			return v
		case string:
			var f float64
			if _, err := fmt.Sscan(v, &f); err == nil {
				return f
			}
		}
	}
	return -1
}
func str(o obj, keys ...string) string {
	for _, k := range keys {
		if v, ok := o[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}
func list(o obj, k string) (out []obj) {
	a, _ := o[k].([]any)
	for _, x := range a {
		if m, ok := x.(obj); ok {
			out = append(out, m)
		}
	}
	return
}

func uniBand(r string) string {
	switch r {
	case "ng":
		return "2.4 GHz"
	case "na":
		return "5 GHz"
	case "6e":
		return "6 GHz"
	}
	return r
}

// parseMCA copies only a fixed set of fields, so nothing secret in the dump is kept.
func parseMCA(b []byte, ip string) (*UniFiInfo, error) {
	var o obj
	if err := json.Unmarshal(b, &o); err != nil {
		return nil, errors.New("the access point answered with something that is not a status dump")
	}
	u := &UniFiInfo{Fetched: time.Now().UnixMilli(), IP: ip, Model: str(o, "model_display", "model"), Version: str(o, "version"),
		UptimeSec: int64(num(o, "uptime")), LANSpeed: -1, RetryPct: -1}
	for _, i := range list(o, "if_table") {
		if v := int(num(i, "speed")); v > u.LANSpeed {
			u.LANSpeed = v
		}
	}
	chans := map[string]int{}
	var tx, retry float64
	for _, v := range list(o, "vap_table") {
		band := uniBand(str(v, "radio"))
		if c := int(num(v, "channel")); c > 0 {
			chans[band] = c
		}
		if p, r := num(v, "tx_packets"), num(v, "tx_retries"); p > 0 && r >= 0 {
			tx, retry = tx+p, retry+r
		}
		for _, s := range list(v, "sta_table") {
			sig := int(num(s, "signal"))
			u.Clients = append(u.Clients, UniClient{Name: str(s, "hostname", "name"), MAC: str(s, "mac"), Signal: sig, Band: band, SSID: str(v, "essid"), Score: int(num(s, "satisfaction"))})
		}
	}
	if tx > 0 {
		u.RetryPct = 100 * retry / (tx + retry)
	}
	stats := map[string]obj{}
	for _, r := range list(o, "radio_table_stats") {
		stats[str(r, "name")] = r
	}
	for _, r := range list(o, "radio_table") {
		x := UniRadio{Band: uniBand(str(r, "radio")), Channel: int(num(r, "channel")), Width: int(num(r, "ht")), TxPower: int(num(r, "tx_power")), Util: -1, SelfUse: -1}
		at, _ := r["athstats"].(obj)
		if at == nil {
			at = stats[str(r, "name")]
		}
		if at != nil {
			x.Util = int(num(at, "cu_total"))
			if a, b := num(at, "cu_self_rx"), num(at, "cu_self_tx"); a >= 0 && b >= 0 {
				x.SelfUse = int(a + b)
			}
		}
		if x.Channel <= 0 {
			x.Channel = chans[x.Band]
		}
		u.Radios = append(u.Radios, x)
	}
	return u, nil
}
