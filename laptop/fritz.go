package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// FritzClient talks TR-064 / IGD, the documented interface of FRITZ! devices. It only reads.
type FritzClient struct {
	Base       string // http://192.168.178.1:49000
	User, Pass string
	http       *http.Client
	svc        map[string][2]string // short service name -> {type, control URL}
	Model      string
	Firmware   string
}

type descXML struct {
	System struct {
		Display string `xml:"Display"`
	} `xml:"systemVersion"`
	Device descDevice `xml:"device"`
}
type descDevice struct {
	Model    string       `xml:"modelName"`
	Friendly string       `xml:"friendlyName"`
	Services []descSvc    `xml:"serviceList>service"`
	Devices  []descDevice `xml:"deviceList>device"`
}
type descSvc struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

func newFritz(ip, user, pass string) *FritzClient {
	return &FritzClient{Base: "http://" + ip + ":49000", User: user, Pass: pass,
		http: &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil}}, svc: map[string][2]string{}}
}

func (f *FritzClient) load(ctx context.Context, path string) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", f.Base+path, nil)
	r, err := f.http.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("%s: %s", path, r.Status)
	}
	var d descXML
	if err := xml.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&d); err != nil {
		return err
	}
	if f.Model == "" {
		f.Model, f.Firmware = d.Device.Model, d.System.Display
		if f.Model == "" {
			f.Model = d.Device.Friendly
		}
	}
	prefix := ""
	if strings.HasPrefix(path, "/igd") {
		prefix = "igd:"
	}
	var walk func(descDevice)
	walk = func(x descDevice) {
		for _, s := range x.Services {
			p := strings.Split(s.Type, ":")
			if len(p) >= 2 {
				f.svc[prefix+p[len(p)-2]+":"+p[len(p)-1]] = [2]string{s.Type, s.Control}
			}
		}
		for _, c := range x.Devices {
			walk(c)
		}
	}
	walk(d.Device)
	return nil
}

var errFritzAuth = errors.New("the FRITZ! device rejected the user name or password")
var errNoService = errors.New("not supported by this device")

func (f *FritzClient) call(ctx context.Context, svc, action string, args ...string) (map[string]string, error) {
	s, ok := f.svc[svc]
	if !ok {
		return nil, errNoService
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="utf-8"?><s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:%s xmlns:u="%s">`, action, s[0])
	for i := 0; i+1 < len(args); i += 2 {
		b.WriteString("<" + args[i] + ">")
		xml.EscapeText(&b, []byte(args[i+1]))
		b.WriteString("</" + args[i] + ">")
	}
	fmt.Fprintf(&b, `</u:%s></s:Body></s:Envelope>`, action)
	do := func(auth string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "POST", f.Base+s[1], strings.NewReader(b.String()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
		req.Header.Set("SOAPAction", s[0]+"#"+action)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		return f.http.Do(req)
	}
	r, err := do("")
	if err != nil {
		return nil, err
	}
	if r.StatusCode == 401 && f.Pass != "" {
		ch := r.Header.Get("WWW-Authenticate")
		r.Body.Close()
		if r, err = do(digest(ch, "POST", s[1], f.User, f.Pass)); err != nil {
			return nil, err
		}
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if r.StatusCode == 401 {
		return nil, errFritzAuth
	}
	if r.StatusCode != 200 {
		if m := regexp.MustCompile(`<errorDescription>([^<]*)`).FindSubmatch(body); m != nil {
			return nil, fmt.Errorf("%s: %s", action, m[1])
		}
		return nil, fmt.Errorf("%s: %s", action, r.Status)
	}
	return soapArgs(body), nil
}

func soapArgs(b []byte) map[string]string {
	out := map[string]string{}
	d := xml.NewDecoder(bytes.NewReader(b))
	key := ""
	for {
		t, err := d.Token()
		if err != nil {
			return out
		}
		switch x := t.(type) {
		case xml.StartElement:
			key = ""
			if strings.HasPrefix(x.Name.Local, "New") {
				key = x.Name.Local
				out[key] = ""
			}
		case xml.CharData:
			if key != "" {
				out[key] += string(x)
			}
		case xml.EndElement:
			key = ""
		}
	}
}

func md5hex(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }

// digest answers an HTTP digest challenge (the only login FRITZ! devices offer here).
func digest(ch, method, uri, user, pass string) string {
	get := func(k string) string {
		if m := regexp.MustCompile(k + `="?([^",]*)"?`).FindStringSubmatch(ch); m != nil {
			return m[1]
		}
		return ""
	}
	realm, nonce := get("realm"), get(`nonce`)
	var r [8]byte
	rand.Read(r[:])
	cn, nc := hex.EncodeToString(r[:]), "00000001"
	ha1, ha2 := md5hex(user+":"+realm+":"+pass), md5hex(method+":"+uri)
	h := fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s"`, strings.ReplaceAll(user, `"`, `\"`), realm, nonce, uri)
	if get("qop") != "" {
		return h + fmt.Sprintf(`, response="%s", qop=auth, nc=%s, cnonce="%s", algorithm=MD5`, md5hex(ha1+":"+nonce+":"+nc+":"+cn+":auth:"+ha2), nc, cn)
	}
	return h + fmt.Sprintf(`, response="%s", algorithm=MD5`, md5hex(ha1+":"+nonce+":"+ha2))
}

// WANInfo needs no password.
type WANInfo struct {
	Checked   int64  `json:"checked"`
	Status    string `json:"status"`
	UptimeSec int64  `json:"uptimeSec"`
	LastError string `json:"lastError"`
	Link      string `json:"link"`
	Access    string `json:"access"`
	AddrKind  string `json:"addrKind"` // public, shared by provider (CGNAT), private (double NAT)
	DownKbit  int64  `json:"downKbit"`
	UpKbit    int64  `json:"upKbit"`
}

type FritzWLAN struct {
	Service    int    `json:"service"`
	Enabled    bool   `json:"enabled"`
	SSID       string `json:"ssid"`
	Channel    string `json:"channel"`
	Standard   string `json:"standard"`
	Encryption string `json:"encryption"`
	Band       string `json:"band"`
	Clients    int    `json:"clients"`
}

// WifiClient is a device on one radio of a FRITZ! box.
type WifiClient struct {
	MAC    string `json:"mac"`
	IP     string `json:"ip"`
	Band   string `json:"band"`
	Signal int    `json:"signal"` // percent, as FRITZ! reports it
	Mbit   int    `json:"mbit"`
	Width  int    `json:"width"`
}

func fritzBand(f, channel string) string {
	switch {
	case strings.HasPrefix(f, "24") || strings.HasPrefix(f, "2.4"):
		return "2.4 GHz"
	case strings.HasPrefix(f, "5"):
		return "5 GHz"
	case strings.HasPrefix(f, "6"):
		return "6 GHz"
	}
	if c := atoi64(channel); c > 14 {
		return "5 GHz"
	} else if c > 0 {
		return "2.4 GHz"
	}
	return "?"
}

type MeshLink struct {
	Device string `json:"device"`
	Via    string `json:"via"`
	Type   string `json:"type"`
	Role   string `json:"role"`
	RxMbit int    `json:"rxMbit"`
	TxMbit int    `json:"txMbit"`
}
type FritzHost struct {
	Name, IP, MAC, Iface string
	Active               bool
}
type FritzInfo struct {
	Fetched   int64             `json:"fetched"`
	IP        string            `json:"ip"`
	Model     string            `json:"model"`
	Firmware  string            `json:"firmware"`
	UptimeSec int64             `json:"uptimeSec"`
	DSL       map[string]string `json:"dsl,omitempty"`
	DSLErrors map[string]string `json:"dslErrors,omitempty"`
	WLAN      []FritzWLAN       `json:"wlan"`
	DHCP      map[string]string `json:"dhcp,omitempty"`
	Hosts     []FritzHost       `json:"hosts"`
	Clients   []WifiClient      `json:"clients"`
	Mesh      []MeshLink        `json:"mesh"`
	Log       []string          `json:"log"`
	Problems  []string          `json:"problems"`
}

func atoi64(s string) int64 { v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64); return v }

func fritzWAN(ctx context.Context, ip string) (*WANInfo, error) {
	f := newFritz(ip, "", "")
	if err := f.load(ctx, "/igddesc.xml"); err != nil {
		return nil, err
	}
	w := &WANInfo{Checked: time.Now().UnixMilli()}
	m, err := f.call(ctx, "igd:WANIPConnection:1", "GetStatusInfo")
	if err != nil {
		return nil, err
	}
	w.Status, w.LastError, w.UptimeSec = m["NewConnectionStatus"], m["NewLastConnectionError"], atoi64(m["NewUptime"])
	if m, err := f.call(ctx, "igd:WANIPConnection:1", "GetExternalIPAddress"); err == nil {
		w.AddrKind = addrKind(m["NewExternalIPAddress"])
	}
	if m, err := f.call(ctx, "igd:WANCommonInterfaceConfig:1", "GetCommonLinkProperties"); err == nil {
		w.Link, w.Access = m["NewPhysicalLinkStatus"], m["NewWANAccessType"]
		w.DownKbit, w.UpKbit = atoi64(m["NewLayer1DownstreamMaxBitRate"])/1000, atoi64(m["NewLayer1UpstreamMaxBitRate"])/1000
	}
	return w, nil
}

func (f *FritzClient) getPath(ctx context.Context, p string) ([]byte, error) {
	u, err := url.Parse(p)
	if err != nil {
		return nil, err
	}
	// Only the path is used, so the reply can never send us to another host.
	req, _ := http.NewRequestWithContext(ctx, "GET", f.Base+"/"+strings.TrimPrefix(u.RequestURI(), "/"), nil)
	r, err := f.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, errors.New(r.Status)
	}
	return io.ReadAll(io.LimitReader(r.Body, 8<<20))
}

func fetchFritz(ctx context.Context, f *FritzClient, ip string) (*FritzInfo, error) {
	if err := f.load(ctx, "/tr64desc.xml"); err != nil {
		return nil, fmt.Errorf("no answer from the FRITZ! interface at %s. In the FRITZ!Box, turn on Home Network > Network > Network Settings > \"Allow access for apps\" (Heimnetz > Netzwerk > Netzwerkeinstellungen > Zugriff für Anwendungen zulassen)", ip)
	}
	if f.User == "" {
		f.User = f.defaultUser(ctx)
	}
	info := &FritzInfo{Fetched: time.Now().UnixMilli(), IP: ip, Model: f.Model, Firmware: f.Firmware}
	m, err := f.call(ctx, "DeviceInfo:1", "GetInfo")
	if err != nil {
		return nil, err // wrong password: stop here so we don't trigger the login lock
	}
	info.UptimeSec = atoi64(m["NewUpTime"])
	if v := m["NewSoftwareVersion"]; v != "" {
		info.Firmware = v
	}
	miss := func(what string, err error) {
		if !errors.Is(err, errNoService) {
			info.Problems = append(info.Problems, what+": "+err.Error())
		}
	}
	if m, err := f.call(ctx, "DeviceInfo:1", "GetDeviceLog"); err == nil {
		info.Log = cleanLog(m["NewDeviceLog"])
	} else {
		miss("event log", err)
	}
	if m, err := f.call(ctx, "WANDSLInterfaceConfig:1", "GetInfo"); err == nil && m["NewStatus"] != "" {
		info.DSL = m
		if e, err := f.call(ctx, "WANDSLInterfaceConfig:1", "GetStatisticsTotal"); err == nil {
			info.DSLErrors = e
		}
	} else if err != nil {
		miss("DSL values", err)
	}
	f.readWLAN(ctx, info, miss)
	if m, err := f.call(ctx, "LANHostConfigManagement:1", "GetInfo"); err == nil {
		info.DHCP = map[string]string{"enabled": m["NewDHCPServerEnable"], "from": m["NewMinAddress"], "to": m["NewMaxAddress"], "dns": m["NewDNSServers"]}
	}
	f.readHosts(ctx, info, miss)
	return info, nil
}

func (f *FritzClient) readHosts(ctx context.Context, info *FritzInfo, miss func(string, error)) {
	if m, err := f.call(ctx, "Hosts:1", "X_AVM-DE_GetHostListPath"); err == nil {
		if b, err := f.getPath(ctx, m["NewX_AVM-DE_HostListPath"]); err == nil {
			info.Hosts = parseHosts(b)
		}
	} else {
		miss("device list", err)
	}
	if m, err := f.call(ctx, "Hosts:1", "X_AVM-DE_GetMeshListPath"); err == nil {
		if b, err := f.getPath(ctx, m["NewX_AVM-DE_MeshListPath"]); err == nil {
			info.Mesh = parseMesh(b)
		}
	} else {
		miss("mesh overview", err)
	}
}

// readWLAN reads every radio and the devices on it.
func (f *FritzClient) readWLAN(ctx context.Context, info *FritzInfo, miss func(string, error)) {
	for i := 1; i <= 5; i++ {
		s := fmt.Sprintf("WLANConfiguration:%d", i)
		m, err := f.call(ctx, s, "GetInfo")
		if err != nil {
			if !errors.Is(err, errNoService) {
				miss(s, err)
			}
			continue
		}
		w := FritzWLAN{Service: i, Enabled: m["NewEnable"] == "1", SSID: m["NewSSID"], Channel: m["NewChannel"],
			Standard: m["NewStandard"], Encryption: m["NewBeaconType"], Band: m["NewX_AVM-DE_FrequencyBand"]}
		// One question per device. The box also offers a complete list, but a real one answered
		// with the devices of all radios for each radio, which put every device on every band.
		band := fritzBand(w.Band, w.Channel)
		if w.Band == "unknown" { // the guest network can run on both bands, the box does not say which
			band = "guest"
		}
		if a, err := f.call(ctx, s, "GetTotalAssociations"); err == nil {
			w.Clients = int(atoi64(a["NewTotalAssociations"]))
			for k := 0; k < min(w.Clients, 64); k++ {
				c, err := f.call(ctx, s, "GetGenericAssociatedDeviceInfo", "NewAssociatedDeviceIndex", strconv.Itoa(k))
				if err != nil {
					break // somebody left while we were counting
				}
				info.Clients = append(info.Clients, WifiClient{MAC: strings.ToLower(c["NewAssociatedDeviceMACAddress"]), IP: c["NewAssociatedDeviceIPAddress"], Band: band,
					Signal: int(atoi64(c["NewX_AVM-DE_SignalStrength"])), Mbit: int(atoi64(c["NewX_AVM-DE_Speed"])), Width: int(atoi64(c["NewX_AVM-DE_ChannelWidth"]))})
			}
		}
		info.WLAN = append(info.WLAN, w)
	}
	info.Clients = settleBands(info.Clients)
}

// settleBands: a device named on several bands at once has no certain band.
func settleBands(l []WifiClient) (out []WifiClient) {
	at := map[string]int{}
	for _, c := range l {
		if i, ok := at[c.MAC]; ok && c.MAC != "" {
			if out[i].Band == "guest" { // the other entry knows more
				out[i] = c
			} else if out[i].Band != c.Band && c.Band != "guest" {
				out[i].Band = "band unknown"
			}
			continue
		}
		at[c.MAC] = len(out)
		out = append(out, c)
	}
	return
}

// defaultUser finds the user name FRITZ!OS made up for boxes that only ask for a password.
func (f *FritzClient) defaultUser(ctx context.Context) string {
	if m, err := f.call(ctx, "LANConfigSecurity:1", "X_AVM-DE_GetUserList"); err == nil {
		var l struct {
			U []struct {
				Last string `xml:"last_user,attr"`
				Name string `xml:",chardata"`
			} `xml:"Username"`
		}
		if xml.Unmarshal([]byte(m["NewX_AVM-DE_UserList"]), &l) == nil && len(l.U) > 0 {
			for _, u := range l.U {
				if u.Last == "1" {
					return u.Name
				}
			}
			return l.U[0].Name
		}
	}
	return "dslf-config"
}

func parseHosts(b []byte) (out []FritzHost) {
	var l struct {
		Item []struct {
			IP     string `xml:"IPAddress"`
			MAC    string `xml:"MACAddress"`
			Active string `xml:"Active"`
			Name   string `xml:"HostName"`
			Iface  string `xml:"InterfaceType"`
		} `xml:"Item"`
	}
	xml.Unmarshal(b, &l)
	for _, i := range l.Item {
		out = append(out, FritzHost{i.Name, i.IP, strings.ToLower(i.MAC), i.Iface, i.Active == "1"})
	}
	return
}

func parseMesh(b []byte) (out []MeshLink) {
	var t struct {
		Nodes []struct {
			UID    string `json:"uid"`
			Name   string `json:"device_name"`
			Role   string `json:"mesh_role"`
			Meshed bool   `json:"is_meshed"`
			Ifs    []struct {
				Links []struct {
					UID   string  `json:"uid"`
					Type  string  `json:"type"`
					State string  `json:"state"`
					N1    string  `json:"node_1_uid"`
					N2    string  `json:"node_2_uid"`
					Rx    float64 `json:"cur_data_rate_rx"`
					Tx    float64 `json:"cur_data_rate_tx"`
				} `json:"node_links"`
			} `json:"node_interfaces"`
		} `json:"nodes"`
	}
	if json.Unmarshal(b, &t) != nil {
		return nil
	}
	name, role := map[string]string{}, map[string]string{}
	for _, n := range t.Nodes {
		name[n.UID] = n.Name
		if n.Meshed {
			role[n.UID] = n.Role
		}
	}
	seen := map[string]bool{}
	for _, n := range t.Nodes {
		for _, i := range n.Ifs {
			for _, l := range i.Links {
				if l.State != "CONNECTED" || seen[l.UID] {
					continue
				}
				seen[l.UID] = true
				// node_1 is the side nearer the router
				out = append(out, MeshLink{Device: name[l.N2], Via: name[l.N1], Type: l.Type, Role: role[l.N2], RxMbit: int(l.Rx / 1000), TxMbit: int(l.Tx / 1000)})
			}
		}
	}
	return
}

var phoneLine = regexp.MustCompile(`(?i)rufnummer|telefon|telephon|phone number|anruf|\bcall\b|\bfax\b|\bsip\b`)

// A Wi-Fi line can mention a device called "Telefon".
var wlanLine = regexp.MustCompile(`^[\d.]+ [\d:]+ (\[[^\]]+\] )?WLAN`)

// cleanLog splits the event log and drops telephony lines, which contain phone numbers.
func cleanLog(s string) (out []string) {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && (!phoneLine.MatchString(l) || wlanLine.MatchString(l)) {
			out = append(out, l)
		}
	}
	return
}

// radioOf tells which box and band a device was on when that box was last read. Caller holds the lock.
func (a *App) radioOf(x *Device) string {
	if x.MAC == "" {
		return ""
	}
	if u := a.d.UniFi; u != nil {
		for _, c := range u.Clients {
			if strings.EqualFold(c.MAC, x.MAC) {
				return fmt.Sprintf("Ubiquiti %s, %d dBm", c.Band, c.Signal)
			}
		}
	}
	for _, f := range a.d.Fritz {
		for _, c := range f.Clients {
			if c.MAC == x.MAC {
				s := fmt.Sprintf("%s %s, signal %d %%", nz(f.Model, "FRITZ!"), c.Band, c.Signal)
				if c.Mbit > 0 {
					s += fmt.Sprintf(", %d Mbit/s", c.Mbit)
				}
				return s
			}
		}
	}
	return ""
}

func probeFritz(ctx context.Context, ip string) (model, fw string) {
	f := newFritz(ip, "", "")
	f.http.Timeout = 3 * time.Second
	if f.load(ctx, "/tr64desc.xml") != nil {
		return "", ""
	}
	return f.Model, f.Firmware
}
