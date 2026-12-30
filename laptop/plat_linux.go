package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/genetlink"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

type linuxPlat struct{}

func newPlatform() Platform { return linuxPlat{} }

func (linuxPlat) Name() string {
	b, _ := os.ReadFile("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Linux"
}

func wifiIface() string {
	m, _ := filepath.Glob("/sys/class/net/*/phy80211")
	first := ""
	for _, p := range m {
		n := filepath.Base(filepath.Dir(p))
		if first == "" {
			first = n
		}
		if st, _ := os.ReadFile("/sys/class/net/" + n + "/operstate"); strings.TrimSpace(string(st)) == "up" {
			return n
		}
	}
	return first
}

// nl80211 numbers, from linux/nl80211.h
const (
	cmdGetStation, cmdGetScan                  = 17, 32
	attrIfindex, attrMAC, attrStaInfo, attrBSS = 3, 6, 21, 47
	bssBSSID, bssFreq, bssCapa, bssIEs, bssMBM = 1, 2, 5, 6, 7
	bssStatus, bssSeenAgo, bssBeaconIEs        = 9, 10, 11
	staSignal, staTx, staTxPackets, staRetries = 7, 8, 10, 11
	staFailed, staRx, staBeaconLoss            = 12, 14, 18
	rateBitrate, rateBitrate32                 = 1, 5
)

func nlDump(cmd uint8, ifindex int) ([]genetlink.Message, error) {
	return nlAsk(cmd, ifindex, netlink.Request|netlink.Dump)
}

func powerSave(ifindex int) int {
	msgs, err := nlAsk(62, ifindex, netlink.Request) // NL80211_CMD_GET_POWER_SAVE
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		if ad, err := netlink.NewAttributeDecoder(m.Data); err == nil {
			for ad.Next() {
				if ad.Type() == 93 { // NL80211_ATTR_PS_STATE
					return 2 - int(ad.Uint32()&1)
				}
			}
		}
	}
	return 0
}

func nlAsk(cmd uint8, ifindex int, flags netlink.HeaderFlags) ([]genetlink.Message, error) {
	c, err := genetlink.Dial(nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	f, err := c.GetFamily("nl80211")
	if err != nil {
		return nil, err
	}
	ae := netlink.NewAttributeEncoder()
	ae.Uint32(attrIfindex, uint32(ifindex))
	d, err := ae.Encode()
	if err != nil {
		return nil, err
	}
	return c.Execute(genetlink.Message{Header: genetlink.Header{Command: cmd, Version: 1}, Data: d}, f.ID, flags)
}

type scanBSS struct {
	ap    AP
	ageMS uint32
	assoc bool
}

func decodeScan(data []byte) (*scanBSS, error) {
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return nil, err
	}
	var r *scanBSS
	for ad.Next() {
		if ad.Type() != attrBSS {
			continue
		}
		ad.Nested(func(n *netlink.AttributeDecoder) error {
			r = &scanBSS{}
			var ies, bies []byte
			var capa uint16
			for n.Next() {
				switch n.Type() {
				case bssBSSID:
					r.ap.BSSID = net.HardwareAddr(n.Bytes()).String()
				case bssFreq:
					r.ap.Freq = int(n.Uint32())
				case bssCapa:
					capa = n.Uint16()
				case bssIEs:
					ies = n.Bytes()
				case bssBeaconIEs:
					bies = n.Bytes()
				case bssMBM:
					r.ap.Signal = int(int32(n.Uint32())) / 100
				case bssStatus:
					r.assoc = n.Uint32() == 1
				case bssSeenAgo:
					r.ageMS = n.Uint32()
				}
			}
			if len(ies) == 0 {
				ies = bies
			}
			parseIEs(&r.ap, ies, capa&0x10 != 0)
			r.ap.Channel, r.ap.Band = freqToChannel(r.ap.Freq)
			r.ap.Vendor = vendorOf(r.ap.BSSID, true)
			r.ap.Connected = r.assoc
			return nil
		})
	}
	return r, ad.Err()
}

func decodeStation(data []byte, l *Link) error {
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		return err
	}
	rate := func(dst *float64) func(*netlink.AttributeDecoder) error {
		return func(n *netlink.AttributeDecoder) error {
			for n.Next() {
				switch n.Type() {
				case rateBitrate:
					if *dst == 0 {
						*dst = float64(n.Uint16()) / 10
					}
				case rateBitrate32:
					*dst = float64(n.Uint32()) / 10
				}
			}
			return nil
		}
	}
	for ad.Next() {
		switch ad.Type() {
		case attrMAC:
			l.BSSID = net.HardwareAddr(ad.Bytes()).String()
			l.Connected = true
		case attrStaInfo:
			ad.Nested(func(n *netlink.AttributeDecoder) error {
				for n.Next() {
					switch n.Type() {
					case staSignal:
						l.Signal = int(int8(n.Uint8()))
					case staTx:
						n.Nested(rate(&l.TxRate))
					case staRx:
						n.Nested(rate(&l.RxRate))
					case staTxPackets:
						l.TxPackets = n.Uint32()
					case staRetries:
						l.TxRetries = n.Uint32()
					case staFailed:
						l.TxFailed = n.Uint32()
					case staBeaconLoss:
						l.BeaconLoss = n.Uint32()
					}
				}
				return nil
			})
		}
	}
	return ad.Err()
}

func readScan(ifc *net.Interface) ([]scanBSS, error) {
	msgs, err := nlDump(cmdGetScan, ifc.Index)
	if err != nil {
		return nil, err
	}
	var out []scanBSS
	for _, m := range msgs {
		if b, err := decodeScan(m.Data); err == nil && b != nil {
			out = append(out, *b)
		}
	}
	return out, nil
}

func (linuxPlat) WifiLink() (Link, error) {
	n := wifiIface()
	if n == "" {
		return Link{}, nil
	}
	l := Link{Present: true, Iface: n}
	ifc, err := net.InterfaceByName(n)
	if err != nil {
		return l, err
	}
	msgs, err := nlDump(cmdGetStation, ifc.Index)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return l, err
	}
	for _, m := range msgs {
		if err := decodeStation(m.Data, &l); err != nil {
			return l, err
		}
	}
	if !l.Connected {
		return l, nil
	}
	l.PowerSave = powerSave(ifc.Index)
	bss, err := readScan(ifc)
	if err != nil {
		return l, err
	}
	for _, b := range bss {
		if b.ap.BSSID == l.BSSID {
			l.SSID, l.Freq, l.Channel, l.Band = b.ap.SSID, b.ap.Freq, b.ap.Channel, b.ap.Band
		}
	}
	return l, nil
}

func (linuxPlat) WifiScan(trigger bool, maxAge time.Duration) ([]AP, error) {
	n := wifiIface()
	if n == "" {
		return nil, errors.New("no Wi-Fi adapter found in this computer")
	}
	ifc, err := net.InterfaceByName(n)
	if err != nil {
		return nil, err
	}
	if trigger {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		if os.Geteuid() == 0 {
			if exec.CommandContext(ctx, "iw", "dev", n, "scan").Run() != nil {
				exec.CommandContext(ctx, "nmcli", "dev", "wifi", "rescan", "ifname", n).Run()
				time.Sleep(4 * time.Second)
			}
		} else {
			// Fails harmlessly when a scan ran a few seconds ago; the results below are then recent anyway.
			exec.CommandContext(ctx, "nmcli", "dev", "wifi", "rescan", "ifname", n).Run()
			time.Sleep(4 * time.Second)
		}
		cancel()
	}
	bss, err := readScan(ifc)
	if err != nil {
		return nil, err
	}
	var out []AP
	for _, b := range bss {
		if b.assoc || time.Duration(b.ageMS)*time.Millisecond <= maxAge {
			out = append(out, b.ap)
		}
	}
	return out, nil
}

func parseRoutes(r string) (iface, gw string) {
	best := int64(1 << 62)
	for _, l := range strings.Split(r, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		b, err := hex.DecodeString(f[2])
		metric, _ := strconv.ParseInt(f[6], 10, 64)
		if err != nil || len(b) != 4 || binary.LittleEndian.Uint32(b) == 0 || metric >= best {
			continue
		}
		best, iface, gw = metric, f[0], net.IPv4(b[3], b[2], b[1], b[0]).String()
	}
	return
}

func (linuxPlat) NetInfo() (NetInfo, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return NetInfo{}, err
	}
	var n NetInfo
	n.Iface, n.Gateway = parseRoutes(string(b))
	if n.Iface == "" {
		return n, errors.New("not connected to any network")
	}
	n.IP, n.PrefixLen = ifaceIPv4(n.Iface)
	if _, err := os.Stat("/sys/class/net/" + n.Iface + "/phy80211"); err == nil {
		n.OnWifi = true
	} else if b, err := os.ReadFile("/sys/class/net/" + n.Iface + "/speed"); err == nil {
		if v, _ := strconv.Atoi(strings.TrimSpace(string(b))); v > 0 {
			n.LinkMbit = v
		}
	}
	for _, p := range []string{"/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"} {
		if n.DNS = parseResolv(p); len(n.DNS) > 0 {
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if o, err := exec.CommandContext(ctx, "nmcli", "-t", "-f", "DHCP4", "dev", "show", n.Iface).Output(); err == nil {
		if m := regexp.MustCompile(`dhcp_server_identifier = ([\d.]+)`).FindSubmatch(o); m != nil {
			n.DHCPServer = string(m[1])
		}
	}
	return n, nil
}

func parseResolv(p string) (out []string) {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		w := strings.Fields(s.Text())
		if len(w) == 2 && w[0] == "nameserver" && !strings.HasPrefix(w[1], "127.") {
			out = append(out, w[1])
		}
	}
	return
}

var pingTime = regexp.MustCompile(`time[=<]([\d.]+)`)

func (linuxPlat) Ping(ip string, timeout time.Duration) (float64, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout+500*time.Millisecond)
	defer cancel()
	c := exec.CommandContext(ctx, "ping", "-n", "-c", "1", "-W", fmt.Sprintf("%.1f", timeout.Seconds()), ip)
	c.Env = append(os.Environ(), "LC_ALL=C")
	var stderr bytes.Buffer
	c.Stderr = &stderr
	o, err := c.Output()
	if m := pingTime.FindSubmatch(o); m != nil {
		v, _ := strconv.ParseFloat(string(m[1]), 64)
		return v, true, nil
	}
	if errors.Is(err, exec.ErrNotFound) {
		return 0, false, errors.New("the ping command is missing: install the package iputils-ping (Debian, Ubuntu, Mint) or iputils (Fedora, Arch)")
	}
	if s := stderr.String(); strings.Contains(s, "not permitted") {
		return 0, false, errors.New("this system does not let you use ping: " + strings.TrimSpace(s))
	}
	return 0, false, nil
}

func (linuxPlat) ARP() (map[string]string, error) {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) >= 6 && f[2] != "0x0" && f[3] != "00:00:00:00:00:00" {
			out[f[0]] = f[3]
		}
	}
	return out, nil
}

func reuseAddr(fd uintptr) error {
	unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
}

func openURL(u string) error { return exec.Command("xdg-open", u).Start() }

func openLocationSettings() error { return errors.New("only needed on Windows") }

func dhcpHint() string {
	return "not checked: Linux needs a permission for this test. Stop the app, run once: sudo setcap cap_net_bind_service+ep ./wifi-doctor"
}

// multicastCount is the number of broadcast and multicast packets received so far.
func multicastCount(iface string) (uint64, bool) {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/multicast")
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

var wifiLogLine = regexp.MustCompile(`(?i)deauth|disassoc|authenticat|associat|CTRL-EVENT-(DISCONNECTED|CONNECTED|ASSOC-REJECT|AUTH-REJECT|SSID-TEMP-DISABLED|REGDOM|BEACON-LOSS)|4-way|handshake|connection to .* lost|PM: suspend (entry|exit)|dhcp4.*(state changed|address=|timeout|timed out|fail|expire)|no-secrets|supplicant-timeout|ip-config-unavailable|activation: failed|roam`)

func (linuxPlat) WifiLog(since time.Time) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var o []byte
	for _, f := range []string{"short-iso-precise", "short-iso"} { // the first needs a newer systemd
		var err error
		if o, err = exec.CommandContext(ctx, "journalctl", "-q", "--no-pager", "-o", f, "--since", since.Format("2006-01-02 15:04:05"),
			"-n", "20000", "-t", "kernel", "-t", "wpa_supplicant", "-t", "iwd", "-t", "NetworkManager").Output(); err == nil {
			break
		}
	}
	var out []string
	for _, l := range strings.Split(string(o), "\n") {
		if wifiLogLine.MatchString(l) && !strings.Contains(l, "p2p-dev-") {
			out = append(out, l)
		}
	}
	return out
}
