package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winPlat struct{}

func newPlatform() Platform { return &winPlat{} }

var (
	wlanapi     = windows.NewLazySystemDLL("wlanapi.dll")
	pOpen       = wlanapi.NewProc("WlanOpenHandle")
	pEnum       = wlanapi.NewProc("WlanEnumInterfaces")
	pQuery      = wlanapi.NewProc("WlanQueryInterface")
	pBss        = wlanapi.NewProc("WlanGetNetworkBssList")
	pScan       = wlanapi.NewProc("WlanScan")
	pFree       = wlanapi.NewProc("WlanFreeMemory")
	iphlp       = windows.NewLazySystemDLL("iphlpapi.dll")
	pIcmpCreate = iphlp.NewProc("IcmpCreateFile")
	pIcmpClose  = iphlp.NewProc("IcmpCloseHandle")
	pIcmpEcho   = iphlp.NewProc("IcmpSendEcho")

	wlanMu sync.Mutex
	wlanH  uintptr
)

var errLocation = errors.New("Windows is blocking Wi-Fi details. Turn on location access: Settings > Privacy & security > Location (Einstellungen > Datenschutz und Sicherheit > Standort), including \"Let desktop apps access your location\", then scan again")

func (*winPlat) Name() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer k.Close()
	b, _, _ := k.GetStringValue("CurrentBuildNumber")
	return "Windows (build " + b + ")"
}

func wlanErr(op string, r uintptr) error {
	if r == uintptr(windows.ERROR_ACCESS_DENIED) {
		return errLocation
	}
	return fmt.Errorf("%s: %w", op, syscall.Errno(r))
}

func wlanHandle() (uintptr, error) {
	wlanMu.Lock()
	defer wlanMu.Unlock()
	if wlanH != 0 {
		return wlanH, nil
	}
	if err := pOpen.Find(); err != nil {
		return 0, err
	}
	var ver uint32
	var h uintptr
	if r, _, _ := pOpen.Call(2, 0, uintptr(unsafe.Pointer(&ver)), uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, wlanErr("WlanOpenHandle", r)
	}
	wlanH = h
	return h, nil
}

type wlanIf struct {
	guid  windows.GUID
	state uint32
}

func wlanIfaces() (uintptr, []wlanIf, error) {
	h, err := wlanHandle()
	if err != nil {
		return 0, nil, err
	}
	var p unsafe.Pointer
	if r, _, _ := pEnum.Call(h, 0, uintptr(unsafe.Pointer(&p))); r != 0 {
		return 0, nil, wlanErr("WlanEnumInterfaces", r)
	}
	if p == nil {
		return h, nil, nil
	}
	defer pFree.Call(uintptr(p))
	n := *(*uint32)(p)
	var out []wlanIf
	for i := uint32(0); i < n && i < 16; i++ {
		e := unsafe.Add(p, 8+int(i)*532)
		out = append(out, wlanIf{*(*windows.GUID)(e), *(*uint32)(unsafe.Add(e, 528))})
	}
	// connected adapters first
	for i := range out {
		if out[i].state == 1 {
			out[0], out[i] = out[i], out[0]
			break
		}
	}
	return h, out, nil
}

func wlanQuery(h uintptr, g *windows.GUID, op uint32) ([]byte, uintptr) {
	var size uint32
	var p unsafe.Pointer
	r, _, _ := pQuery.Call(h, uintptr(unsafe.Pointer(g)), uintptr(op), 0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&p)), 0)
	if r != 0 || p == nil {
		return nil, r
	}
	defer pFree.Call(uintptr(p))
	return append([]byte(nil), unsafe.Slice((*byte)(p), size)...), 0
}

func (*winPlat) WifiLink() (Link, error) {
	h, ifs, err := wlanIfaces()
	if err != nil {
		if errors.Is(err, errLocation) {
			return Link{Present: true}, err
		}
		return Link{}, nil // no WLAN service: no adapter
	}
	if len(ifs) == 0 {
		return Link{}, nil
	}
	l := Link{Present: true}
	g := ifs[0].guid
	if ifs[0].state != 1 {
		return l, nil
	}
	l.Connected = true
	b, r := wlanQuery(h, &g, 7) // current_connection
	if r != 0 {
		return l, wlanErr("WlanQueryInterface", r)
	}
	parseConnAttrs(b, &l)
	if b, r := wlanQuery(h, &g, 8); r == 0 && len(b) >= 4 { // channel_number
		l.Channel = int(binary.LittleEndian.Uint32(b))
		if l.Band = "5 GHz"; l.Channel <= 14 {
			l.Band = "2.4 GHz"
		}
	}
	if b, r := wlanQuery(h, &g, 0x10000102); r == 0 && len(b) >= 4 { // rssi
		if v := int(int32(binary.LittleEndian.Uint32(b))); v < 0 {
			l.Signal = v
		}
	}
	return l, nil
}

func (*winPlat) WifiScan(trigger bool, _ time.Duration) ([]AP, error) {
	h, ifs, err := wlanIfaces()
	if err != nil {
		return nil, err
	}
	if len(ifs) == 0 {
		return nil, errors.New("no Wi-Fi adapter found in this computer")
	}
	g := ifs[0].guid
	if trigger {
		if r, _, _ := pScan.Call(h, uintptr(unsafe.Pointer(&g)), 0, 0, 0); r == uintptr(windows.ERROR_ACCESS_DENIED) {
			return nil, errLocation
		}
		time.Sleep(4 * time.Second)
	}
	var p unsafe.Pointer
	if r, _, _ := pBss.Call(h, uintptr(unsafe.Pointer(&g)), 0, 3, 0, 0, uintptr(unsafe.Pointer(&p))); r != 0 {
		return nil, wlanErr("WlanGetNetworkBssList", r)
	}
	if p == nil {
		return nil, nil
	}
	defer pFree.Call(uintptr(p))
	size := *(*uint32)(p)
	aps := parseBssList(unsafe.Slice((*byte)(p), size))
	if b, r := wlanQuery(h, &g, 7); r == 0 {
		var l Link
		parseConnAttrs(b, &l)
		for i := range aps {
			aps[i].Connected = aps[i].BSSID == l.BSSID
		}
	}
	return aps, nil
}

func (*winPlat) NetInfo() (NetInfo, error) {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_INCLUDE_PREFIX
	size := uint32(32 << 10)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return NetInfo{}, err
		}
	}
	var n NetInfo
	best := ^uint32(0)
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil || a.FirstUnicastAddress == nil || a.Ipv4Metric >= best {
			continue
		}
		gw := a.FirstGatewayAddress.Address.IP().To4()
		if gw == nil || gw.IsUnspecified() {
			continue
		}
		best = a.Ipv4Metric
		n = NetInfo{Iface: windows.UTF16PtrToString(a.FriendlyName), Gateway: gw.String(), OnWifi: a.IfType == 71,
			IP: a.FirstUnicastAddress.Address.IP().String(), PrefixLen: int(a.FirstUnicastAddress.OnLinkPrefixLength)}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			n.DNS = append(n.DNS, d.Address.IP().String())
		}
		if s := a.TransmitLinkSpeed / 1e6; !n.OnWifi && s > 0 && s < 1e6 {
			n.LinkMbit = int(s)
		}
		if a.Dhcpv4Server.Sockaddr != nil {
			n.DHCPServer = a.Dhcpv4Server.IP().String()
		}
	}
	if n.Iface == "" {
		return n, errors.New("not connected to any network")
	}
	return n, nil
}

func (*winPlat) Ping(ip string, timeout time.Duration) (float64, bool, error) {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return 0, false, nil
	}
	h, _, e := pIcmpCreate.Call()
	if h == 0 || h == ^uintptr(0) {
		return 0, false, fmt.Errorf("Windows ping unavailable: %w", e)
	}
	defer pIcmpClose.Call(h)
	data := []byte("wifidoctor-ping-")
	reply := make([]byte, 256)
	n, _, _ := pIcmpEcho.Call(h, uintptr(binary.LittleEndian.Uint32(v4)), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0,
		uintptr(unsafe.Pointer(&reply[0])), uintptr(len(reply)), uintptr(timeout.Milliseconds()))
	if n == 0 || binary.LittleEndian.Uint32(reply[4:]) != 0 {
		return 0, false, nil
	}
	ms := float64(binary.LittleEndian.Uint32(reply[8:]))
	if ms == 0 {
		ms = 0.5
	}
	return ms, true, nil
}

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func (*winPlat) ARP() (map[string]string, error) {
	o, err := hidden("arp", "-a").Output()
	if err != nil {
		return nil, err
	}
	return parseArpA(string(o)), nil
}

func reuseAddr(fd uintptr) error {
	windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_BROADCAST, 1)
	return windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
}

func openURL(u string) error {
	return hidden("rundll32", "url.dll,FileProtocolHandler", u).Start()
}

func openLocationSettings() error { return openURL("ms-settings:privacy-location") }

func dhcpHint() string {
	return "not checked: Windows refused the test, often because of the firewall"
}

func multicastCount(string) (uint64, bool) { return 0, false }

func (*winPlat) WifiLog(since time.Time) []string {
	q := fmt.Sprintf("*[System[(Level=1 or Level=2 or Level=3 or EventID=8001 or EventID=8003 or EventID=11004 or EventID=11005) and TimeCreated[@SystemTime>='%s']]]", since.UTC().Format("2006-01-02T15:04:05.000Z"))
	o, err := hidden("wevtutil", "qe", "Microsoft-Windows-WLAN-AutoConfig/Operational", "/q:"+q, "/c:120", "/rd:true", "/f:xml").Output()
	if err != nil {
		return nil
	}
	return parseWinEvents(string(o))
}
