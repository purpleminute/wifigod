package main

import (
	"strings"
	"time"
)

const appVersion = "1.3.1"

// Missing / lost markers used in the ping series.
const (
	pingMissing = -2
	pingLost    = -1
)

// AP is one radio (BSSID) heard in a Wi-Fi scan.
type AP struct {
	SSID      string   `json:"ssid"`
	BSSID     string   `json:"bssid"`
	Signal    int      `json:"signal"` // dBm
	Freq      int      `json:"freq"`   // MHz
	Channel   int      `json:"channel"`
	Band      string   `json:"band"`
	Width     int      `json:"width"` // MHz, 0 = unknown
	Standard  string   `json:"standard"`
	Security  string   `json:"security"`
	AKMs      []string `json:"akms,omitempty"`
	PMF       string   `json:"pmf"` // off, optional, required, ""
	FT        bool     `json:"ft"`  // 802.11r advertised
	Util      int      `json:"util"`
	Stations  int      `json:"stations"`
	Connected bool     `json:"connected"`
	Vendor    string   `json:"vendor"`
	Own       bool     `json:"own"`
	Override  []string `json:"override,omitempty"` // login types in the RSN Override elements
}

// Link is this laptop's current Wi-Fi connection.
type Link struct {
	Present    bool    `json:"present"` // a Wi-Fi adapter exists
	Connected  bool    `json:"connected"`
	Iface      string  `json:"iface"`
	SSID       string  `json:"ssid"`
	BSSID      string  `json:"bssid"`
	Signal     int     `json:"signal"`
	Freq       int     `json:"freq"`
	Channel    int     `json:"channel"`
	Band       string  `json:"band"`
	TxRate     float64 `json:"txRate"`
	RxRate     float64 `json:"rxRate"`
	TxPackets  uint32  `json:"txPackets"`
	TxRetries  uint32  `json:"txRetries"`
	TxFailed   uint32  `json:"txFailed"`
	BeaconLoss uint32  `json:"beaconLoss"`
	PowerSave  int     `json:"powerSave"` // 0 unknown, 1 on, 2 off
}

// NetInfo describes how this laptop currently reaches the network.
type NetInfo struct {
	Iface      string   `json:"iface"`
	IP         string   `json:"ip"`
	PrefixLen  int      `json:"prefixLen"`
	Gateway    string   `json:"gateway"`
	DNS        []string `json:"dns"`
	DHCPServer string   `json:"dhcpServer"`
	OnWifi     bool     `json:"onWifi"`
	LinkMbit   int      `json:"linkMbit"` // speed of the LAN port, 0 = unknown or Wi-Fi
}

// Platform is everything that depends on the operating system.
type Platform interface {
	Name() string
	WifiLink() (Link, error)
	WifiScan(trigger bool, maxAge time.Duration) ([]AP, error)
	NetInfo() (NetInfo, error)
	// Ping returns the round trip in ms. err is only set when pinging itself is impossible.
	Ping(ip string, timeout time.Duration) (ms float64, ok bool, err error)
	ARP() (map[string]string, error)
	// WifiLog returns the operating system's own notes about joining and losing Wi-Fi, oldest first.
	WifiLog(since time.Time) []string
}

func freqToChannel(f int) (ch int, band string) {
	switch {
	case f == 2484:
		return 14, "2.4 GHz"
	case f >= 2412 && f <= 2472:
		return (f - 2407) / 5, "2.4 GHz"
	case f >= 5150 && f <= 5895:
		return (f - 5000) / 5, "5 GHz"
	case f >= 5925 && f <= 7125:
		return (f - 5950) / 5, "6 GHz"
	}
	return 0, ""
}

const avmOUIs = " 00040E 00150C 001A4F 001C4A 001F3F 0024FE 007AA4 04B4FE 0896D7 08B657 0C7274 0CC574 1C07DD 1C23A2 1CED6F 246511 249900 2C3AFD 2C91AB 3431C4 3481C4 34E1A9 3810D5 3C3712 3CA62F 444E6D 485D35 487F80 50E636 5C4979 60B58D 74427F 7CFF4D 802395 9476C3 989BCB 98A965 9CC7A6 B0F208 B4FC7D BC0543 C02506 C45510 C80E14 CCCE1E D012CB D424DD DC15C8 DC396F E00855 E0286D E8DF70 F0B014 "
const ubntOUIs = " 00156D 002722 0418D6 0CEA14 18E829 1C0B8B 1C6A1B 245A4C 24A43C 28704E 2CE5BD 44D9E7 58D61F 602232 682E3C 687251 68D79A 6C63F8 70A741 7483C2 74ACB9 74F92C 74FA29 784558 788A20 802AA8 847848 8C3066 8CEDE1 9041B2 942A6F 9C05D6 A4F8FF A89C6C AC8BA9 B4FBE4 CC35D9 D021F9 D489C1 D8B370 D8C262 DC9FDB E063DA E43883 F09FC2 F492BF F4E2C6 FCECDA "

// vendorOf recognises only the two brands that matter here. Access points
// derive extra BSSIDs by setting the "locally administered" bit, so for
// radios (bssid=true) that bit is ignored.
func vendorOf(mac string, bssid bool) string {
	h := strings.ToUpper(strings.NewReplacer(":", "", "-", "").Replace(mac))
	if len(h) != 12 {
		return ""
	}
	try := []string{h[:6]}
	if bssid {
		try = append(try, clearLocalBit(h[:6]))
	}
	for _, o := range try {
		if strings.Contains(avmOUIs, " "+o+" ") {
			return "FRITZ!"
		}
		if strings.Contains(ubntOUIs, " "+o+" ") {
			return "Ubiquiti"
		}
	}
	return ""
}

func clearLocalBit(oui string) string {
	const hex = "0123456789ABCDEF"
	n := strings.IndexByte(hex, oui[1])
	if n < 0 {
		return oui
	}
	return oui[:1] + string(hex[n&^2]) + oui[2:]
}

func isPrivateMAC(mac string) bool {
	if len(mac) < 2 {
		return false
	}
	return strings.ContainsRune("26aeAE", rune(mac[1]))
}
