package main

import (
	"os"
	"testing"
	"time"
)

func TestWinProbe(t *testing.T) {
	p := newPlatform()
	switch os.Getenv("P") {
	case "name":
		t.Log(p.Name())
	case "link":
		t.Log(p.WifiLink())
	case "scan":
		t.Log(p.WifiScan(false, 0))
	case "net":
		t.Log(p.NetInfo())
	case "ping":
		t.Log(p.Ping("127.0.0.1", time.Second))
	case "arp":
		t.Log(p.ARP())
	case "log":
		t.Log(p.WifiLog(time.Now()))
	}
}
