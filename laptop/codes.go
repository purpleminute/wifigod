package main

import "fmt"

// Codes from the Wi-Fi standard (IEEE 802.11): why a box refused a device, and why a connection ended.
var statusText = map[int]string{1: "refused without a reason", 12: "refused by the box", 13: "login method not supported", 15: "wrong answer, usually a wrong password",
	16: "timeout", 17: "box is full", 18: "speeds do not match", 30: "refused for now, try again later (the box thinks the device is still connected)", 31: "protected management frames do not match",
	34: "signal too poor", 37: "request declined", 40: "invalid data", 41: "group cipher not accepted", 42: "pairwise cipher not accepted", 43: "login type (WPA2 or WPA3) not accepted",
	45: "security settings not accepted", 53: "stored key is no longer valid", 72: "login type not allowed", 77: "WPA3 group not supported", 82: "refused, the box suggests another one", 123: "unknown password identifier"}

func codeText(m map[int]string, c int) string {
	if c < 0 {
		return "code not readable"
	}
	return fmt.Sprintf("code %d, %s", c, nz(m[c], "rare, look it up"))
}
