# Wi-Fi Doctor

Two tools that find out why a home Wi-Fi drops, and write a report that can be pasted into a chat with Claude. They only read from the network devices and change no settings on them.

| | `laptop/` (Linux, Windows) | `android/` |
|---|---|---|
| Job | Long-running monitor | Walking through the rooms |
| Records | Outages sorted into Wi-Fi, router, internet or DNS, own radios (channel, WPA mode, PMF), devices, second DHCP server, LAN link speed, FRITZ!Box log over TR-064, UniFi access point status over SSH | Radio in use every second, roaming, every stage of joining, signal per room, timed rejoin test |
| Built with | Go, one binary with a local web page on 127.0.0.1:8377 | Java and a local page, no libraries |

## Laptop

```
cd laptop
go test .
CGO_ENABLED=0 go build -o wifi-doctor .
./wifi-doctor          # or: ./wifi-doctor -demo
```

Usage is described in [laptop/README.txt](laptop/README.txt). For Windows, build with `GOOS=windows`.

## Android

Needs a JDK 17, `aapt`, `zipalign`, `apksigner` and `dalvik-exchange` (Debian and Ubuntu packages), an `android.jar` of API 34 and your own signing key.

```
cd android
node test/logic.test.js
./build.sh path/to/android.jar path/to/key.jks STOREPASS   # writes out/wifi-doctor.apk
```

The app targets API 28 on purpose: Android does not let apps with a newer target leave and rejoin the Wi-Fi, which the join test needs. An update only installs over an existing app when it is signed with the same key.

## Status

The laptop app has run on a real Linux laptop behind a FRITZ!Box. The FRITZ!Box login, the UniFi login, the Windows build and the Android app are only tested with simulated devices so far.

## Privacy

Reports leave out passwords, public addresses and the names of other networks, and shorten hardware addresses. They still contain device and room names, so do not commit reports, session files or signing keys. `.gitignore` covers the usual file names.
