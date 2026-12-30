#!/bin/bash
# Builds wifi-doctor.apk with Debian/Ubuntu's android tools. Usage: ./build.sh android.jar keystore storepass
set -euo pipefail
cd "$(dirname "$0")"; unset JAVA_TOOL_OPTIONS _JAVA_OPTIONS
rm -rf out; mkdir -p out/classes
J=/usr/lib/jvm/java-17-openjdk-amd64/bin
$J/javac -nowarn -Xlint:-options --release 8 -cp "$1" -d out/classes src/app/wifidoctor/phone/*.java
dalvik-exchange --dex --min-sdk-version=24 --output=out/classes.dex out/classes
aapt package -f -M AndroidManifest.xml -S res -A assets -I "$1" -F out/u.apk
(cd out && aapt add u.apk classes.dex >/dev/null)
zipalign -f -p 4 out/u.apk out/a.apk
apksigner sign --ks "$2" --ks-pass "pass:$3" --out out/wifi-doctor.apk out/a.apk
apksigner verify --verbose --print-certs out/wifi-doctor.apk | head -8
