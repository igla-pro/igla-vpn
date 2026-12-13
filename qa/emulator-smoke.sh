#!/usr/bin/env bash
set -euo pipefail
mkdir -p qa-results
adb install -r qa-apk/app-debug.apk
adb shell am start -W -n pro.igla.vpn/.MainActivity
sleep 3
adb shell pidof pro.igla.vpn
adb exec-out screencap -p > qa-results/home-idle.png
adb shell uiautomator dump /sdcard/igla-window.xml
adb pull /sdcard/igla-window.xml qa-results/home-idle.xml
python3 - <<'PY'
import xml.etree.ElementTree as ET
root=ET.parse("qa-results/home-idle.xml")
text=" ".join(n.get("text","") for n in root.iter("node"))
assert "igLA" in text, text
assert ("Импорт" in text or "буфера" in text or "Добавить сервер" in text), text
PY
