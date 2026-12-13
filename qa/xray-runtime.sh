#!/usr/bin/env bash
set -euo pipefail
mkdir -p qa-results
python3 -u qa/xray-fixture.py >qa-results/fixture.log 2>&1 &
fixture=$!
cleanup() {
  adb logcat -d -s IglaConnect IglaSpeed XrayRuntime AndroidRuntime >qa-results/logcat.txt || true
  adb shell dumpsys meminfo pro.igla.vpn >qa-results/meminfo.txt || true
  adb shell dumpsys connectivity >qa-results/connectivity.txt || true
  kill "$fixture" 2>/dev/null || true
}
trap cleanup EXIT
for i in $(seq 1 30); do
  if grep -q 'fixture ready' qa-results/fixture.log; then break; fi
  kill -0 "$fixture"
  sleep 1
done
grep -q 'fixture ready' qa-results/fixture.log
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb shell appops set pro.igla.vpn ACTIVATE_VPN allow
adb shell appops set pro.igla.vpn ACTIVATE_PLATFORM_VPN allow || true
adb logcat -c
adb shell am instrument -w -r -e class pro.igla.vpn.XrayRuntimeTest pro.igla.vpn.test/androidx.test.runner.AndroidJUnitRunner | tee qa-results/instrumentation.txt
grep -F 'OK (1 test)' qa-results/instrumentation.txt
grep -q 'port=1081' qa-results/fixture.log
grep -q 'port=1082' qa-results/fixture.log
