#!/usr/bin/env bash
set -euo pipefail
mkdir -p qa-results
python3 -u qa/xray-tun-fixture.py >qa-results/fixture.log 2>&1 &
fixture=$!
cleanup() {
  adb logcat -d -s IglaConnect IglaSpeed TunSpeed XrayRuntime TunSpeedProbe IglaScan ListQA AndroidRuntime >qa-results/logcat.txt || true
  adb shell dumpsys connectivity >qa-results/connectivity.txt || true
  adb shell dumpsys meminfo pro.igla.vpn >qa-results/meminfo.txt || true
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
adb install -r qa-probe/build/outputs/apk/debug/qa-probe-debug.apk
adb shell appops set pro.igla.vpn ACTIVATE_VPN allow
adb shell appops set pro.igla.vpn ACTIVATE_PLATFORM_VPN allow || true
adb shell pm grant pro.igla.vpn android.permission.POST_NOTIFICATIONS || true
adb logcat -c
set +e
timeout 360 adb shell am instrument -w -r -e class pro.igla.vpn.XrayTunSpeedTest pro.igla.vpn.test/androidx.test.runner.AndroidJUnitRunner | tee qa-results/instrumentation.txt
rc=$?
adb shell am force-stop pro.igla.vpn
timeout 360 adb shell am instrument -w -r -e class pro.igla.vpn.ProfileManagementTest pro.igla.vpn.test/androidx.test.runner.AndroidJUnitRunner | tee qa-results/list-instrumentation.txt
list_rc=$?
set -e
adb logcat -d -s XrayRuntime TunSpeedProbe TunSpeed IglaScan ListQA >qa-results/measurements.txt || true
cat qa-results/measurements.txt
cat qa-results/fixture.log
test "$rc" -eq 0
grep -F 'OK (1 test)' qa-results/instrumentation.txt
grep -F 'TUN sent=1048576 target=198.51.100.42' qa-results/fixture.log
grep -F 'TUN sent=1048576 target=2001:db8::42' qa-results/fixture.log
grep -F 'TUN target=198.51.100.42 path=/stall' qa-results/fixture.log

grep -F 'TLS TUN speed port=1081 bytes=262144' qa-results/fixture.log
grep -F 'TLS TUN speed timeout port=1082' qa-results/fixture.log

test "$list_rc" -eq 0
grep -F 'OK (1 test)' qa-results/list-instrumentation.txt
grep -F 'confirmed bad cleanup PASS' qa-results/measurements.txt
grep -F 'skip_speed=true' qa-results/measurements.txt

grep -F 'verified export scan PASS' qa-results/measurements.txt
grep -F 'mode=proxy system_vpn=false' qa-results/measurements.txt
grep -F 'mode=proxy speed=' qa-results/measurements.txt

grep -F 'bad rows retained PASS' qa-results/measurements.txt
grep -F 'PROXY_SPEED_AUTO Xray · прокси · загрузка' qa-results/measurements.txt
grep -F 'TLS_TUN_SPEED PASS' qa-results/measurements.txt
grep -F 'TLS_TUN_TIMEOUT PASS' qa-results/measurements.txt
