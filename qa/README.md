# QA baseline for igLA VPN 0.7

Branch starts from 0.6 (9b178b906c6a8cdf5c372e3c803f4cbc8e5f5c17).
No production code changed. Synthetic credentials and reserved example.org are used; tests must not contact public VPN servers.

Run: bash gradlew testDebugUnitTest lintDebug
CI: QA regression and emulator. The QA APK has a temporary signing key and must NOT be installed over a user's signed APK. The production signing workflow remains unchanged outside this branch.
Emulator saves a real idle-home screenshot and UI hierarchy, not a mock. Compare with the 0.7 screenshot at the same screen size, locale and connection state. Active state, orientation, small-screen and accessibility checks remain to be added.
Unit suite tests actual 0.6 behavior; update baseline-specific JSON rejection test when valid JSON import is implemented. No test should assert success for unavailable features.

## 0.7 acceptance backlog (not executed)
| ID | Test | Expected |
| --- | --- | --- |
| Q01 | Clipboard explicit tap, empty/nontext, URI, Base64, JSON, subscription URL | No background reads; diagnostic; no new import form or file/QR input |
| Q02 | 4380 mixed profiles, duplicate and invalid lines | No truncation; counts and reasons; responsive list |
| Q03 | Edit, multiselect, move, delete/undo, refresh | Stable IDs, original list retained, manual edits survive update |
| Q04 | TXT/Base64/JSON export then reimport | Selected profiles round-trip without silent loss; explicit warning about secrets |
| Q05 | Availability scan all IDs including >12, cancellation and resume | Correct per-profile states; no skipped profiles marked bad |
| Q06 | Controlled download/upload server, configurable thresholds | Actual bytes and monotonic time; insufficient measurements marked unknown |
| Q07 | All supported engines, incompatible configuration | Explicit support matrix; validated config; no fake connected state |
| Q08 | VPN switches, crash, network changes | No direct client traffic on failure; recovery and clear status |
| Q09 | LAN HTTP/SOCKS proxy auth, Wi-Fi/USB, stop | Unauthorized rejected; client egress matches VPN; proxy shuts down |
| Q10 | Local WireGuard proof of concept | Route via selected engine; DNS/IPv6 verified; no leaks; no root assumption |
| Q11 | UI baseline comparison | Keep existing palette, landscape, logo, cards and dock; new controls fit |
| Q12 | Upgrade 0.6 to 0.7 with production key | Certificate matches, saved profiles persist |
| Q13 | Route/DNS settings, invalid JSON, secret logging | Validated behavior and no credential disclosure |
| Q14 | RAM/CPU/battery and speed | Measurements on real device; emulator is not performance evidence |

Coverage reporting, real-engine local-server fixtures, device tests and new-feature automation are pending until their implementations/interfaces exist. Do not count this checklist as passing tests.
