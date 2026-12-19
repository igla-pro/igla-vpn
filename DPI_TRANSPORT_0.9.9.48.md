# igLA ratVPN 0.9.9.48 — параметры транспорта
Base: 0.9.9.47 (f4ac99c5c4e0a633bc1eb8231512cc0f61169b9c).
Existing locked native bundle: unchanged. No native library, dependency, CI workflow or signing change.

## Implementation
- DPI-01: global Xray TCP fragmentation packet selection, size and delay, and UDP Noise length/delay. Existing defaults preserved, off by default. sing-box uses existing TLS record fragmentation with default parameters only.
- DPI-02: individual profile editor; query parameters fragmentPackets, fragmentLength, fragmentInterval, noiseLength, noiseDelay and ech. Blank fields leave the subscription/default transport unchanged or remove an explicitly edited field. Persisted in the saved profile URL; export includes the fields; prior scan results for that profile invalidated; backup retained.
- DPI-03: Xray individual TLS/REALITY fragmentation; conservative UDP Noise on Hysteria2 and mKCP; declarative FinalMask allowlist (fragment, random noise, Salamander, mKCP legacy). No scripts, file paths, custom routing/listeners, arbitrary remote targets, or arbitrary JSON execution. Reject conflicting settings. Global REALITY fragmentation must be explicitly set per profile.
- DPI-04: inline ECHConfigList Base64 for ordinary TLS. Xray echConfigList; sing-box inline ECH CONFIGS PEM. No URL/DNS ECH discovery or unverified combinations.
- DPI-05: expanded XHTTP padding/session/sequence/uplink fields and XMUX options on Xray. Existing restriction on maxConcurrency and downloadSettings retained pending dedicated QA; routing metadata never imported as actual routing.
- DPI-06: mKCP basic numeric transport parameters and verified legacy masks; combined legacy header+seed not accepted without compatibility proof. Xray Hysteria2 Salamander added via FinalMask.
- Native API evidence: Xray-core pinned 676eaf66f8f0, infra/conf/transport_{finalmask,method,security,internet}.go and transport/internet/tls/ech.go; sing-box 45705f2fd5aaece9b64ee55802b5ec04e658c6a0 option/tls.go, common/tls/ech.go. Both are existing native build inputs.

## Remaining constraints / QA gates
- AmneziaWG is unavailable in the existing native bundle; not added.
- No claim about bypass rates, power or performance. No forced global obfuscation or background probes. Batch algorithm unchanged; profile options are part of the actual configuration.
- Settings through profile links survive export/restore; the existing subscription append policy can bring back the original provider profile as a separate entry after refresh. No silent overwrite of the edited profile.
- Targeted source review only. Build, unit tests, emulator runtime, native validation and signed APK: NOT RUN per AGENTS.md. Release requires explicit external QA. Verify imported ranges, ECH actual handshakes, mKCP/Noise, XHTTP options and old profile regressions on the unchanged native SHA.
