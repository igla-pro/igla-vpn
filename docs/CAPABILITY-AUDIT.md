# Share-link capability audit

C04 / C05: the Parameters dialog now has a read-only differential audit. It removes one field at a time from an in-memory profile, recompiles through the selected adapter, and compares JSON structurally. It never edits the saved server or performs network requests. Nested fm/extra/xmux object leaves are checked within a 64-field, 8-level limit. VMess core identity fields and AmneziaWG are not audited. Global transport settings and VPN+ByeDPI lifecycle are separate.

Interpretation:
- CONFIG_CHANGED: generated JSON changes. Native support is NOT proven.
- NO_CONFIG_EFFECT: same JSON; may be default, alias, unused or silently dropped.
- BLOCKER: removing this field alone makes a rejected profile compile.
- DEPENDENCY: removing this field causes rejection.
- BASE_REJECTED: both configurations rejected; multiple blockers may remain.
- ERROR: audit could not determine status.

NativeCapabilityAuditTest: isolated instrumentation using synthetic loopback VLESS TLS only. sing-box calls Libbox.checkConfig; Xray starts/stops the native controller on a temporary authenticated loopback listener, no TUN and no requests. Baseline and invalid protocol controls are mandatory; unknown field, valid and invalid-type candidate pairs are logged. Native acceptance, even of an unknown field, is not proof of implementation. Actual effect needs a controlled peer / observable protocol behavior. Native test is NOT RUN. Run explicitly by class in an isolated dual single-APK QA build, not alongside live VPN tests. No native rebuild required.

Current explicit fix: FinalMask fragment interval alias for delay, conflicting values rejected. No claim that other native parameters are supported until test evidence exists.
