# Native audit .95 (experimental)

- Explicit direct candidate count: 547. Candidate counts are not support or test results.
- Source inventory: 1,901 tagged declarations, including server-only, platform, duplicate and nested declarations; group/leaf name matches are only candidates. Inventory entries not mapped to a safe fixture are NOT_RUN, not called supported.
- Parser/startup and invalid type controls are separate from local payload cases; the latter use authenticated loopback SOCKS, an inner local protocol peer and unpredictable HTTP/UDP echo payload. No TUN, no external servers, no user profiles.
- Socket flags tested one at a time and together for payload compatibility. No packet capture, so effects remain unknown. Remote tests and TUN conditions require explicitly selected controlled endpoints and physical device. No arbitrary traffic sent.
- Core source pins: sing-box 45705f2fd5aaece9b64ee55802b5ec04e658c6a0; Xray 676eaf66f8f05d4d558ee7a74b4736623d3feeb9.
