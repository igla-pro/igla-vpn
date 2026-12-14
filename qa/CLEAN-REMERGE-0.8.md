# Clean remerge 0.8

Base: df70facfab99b1e7dea999d40d3fc681dfe30b54 (last pre-single-APK revision). Existing 0.7 branches remain untouched.

- Preserve the original Xray configuration and old outbound-first verification; separate the TUN gate from the outbound gate.
- Retain the shared speed implementation inside the app UID, the protected immutable AAR and existing test fixture. Legacy helper remains a comparison target only and is not required by the protected build.
- A check-only Xray session must register the socket protector; never invoke the unprotected static probe in the protected variant.
- No native rebuild. Use native-protected-v1; release signing must be verified.
- No claim of a fixed real server before independent positive control and Android runtime verification. Previous two-APK QA tested controlled Shadowsocks, not all real VLESS profiles.
