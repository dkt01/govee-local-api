# H5086 WiFi analysis (Phase 1)

Device: Govee H5086, IP 192.168.0.202, MAC d0:c9:07:a2:93:c0. Analysis date 2026-12-02.
Raw evidence (gitignored): `research/data/captures/`.

## 1. Listening surface: none
- TCP connect sweep 1–65535: **no open ports**.
- No SSDP (1900), mDNS (5353), or Govee LAN API (UDP 4001 multicast scan / 4003 devStatus) responses.
- UDP is silently dropped (no ICMP port-unreachable), so UDP results are inconclusive, but nothing answered known probes.
- The Govee app offers no "LAN Control" toggle for this model.

## 2. Outbound traffic (ARP-MITM capture, `research/wifi/arp_mitm.py`)
Boot sequence seen: DHCP → ARP → DNS (via LAN resolver 192.168.0.110) → NTP → MQTT/TLS.

| Purpose | Name | Port |
|---|---|---|
| Cloud control | `aqm3wd1qlc3dy-ats.iot.us-east-1.amazonaws.com` (AWS IoT Core, ATS endpoint) | TCP 8883 (MQTT over TLS) |
| Time | `pool.ntp.org`, `time.google.com`, `ntp.aliyun.com` (queried every ~36 s until synced) | UDP 123 |

Nothing in plaintext, no LAN peers, no multicast/IGMP. A single long-lived TLS session carries all control traffic.

Note: forwarding traffic through the MITM host did not work reliably; the AP appears to drop frames whose source IP does not
match the sender MAC (anti-spoofing). Passive capture of app commands was abandoned, since the content is TLS-encrypted
anyway.

## 3. TLS characteristics
**Client (plug) ClientHello:** TLS 1.2; suites only `TLS_RSA_WITH_AES_{256,128}_CBC_SHA{256,}`;
extensions SNI, signature_algorithms (RSA PKCS#1 only), encrypt_then_mac, extended_master_secret, session_ticket.
The fingerprint matches an mbedTLS-based embedded stack.

**Server (AWS IoT) handshake** (checked with `openssl s_client`): presents `CN=*.iot.us-east-1.amazonaws.com`
issued by Amazon RSA 2048 M04, and **sends a CertificateRequest**. → **Mutual TLS**: the plug authenticates with a
per-device X.509 client certificate. We can neither impersonate the plug to AWS nor decrypt its traffic.

## 4. Server-certificate validation test (`research/wifi/tls_trust_test.py`)
The plug's DNS lookup for the AWS hostname was spoofed to this PC, which ran a TLS server with a self-signed
`*.iot.us-east-1.amazonaws.com` certificate.

Result (6 connection attempts over 4 min, all identical):
```
plug → ClientHello (SNI = AWS endpoint)
pc   → ServerHello, Certificate, ServerHelloDone
plug → FIN (32 ms later; no ClientKeyExchange, no alert) → RST
```
The plug rejects the certificate as soon as it receives it. **It validates the server certificate** (almost certainly
against a pinned Amazon root CA). It retries about every 60 s.

## 5. Firmware OTA path (cleartext HTTP?) — not present
Historically Govee devices checked firmware over **cleartext HTTP** to
`app.govee.com/device/rest/devices/v1/wifiCheckVersion`, returning a plain-HTTP `downloadUrl` (Include Security, 2025).
That would have let us pull the firmware image over the wire and analyse it (no teardown).

Tested with `research/wifi/ota_capture.py` (spoof `*.govee.com` → transparent HTTP/HTTPS proxy to the real servers):
the plug made **no `govee.com` requests at all**. Confirmed across all captures: the H5086 resolves exactly four names —
`aqm3wd1qlc3dy-ats.iot.us-east-1.amazonaws.com` and `pool.ntp.org` / `time.google.com` / `ntp.aliyun.com` — and nothing
else. No cleartext HTTP, no `app.govee.com`, no OTA endpoint on the wire.

→ The cleartext OTA flow does not apply to this device (Govee closed it post-disclosure). Firmware updates are commanded
over the encrypted MQTT channel. **There is no network-reachable way to obtain the firmware image without hardware access.**

## Conclusion
**Local WiFi control is not possible with the stock firmware without hardware access, and the software-side WiFi
analysis is now exhausted.** Every avenue reachable over the network is locked:
mutual TLS to AWS, server cert pinned, no listening ports, no cleartext protocol, no OTA-over-HTTP. The plug only talks to AWS IoT over
mutually authenticated, server-validated TLS. A local broker would need either:
- the device's private key + client cert **and** a modified trusted-CA store, i.e. flash extraction and re-flashing via
  hardware (UART/SPI), which is out of scope (no teardown); or
- a firmware vulnerability (not pursued).

## 6. Android APK static analysis — blocked by packer
APK `com.govee.home` 7.8.01 (apkmirror). The shipped `classes.dex` (29 MB) decompiles to only ~5 classes, all
`Lvirbox/StubApp$...` reflection stubs. Zero occurrences of `govee`, `H5086`, `amazonaws`, `ptReal`, etc. in the dex —
the real code is **encrypted by Virbox** (commercial app protector, anti-debug/anti-emulator/anti-root) and decrypted in
memory at runtime by the obfuscated native lib `lib/arm64-v8a/libl68ae1757.so`.
→ Recovering the IoT-credential flow, `ptReal`/command schema, and schedule format from the app would require runtime
unpacking (rooted device/emulator + Frida/FART dump, defeating Virbox's protections). Not attempted; high effort.
The app's hardcoded config (`assets/config_*.properties`) only holds Govee's own account-API hosts
(`app2.govee.com`, `gapp.govee.com`, dev/qa variants) — the AWS IoT broker + device certs are fetched at runtime, not
stored in the app.

## 7. Dev/QA mode
`assets/config.properties` has `run_mode=qa`, but that only selects which Govee *backend* the **app** talks to; it does
not change the **plug's** firmware behaviour. A plug-side factory/dev mode (if one exists) would be gated behind the
encrypted MQTT channel, a BLE vendor opcode, or a hardware test pad — none network-reachable given the TLS lock. There is
no open port, cleartext protocol, or discovery service to coax into a broader-access mode. If a dev/diagnostic mode is
reachable at all without teardown, it would be over **BLE** (the egold555 notes show undocumented `33xx` vendor opcodes),
which is a Phase-2 (Bluetooth) investigation, not a WiFi one.

## NTP / clock angle (pending live confirmation)
`research/wifi/ntp_cert_test.py` presents a fake broker cert valid 1999–2099 (so the clock can't be the rejection reason)
while spoofing the plug's NTP to a chosen time. If the plug still drops the handshake after our Certificate, the block is
the CA-signature pin — independent of the clock — so NTP spoofing cannot open a local path. (Expected result; not yet run
on the device.)

Remaining routes:
1. **BLE local control via a WiFi-connected bridge.** An ESP32 running ESPHome as a Bluetooth proxy near the plug: HA ↔
   WiFi ↔ ESP32 ↔ BLE ↔ plug, fully local with no cloud. The BLE protocol is already partly documented (see Phase 2).
2. Cloud MQTT using the account's IoT credentials (push-based, but internet-dependent).
3. Official Govee cloud REST API v2 (simplest, rate-limited, internet-dependent).
