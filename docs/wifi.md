# H5086 WiFi analysis (phase 1)

Device: Govee H5086 (plug "3"), IP 192.168.0.202, MAC d0:c9:07:a2:93:c0. Analysis
date: 2026-12-02. Raw evidence (not in git): `research/data/captures/`.

**Result:** there is no local WiFi control path for the stock firmware. Local control
uses BLE instead (see [`protocol.md`](protocol.md)).

## 1. Listening surface: none
- A TCP connect sweep of ports 1–65535 found **no open ports**.
- SSDP (1900), mDNS (5353) and the Govee LAN API (UDP 4001 multicast scan, 4003
  devStatus) gave no responses.
- The plug drops UDP and sends no ICMP port-unreachable. Thus the UDP results are not
  conclusive, but no known probe got an answer.
- The Govee app has no "LAN Control" switch for this model.

## 2. Outbound traffic (ARP-MITM capture, `research/wifi/arp_mitm.py`)
Boot sequence: DHCP → ARP → DNS (through the LAN resolver 192.168.0.110) → NTP → MQTT/TLS.

| Purpose | Name | Port |
|---|---|---|
| Cloud control | `aqm3wd1qlc3dy-ats.iot.us-east-1.amazonaws.com` (AWS IoT Core, ATS endpoint) | TCP 8883 (MQTT over TLS) |
| Time | `pool.ntp.org`, `time.google.com`, `ntp.aliyun.com` (queried about every 36 s until synced) | UDP 123 |

The plug sends no plaintext traffic, has no LAN peers and uses no multicast or IGMP.
One long-lived TLS session carries all control traffic.

Forwarding through the MITM host was not reliable. The access point seems to drop
frames whose source IP does not match the sender MAC (anti-spoofing). We stopped the
passive capture of app commands, because TLS encrypts their content.

## 3. TLS characteristics
**Plug ClientHello:** TLS 1.2. Cipher suites: only `TLS_RSA_WITH_AES_{256,128}_CBC_SHA{256,}`.
Extensions: SNI, signature_algorithms (RSA PKCS#1 only), encrypt_then_mac,
extended_master_secret, session_ticket. The fingerprint matches an embedded stack
based on mbedTLS.

**AWS IoT server handshake** (checked with `openssl s_client`): the server presents
`CN=*.iot.us-east-1.amazonaws.com`, issued by Amazon RSA 2048 M04. It **sends a
CertificateRequest**, so the connection uses **mutual TLS**. The plug authenticates
with an X.509 client certificate that is unique to the device. We cannot impersonate
the plug to AWS, and we cannot decrypt its traffic.

## 4. Server-certificate validation test (`research/wifi/tls_trust_test.py`)
We spoofed the DNS answer for the AWS hostname to point to this PC. The PC ran a TLS
server with a self-signed `*.iot.us-east-1.amazonaws.com` certificate.

Result (6 connection attempts in 4 minutes, all identical):
```
plug → ClientHello (SNI = AWS endpoint)
pc   → ServerHello, Certificate, ServerHelloDone
plug → FIN (32 ms later, no ClientKeyExchange, no alert) → RST
```
The plug rejects the certificate immediately. **It validates the server
certificate**, almost certainly against a pinned Amazon root CA. It tries again about
every 60 s.

## 5. Firmware OTA over cleartext HTTP: not present
Older Govee devices checked for firmware over **cleartext HTTP** at
`app.govee.com/device/rest/devices/v1/wifiCheckVersion`. The reply contained a
plain-HTTP `downloadUrl` (Include Security, 2025). With that flow, we could have
downloaded the firmware image from the network and analysed it without a teardown.

We tested this with `research/wifi/ota_capture.py`. It spoofs `*.govee.com` and sends
the traffic through a transparent HTTP/HTTPS proxy to the real servers. The plug sent
**no requests to `govee.com`**. In all captures, the H5086 resolves exactly four
names: `aqm3wd1qlc3dy-ats.iot.us-east-1.amazonaws.com`, `pool.ntp.org`,
`time.google.com` and `ntp.aliyun.com`. We saw no cleartext HTTP, no `app.govee.com`
and no OTA endpoint.

The cleartext OTA flow does not apply to this device. Govee probably closed it after
the disclosure. The plug gets firmware update commands through the encrypted MQTT
channel. **We found no way to get the firmware image over the network without
hardware access.**

## 6. Android APK static analysis: blocked by a packer
APK `com.govee.home` 7.8.01 (from apkmirror). The `classes.dex` file (29 MB)
decompiles to only about 5 classes. All of them are `Lvirbox/StubApp$...` reflection
stubs. The dex contains no occurrence of `govee`, `H5086`, `amazonaws` or `ptReal`.

**Virbox** (a commercial app protector with anti-debug, anti-emulator and anti-root
checks) encrypts the real code. The obfuscated native library
`lib/arm64-v8a/libl68ae1757.so` decrypts it in memory at runtime.

To recover the IoT credential flow, the `ptReal` command schema or the schedule
format from the app, you must unpack the app at runtime. This needs a rooted device or
emulator and a Frida or FART dump that defeats the Virbox protections. We did not try
this, because the effort is high.

The hardcoded config files (`assets/config_*.properties`) contain only the Govee
account-API hosts (`app2.govee.com`, `gapp.govee.com` and dev/qa variants). The app
gets the AWS IoT broker and the device certificates at runtime. It does not store
them.

## 7. Dev/QA mode
`assets/config.properties` contains `run_mode=qa`. This setting only selects which
Govee *backend* the **app** uses. It does not change the firmware behaviour of the
**plug**.

A factory or dev mode on the plug, if one exists, would be behind the encrypted MQTT
channel, a BLE vendor opcode or a hardware test pad. None of these is reachable over
the network, because of the TLS lock. The plug has no open port, no cleartext protocol
and no discovery service that could give wider access. If a dev or diagnostic mode is
reachable without a teardown, it is over **BLE**. Phase 2 (Bluetooth) covers BLE.

## 8. NTP / clock test: inconclusive, closed
`research/wifi/ntp_cert_test.py` presents a fake broker certificate that is valid from
1999 to 2099, so the clock cannot be the reason for a rejection. At the same time, it
spoofs the plug's NTP to a selected time. If the plug still drops the handshake after
our Certificate message, the block is the CA-signature pin, which does not depend on
the clock.

We ran the test twice on 2026-12-02 (spoofed time 1970-01-01 and 2040-01-01, with a
power cycle of the plug each time). The logs show only DNS lookups. They show no
intercepted NTP exchange and no TLS connection to the fake broker. Thus the test gave
no result. We did not run it again, for two reasons:

- the result of section 4 (rejection immediately after the Certificate message) does
  not depend on the clock
- the BLE path (phase 2) gives full local control

## Conclusion
**Local WiFi control is not possible with the stock firmware unless you have hardware
access. The software-side WiFi analysis is complete.** Each path that the network can
reach is locked:

- mutual TLS to AWS
- a pinned server certificate
- no listening ports
- no cleartext protocol
- no OTA over HTTP

The plug communicates only with AWS IoT, over TLS with mutual authentication and
server validation. A local broker would need one of these:

- the private key and client certificate of the device **and** a modified trusted-CA
  store. This means flash extraction and re-flashing through hardware (UART/SPI),
  which is out of scope (no teardown).
- a firmware vulnerability (not pursued).

Other routes:

1. **BLE local control through a WiFi bridge.** Put an ESP32 that runs ESPHome as a
   Bluetooth proxy near the plug: HA ↔ WiFi ↔ ESP32 ↔ BLE ↔ plug. This is fully local
   and needs no cloud. Phase 2 solved the BLE protocol. See [`protocol.md`](protocol.md).
2. Cloud MQTT with the IoT credentials of the account. It pushes updates, but it needs
   the internet.
3. The official Govee cloud REST API v2. It is the simplest, but it has rate limits and
   needs the internet.
