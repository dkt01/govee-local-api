# Govee H5086 (energy-monitoring smart plug) — protocol notes

Working notes from live probing of two H5086 plugs (2026-12-02/03), intended for
upstream contribution to the Govee reverse-engineering reference.

> **Read the later dated sections for the authoritative, verified protocol.** This
> file was written incrementally; several early notes were superseded by later
> captures and are flagged **[SUPERSEDED]** inline. Authoritative sections:
> *"CONTROL = SOLVED"*, *"Comprehensive API discovery … pass 2"*, and
> *"Energy monitoring"*. Quick corrections to early claims:
> - The legacy opcode set **does** apply here, AES-ECB-wrapped; and a plug accepts
>   bare plaintext **only while advertising the BT-only marker** (`ec0001`/`0x8803`),
>   not as a permanent trait — see the provisioning-state note below.
> - Advertisement **payload index 4 = power state** (confirmed by toggle).
> - Frame format (AES head + RC4 tail + XOR checksum) is **verified**, not assumed.

This is a *newer* H5086 (energy-monitoring) unit whose BLE behaviour differs from the
older H5080/H5086 notes.

## Identity / advertisement
- BLE name: `GVH5086XXXX` (last 4 = last 2 bytes of MAC). WiFi MAC and BLE MAC differ by 1
  (WiFi `…:C0`, BLE `…:C1`).
- Manufacturer data: company ID `0x8843` or `0x8803` (both Govee); payload e.g.
  `ec 00 02 01 0X 00` or `ec 00 01 01 0X 00`. **The company ID / `ec00 02` vs `ec00 01`
  tracks WiFi-provisioning state, not hardware** (see pass-2 note) — a plug switched
  from `0x8803`/`ec0001` (BT-only) to `0x8843`/`ec0002` after it rejoined WiFi.
  - **Payload index 4 (`0X`) = power state** (`01` on / `00` off). Confirmed by toggling
    and re-scanning. The *last* byte stays `0x00`; the earlier "last byte" hypothesis
    was wrong about the position.

## GATT table (confirmed, this unit)
| Service | Characteristic | Handle | Properties | Notes |
|---|---|---|---|---|
| `00001800` (GAP) | `2a00` | 6 | read | device name `GVH5086…` |
| `00001801` (GATT) | `2a05` | 2 | indicate | service changed |
| `494e5445-4c4c-495f-524f-434b535f4857` (INTELL_ROCKS_HW) | `…5f2014` | 13 | read,notify,write | reads `0x00`; CCCD writable |
| (same) | `…5f2015` | 17 | read,notify | read → "Attribute Not Found"; CCCD writable |
| `00010203-0405-0607-0809-0a0b0c0d1910` | `…0d2b10` | 22 | read,notify | legacy notify channel (read not permitted) |
| (same) | `…0d2b11` | 25 | write-without-response | legacy write channel (read not permitted) |

## Frame format [VERIFIED — see "CONTROL = SOLVED"]
20 bytes = 2-byte opcode + 17-byte payload (zero-padded) + 1-byte XOR of the first 19.

## Open questions / negative results [MOSTLY SUPERSEDED — see later dated sections]
- Writing legacy opcodes (`aa01` state, `aa00` power, `aa06`/`aa07` version, `aab1` key)
  to **either** `2b11` or the INTEL `2014` char produced **no notification** on any of
  `2b10` / `2014` / `2015`, despite CCCDs all reading `0100` and writes returning no error.
- `BleakClient.pair()` on Windows/WinRT fails ("FAILED") and drops the link — "Just Works"
  bonding is refused.
- Hypothesis: this energy-model H5086 uses an **authenticated/encrypted** BLE command
  protocol (cf. H5083, which encrypts and rotates a per-pairing key), so the plaintext
  opcodes are ignored. Confirmation requires capturing the Govee app's BLE exchange.

## WiFi (for completeness — see docs/wifi.md)
No local WiFi control path: outbound-only MQTT to AWS IoT over mutually-authenticated,
server-cert-pinned TLS; no LAN API; no cleartext OTA. App is Virbox-packed.

## TODO before upstreaming [SUPERSEDED — most items resolved below]
- [ ] Confirm advertisement state byte (scan while toggling).
- [ ] Confirm whether any channel ever emits (button-press listen).
- [ ] Capture app BLE packets to recover the real command frames (encrypted?).
- [ ] Map on/off, state, energy, timer/schedule frames.

## UPDATE: BLE notifications are ENCRYPTED (2026-12-02)
Pressing the physical button / toggling in the app produced notifications on `2b10`
(none on `2014`/`2015`). Captured frames (20 bytes each):
```
A : 24d014f0e599f3e0200d545bda6d75bc 68ee40 1b    (emitted twice, byte-identical)
B1: 87e9b5be96f0f36624294a99bcdae127 68ee40 5f
B2: 0441cb629d15934289ef55deda9a8bd9 68ee40 5f
```
Analysis:
- Frame A repeats **byte-for-byte** -> block cipher in **ECB** mode (same plaintext ->
  same ciphertext), almost certainly AES-128.
- Likely layout: **16-byte AES-ECB block + 4-byte trailer**. Trailer = constant `68ee40`
  + 1 flag byte (`1b` / `5f`).
- The device drops the GATT link shortly after emitting (or the app seizes the BLE link).
- Plaintext legacy writes are ignored because commands must be encrypted with the session key.
Next: identify the key / key-derivation (app BLE capture, or a known Govee scheme).

## DECRYPTED — key is `MakingLifeSmarte`, inner protocol is the legacy one (2026-12-02)
AES-128-**ECB**, key = ASCII `MakingLifeSmarte` (16 bytes), applied to **bytes 0–15**.
Captured frames decrypt to the documented egold555 opcodes:
```
ciphertext                                 -> plaintext[0:16]
24d014f0e599f3e0200d545bda6d75bc 68ee401b  -> eeaa000000...   ("ee"-prefixed report/ack)
87e9b5be96f0f36624294a99bcdae127 68ee405f  -> aa01 00 00...   state = OFF
0441cb629d15934289ef55deda9a8bd9 68ee405f  -> aa01 01 00...   state = ON
```
- So `aa01`=state (00/01), and the whole legacy opcode set applies, just ECB-wrapped.
- Bytes **16–19** are a separate trailer. **[RESOLVED]** It is RC4 (same key) XOR over
  bytes 16–19, and the XOR checksum (byte 19) lives inside that region — see the verified
  frame-format section. Not TBD.
- Commands = encrypt a legacy frame (`3301 01` on / `3301 00` off) and write to `2b11`.
  **[RESOLVED]** No `aab1`/`33b2` auth is needed; the `e701`/`e702` session is the only
  requirement, and it is universal.

## Read path = SOLVED; cadence + control notes (2026-12-02)
- Reads are **push-only** (no on-demand query): sending an encrypted `aa01`/`aa00`/`aa06`
  elicits no response. The plug pushes on `2b10`:
  - `ee19 ...` power/energy frame ~every 5 s **while active/on** (fields per table above),
  - `aa01 XX` on state change (00 off / 01 on),
  - `eeaa 00..` ack/event.
  Our encrypted `aa01` frame is byte-identical to the plug's own -> crypto confirmed.
- Trailer bytes 16–19 = constant per-opcode-family tag (`68ee40`+flag: aa01->`5f`, eeaa->`1b`);
  NOT RC4(checksum) and NOT the inner XOR (B1 off/B2 on share `68ee405f` despite different
  checksums). Likely ignored on input.
- Control (on/off) needs the legacy button-press auth, now AES-wrapped:
  `aab1` (hold button -> key), `33b2`+key (authenticate), `3301 01/00` (on/off). To test next.

## Control attempt 1: legacy aab1 button-pairing FAILED (2026-12-02)
- Encrypted `aab1` writes got **no response** on any channel.
- Holding the physical button → solid red LED = **reset gesture** (WiFi/factory reset), NOT a
  pairing-key handshake. The legacy aab1/33b2 auth does not exist on this firmware.
- Conclusion: control authorization = whatever the Govee app does (encrypted, app-specific).
  Recovering it needs an app BLE capture. Next cheap test: whether a bare encrypted `3301`
  on/off is accepted (AES key alone as authorization).

## CONTROL protocol captured from app (Android HCI snoop, 2026-12-03)
Each app toggle performs a per-session handshake then one command (all AES-ECB/PSK outer layer):
```
app->plug  e701 <14-byte challenge A>     plug->app  e701 <14-byte resp B>
app->plug  e702 <14 bytes>                plug->app  e702 <echo>
app->plug  <16-byte SESSION-encrypted command>   plug->app <echo/ack>
```
- `e701`/`e702` = handshake (challenge/response). Payloads are random per session.
- The on/off command frame is encrypted under a **session key derived from the handshake**,
  NOT the PSK (PSK-decrypt yields garbage; OFF vs ON ciphertext differs every session).
- So control = replicate handshake -> derive session key -> encrypt `3301 00/01` (or equiv)
  with session key. Matches "Govee BLE v1" (MillerTechnologyPeru/Govee PR #8).
Example session 1 (PSK-decrypted outer layer):
  write e701 a91fff03b11978e7fff0f02345b7 ; notify e701 3f6d9ac7f5224f7caad704325f8c
  write e702 8bd77f8e70be842a01a8a3ae8b50 ; cmd 5c5ebac34ea0407337df2066b2640553
**[RESOLVED]** Session key = `decrypt_psk(e701_response)[2:18]` (the 16 bytes after the
`e701` opcode). Commands are then AES+RC4-encrypted with that key. Fully implemented in
`protocol.py` and verified against captured session traffic.

## CONTROL = SOLVED (2026-12-03) — full handshake + session key
Decrypting captured commands with the session key yields clean legacy opcodes:
  3301 01 = ON   (checksum 33)
  3301 00 = OFF  (checksum 32)
Frame crypto (both layers, per frame): AES-128-ECB on bytes[0:16] + RC4-keystream XOR on
bytes[16:20], **same key** for both. Checksum = XOR of bytes[0:19] at byte 19.
Handshake (write char 2b11 / notify 2b10):
  1. write  e701 + 17 random + checksum, encrypted with PSK "MakingLifeSmarte"
  2. recv   e701 response (PSK-encrypted); SESSION_KEY = decrypt_psk(resp)[2:18]  (16 bytes)
  3. write  e702 + 17 random + checksum, PSK-encrypted
  4. write  command (e.g. 3301 01) encrypted with SESSION_KEY
Session keys roll (each e701 resp overlaps the previous), so read it live each connect.
Reference: SoloUnity/govee-ble-purifiers crypto.py (encrypt_frame/extract_session_key),
MillerTechnologyPeru/Govee PR #8. Verified against 4 captured app toggles (all chk_ok).

## Second-plug verification + expanded opcode map (2026-12-03)

Repeated the work on a **second H5086** (app name "4", BLE `D0:C9:07:93:C7:83`,
`GVH5086C783`) placed next to the phone, and mined the Govee app's device-detail
screens via Android HCI snoop. Key results:

### Plaintext vs encrypted — a provisioning-STATE thing, not two hardware variants
> **[CORRECTED 2026-12-03, pass 3]** My first read of this (below) attributed the
> plaintext/encrypted split to two *hardware revisions* keyed by advertisement company
> ID. That is **wrong**: the same plug "4" later switched its advertisement from
> `0x8803`/`ec0001` to `0x8843`/`ec0002` when it rejoined WiFi, and in that state it
> **stopped** accepting plaintext (identical to "3"). Firmware is byte-identical on both
> plugs. So: plaintext is accepted **only while a plug advertises the BT-only marker**
> (`ec0001`), a transient/provisioning state — never a reliable per-device trait. The
> robust rule is simply **always open the `e701`/`e702` session and use the session key**;
> it works in every state on every plug. Do not branch on the advertisement for transport.

Original (superseded) observation: at first capture the two plugs advertised
differently and "4" accepted bare plaintext `3301` while "3" did not —

| Plug | BLE MAC | adv (at the time) | plaintext `3301`? |
|---|---|---|---|
| "3" | `…A2:93:C1` | `0x8843` / `ec0002…` | ignored |
| "4" | `…93:C7:83` | `0x8803` / `ec0001…` (BT-only) | accepted + echoed + `ee19` |

- **adv payload byte index 4 = power state** (connectionless): `…01 01 00` when ON,
  `…01 00 00` when OFF. Confirmed by toggling and re-scanning; works for both the
  `ec0002` and `ec0001` payload forms. Passive state read with no GATT connection.
- The *opcodes and frame layout are identical* across both plugs and both adv states.
  The app always establishes a session and encrypts with the session key — the encrypted
  path is a superset that works everywhere. **Library rule:** always do the handshake
  and use the session key; never rely on the advertisement to pick a transport.

### Full opcode map (inner frame = opcode[2] + payload, padded to 19 + XOR checksum)
Verified by decrypting the app's own session traffic (session key from the `e701`
handshake) and/or by plaintext capture on "4".

| Opcode | Dir | Meaning | Payload / notes |
|---|---|---|---|
| `3301 XX` | W | **set power** | `01`=on, `00`=off. Echoed as notify. |
| `aa01` | W→N | **query state** | reply `aa01 XX` (00/01). On-demand poll works (app polls ~2 s). |
| `aa19` | W→N | **query power/energy** | reply = same layout as `ee19` push. |
| `ee19` | N | power/energy push | `[2:5]`uptime s · `[5:8]`energy ÷10 Wh · `[8:10]`V÷100 · `[10:12]`A÷100 · `[12:15]`W÷100 · `[15]`pf%. |
| `aa07` | W→N | **HW / SKU info** | reply e.g. `10 82c79307c9d0ab 0801 00 2b 0102` (SKU bytes + version; one byte varies = temp/uptime). |
| `33b5 <u32 ts…>` | W→N | **time-sync** | `<u32 BE unix seconds>` (verified big-endian: captured `6b1107d4`,`6b11086a`,`6b110b9c` increment as real 2026 epoch secs). The app appends 2 more bytes (`01fa`, tz?); library sends ts only. Needed for schedules. |
| `aa16` | W→N | **indicator-light config query** | reply `01 0000 173b 01` = enabled, start `00:00`, end `23:59`, timer-flag. |
| `3316 …` | W | indicator-light set | (not re-captured this session; sibling of `aa16`). |
| `aa1f` | W→N | **child-lock (Safety Lock) query** | reply `00`=unlocked / `01`=locked. |
| `331f 02 XX` | W→N | **child-lock set** | `02 01`=lock, `02 00`=unlock. Ack `331f 00`. |
| `33b4 <slot><act><hh><mm><days>` | W→N | **set timer / weekly schedule entry** | captured `33b4 00 81 00 00 95`: slot `00`, action `0x81` (0x80 enabled + 0x01 turn-ON; `0x80` alone = turn-OFF), time `00:00`, **day mask** `0x95` = `0x80`(enabled) + Mon`0x01` + Wed`0x04` + Fri`0x10`. Day bits: Mon=1,Tue=2,Wed=4,Thu=8,Fri=0x10,Sat=0x20,Sun=0x40. Ack `33b4 00`. |
| `3315 00` | W→N | **clear / delete schedule** | sent when deleting the timer; ack `3315 00`. |
| `ab02 …` / `ab00 …` | W→N | descriptor (NOT the schedule) | `ab02 02 00XX` → `ab00 01 0003 0202 00XX`; the trailing byte only echoes the query index — see "Schedule read-back" below. |
| `ac01 <idx>` / `ac00 …` / `acff …` | W→N | energy-history read | multi-part reply carrying a timestamp + per-interval samples (used by the "Today / Accumulated" view). |
| `33b2 <key8>` | W→N | **session auth** | app sends an 8-byte key it has stored; ack `33b2 00`. Not required for bare on/off, but the app does it for a full session. |
| `aab0 01`/`00`, `aa1a`, `aa27`, `aa17` | W→N | misc queries (unconfirmed) | all returned `00` on an idle plug; likely feature-enable / notification-subscribe flags. |

### Verified this session
- Controlled "4" from the laptop with a **plaintext** `3301 00`/`3301 01` (echo + `ee19`:
  120.3 V, 0 A, 0 W, 4.7 Wh, uptime).
- Decoded a live app session on "4": handshake → session key → all opcodes above.
- Created a schedule (On, 12:00 AM, Mon/Wed/Fri) → captured `33b4 00 81 00 00 95`,
  then deleted it (`3315 00`), leaving the plug clean. Child-lock on/off captured
  (`331f 02 01` / `331f 02 00`).

App detail UI also exposes **Auto-on**, **Auto-off**, and **Timed Monitoring** features
(not yet captured) — likely further `33b4`-family / `ab`-family frames. Energy-history
(`ac` family) and indicator-light-set (`3316`) remain to be fully decoded.

## Comprehensive API discovery + firmware check, both plugs (2026-12-03, pass 2)

Exercised every feature in the app's device-detail + settings screens on plug "4"
(HCI snoop, decrypted via the session key) and cross-checked reads on plug "3".

### Firmware does NOT explain plaintext vs encrypted
Queried version opcodes on **both** plugs — **identical**:
| opcode | ascii | meaning |
|---|---|---|
| `aa06` | `1.00.43` | firmware version |
| `aa20` | `1.02.00` | sub/MCU version |
| `aa21` | `1.00.43` | (wifi/hw) version |
| `aa08` | `00fa0310010a00…` | capability/config block |
| `aa07` | SKU `82c79307c9d0ab` + ver bytes (only populated inside an app session; returns 0 on a bare query) | hw/SKU |

Both plugs run the same firmware, yet at the time of this capture plug "3" ignored a
**true plaintext** `3301` (no echo, no action) while plug "4" accepted it. So the split
is **not firmware**. **[CORRECTED pass 3]** It is also **not a fixed hardware revision**:
it tracks the plug's advertised **provisioning state** — a plug accepts plaintext only
while advertising the BT-only marker (`0x8803`/`ec0001…`), and stops once it rejoins
WiFi and advertises `0x8843`/`ec0002…` (verified: plug "4" flipped both its advertisement
and its plaintext behaviour after reconnecting to WiFi). **Takeaway for implementers:
ignore this entirely and always use the encrypted session.** (Earlier "plug 3 rejects
plaintext" evidence from `enc_direct.py` was itself invalid — it sent PSK-*encrypted*
frames, not plaintext; the real plaintext test was redone here.)

Also confirmed: the **encrypted variant ("3") answers on-demand queries** (`aa01`,
`aa19`, `aa16`, `aa1f`, `ab02`, …) once the `e701`/`e702` session is up — reads are
not push-only. Both plugs returned byte-identical structures (e.g. `aa16` =
`01 0000 173b 01`, `ab00` = `01 0003 0202 0002`, `aa1f` = `00`).

### Write opcodes (all `33xx`), decoded from live app captures
| Opcode | Feature | Payload layout (after opcode) |
|---|---|---|
| `3301 XX` | power | `01`=on / `00`=off |
| `33b0 EN HH LL` | **Auto-on / Auto-off countdown** | `EN`=enable(01)/disable(00); `HH LL`=duration **minutes** (big-endian u16). Captured `33b0 01 00 01` = enable, 1 min. (On vs Off distinguished by which feature row was opened — both ride `33b0`; disable = `33b0 00 …`.) |
| `33b4 SL AC HH MM DAYS` | **weekly timer / schedule** | slot `SL`; action `AC` (`0x80`=enabled bit, `0x01`=turn-ON vs `0x00`=turn-OFF); time `HH:MM`; `DAYS` bitmask (`0x80`=enabled, Mon=`0x01` Tue=`0x02` Wed=`0x04` Thu=`0x08` Fri=`0x10` Sat=`0x20` Sun=`0x40`). Captured `33b4 00 81 00 00 95` = On, 00:00, Mon/Wed/Fri. |
| `3315 00` | clear / delete schedule | — |
| `331f 02 XX` | **child-lock (Safety Lock)** | `02 01`=lock, `02 00`=unlock |
| `3316 EN SH SM EH EM MODE` | **indicator light** | `EN`=enabled; start `SH:SM`, end `EH:EM`; `MODE` `01`=always-on, `00`=on-during-period. Captured `3316 01 0000 173b 01` (always-on) and `3316 01 0000 173b 00` (period 00:00–23:59). |
| `33b2 <key8>` | session auth (app sends a stored 8-byte key; not required for on/off) | — |
| `33b5 <u32 ts…>` | **time-sync** (`u32` big-endian Unix seconds — verified from incrementing session captures); needed for schedules to fire at the right local time | — |

### Read / query opcodes (reply = same opcode)
| Opcode | Meaning | Reply layout |
|---|---|---|
| `aa01` | power state | `XX` (00/01) |
| `aa19` / `ee19` | power/energy (query / push) | `[2:5]`uptime s · `[5:8]`energy÷10 Wh · `[8:10]`V÷100 · `[10:12]`A÷100 · `[12:15]`W÷100 · `[15]`pf% |
| `aa06`/`aa20`/`aa21` | version strings (ascii) | see firmware table |
| `aa16` | indicator-light config | `EN SH SM EH EM MODE` (mirrors `3316`) |
| `aa1f` | child-lock state | `00`/`01` |
| `ab02` → `ab00` | fixed descriptor (not a schedule list) | `ab00 01 0003 0202 00XX` echoes query index only — see "Schedule read-back" |
| `aab4`/`aab5`/`aab0` | mirror-reads of `33b4`/`33b5`/`33b0` | return all-zeros — timers do **not** read back |
| `ac01 <idx>` → `ac00`/`acff` | energy-history read | multipart; carries a u32 timestamp + interval samples (powers the "Today / Accumulated" view) |
| `aab0`,`aa1a`,`aa27`,`aa17` | misc (feature-enable / notify-subscribe?) | return `00` when idle; unconfirmed |
| `eeaa 00` | generic ack / event push | — |

### Schedule read-back — NOT available over BLE (2026-12-03, pass 3)
Probed on plug "4" after writing a distinctive timer (`33b4` slot 0 = ON 07:15
Mon+Tue, mask `0x83`). None of the candidate read opcodes reflect it:
- `ab02`/`ab00`: `ab00 01 0003 0202 00 0X` is a **fixed descriptor** — the trailing
  byte just echoes the index argument of the `ab02` query; the timer's hh/mm/mask
  bytes never appear. Not a schedule enumeration.
- `aab4`/`aab5`/`aab0` (mirror-read of `33b4`/`33b5`/`33b0`): return all-zeros, echoing
  only the slot index byte if one is supplied. No stored timer.
- `aa15`, `ab01`, `aaab`: empty / unrelated.

**Conclusion:** `33b4` (weekly timer) and `3315`/`3316`-style schedule writes are
**accepted and acked**, but there is **no BLE read-back**, so we cannot confirm the
plug stores or fires them locally. Combined with the friendly-name finding (cloud-only),
schedules are most likely **cloud-managed**. The library still exposes
`set_schedule`/`clear_schedule` (they ack cleanly) but documents them as **unverified**:
do not rely on a locally-set weekly timer actually firing until confirmed by waiting out
a real trigger.

### Features seen but not fully decoded (blocked on a powered load)
These require a plug with an active load AND the app HCI-snoop capture setup:
- **Power Alert** (Settings → Alarm Power / Shutdown Power): over-power thresholds; row
  was inactive with no load — likely cloud-stored or an `ac`-family write.
- **Timed Monitoring**: greyed out without an active load.
- **Auto-off** distinct opcode vs `33b0`: needs a clean capture with a load.
- `ac`-family energy-history full record layout: a bare `ac01`/`ac00` session query gets
  **no reply** (probed on a loaded plug) — the request almost certainly needs a
  date/index payload only visible in an app HCI capture. Low priority: the app's
  "Today / Accumulated" view is cosmetic; HA derives energy from the live `ee19`
  accumulator (`total_increasing`), so this is not needed for the integration.

**Transport rule for the library:** always open the `e701`/`e702` session and use the
session key — it works on every plug in every provisioning state. Do not use plaintext
or branch on the advertisement for transport. Passive state = mfr-data byte index 4.
(The checksum byte, index 19, sits *inside* the RC4 tail region, so on the wire it is
itself RC4-encrypted; validate it only after decrypting.)

## Energy monitoring — the Home Assistant value (2026-12-03)

The H5086 is an energy-monitoring plug; the realtime electrical data is the most
useful output for a Home Assistant integration. It comes from **`ee19`** (pushed by
the plug ~every 5 s while connected, and on state change) and **`aa19`** (identical
layout, returned on demand when you write `aa19`). One frame gives every sensor:

| Field | Bytes (in 20-byte plaintext) | Scaling | HA sensor |
|---|---|---|---|
| Uptime | `[2:5]` u24 BE | seconds | diagnostic (`duration`) |
| **Energy** | `[5:8]` u24 BE | **÷10 → Wh** | `energy`, `state_class: total_increasing` |
| **Voltage** | `[8:10]` u16 BE | ÷100 → V | `voltage` |
| **Current** | `[10:12]` u16 BE | ÷100 → A | `current` |
| **Power** | `[12:15]` u24 BE | ÷100 → W | `power`, `state_class: measurement` |
| Power factor | `[15]` u8 | % | diagnostic |

Golden frame (plug "4", no load): `ee19 | 000054 | 000000 | 2f2f | 0000 | 000000 | 00`
(opcode | uptime[2:5] | energy[5:8] | V[8:10] | A[10:12] | W[12:15] | pf[15]) →
uptime 84 s, energy 0.0 Wh, **120.79 V**, 0.00 A, 0.00 W, pf 0 %.
With the plug off, V is still reported (line voltage present) and I/P/pf read 0.

Notes for the integration:
- The `ee19` **energy** field is a free-running accumulator (not "today"); expose it as
  `total_increasing` so HA's energy dashboard handles counter resets/reboots. The app's
  "Today / Accumulated kWh" tile comes from the separate `ac`-family history read.
- Prefer the live `ee19` **push**: subscribe to notifications and update sensors as they
  arrive (no polling). Fall back to an `aa19` query for an immediate reading on connect.
- Voltage/current/power are instantaneous; power factor is integer percent.
- **Scaling — VERIFIED under load (2026-12-03).** Captured a grow-light plug drawing
  ~16 W: `aa19 000149 00000f 2e84 0011 000664 52` → uptime 329 s, energy 1.5 Wh,
  **119.08 V, 0.17 A, 16.36 W, pf 82 %**. `V × A × pf ≈ 16.3 W` matches the reported
  power, confirming the ÷100 divisors for both current and power (a ÷1000 current would
  be 10× too small and break the relation). Voltage ÷100 and energy ÷10 were already
  confirmed. All `ee19`/`aa19` field scalings are now verified.
