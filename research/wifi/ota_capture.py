"""Phase 1c: capture the H5086's firmware-update check (OTA) traffic.

Govee devices have historically checked for firmware over *cleartext HTTP* to
app.govee.com/device/rest/devices/v1/wifiCheckVersion, and the JSON response
carries a plain-HTTP `downloadUrl` to the firmware image. If the H5086 still
does this, we can download its firmware over the wire (no teardown) and analyse
it for a local-control path or the pinned CA store.

This tool is a TRANSPARENT PROXY, not a tamperer:
  1. ARP-poison only the plug's view of the gateway + LAN DNS.
  2. Spoof DNS A records for *.govee.com to this PC. Everything else is resolved
     for real and answered truthfully.
  3. Listen on :80 (HTTP) and :443 (HTTPS). For each connection, open the real
     upstream server (true DNS, bypassing the spoof) and relay bytes unchanged,
     logging the full HTTP request/response. The plug gets the genuine answer,
     so no update is forced and nothing is modified.
     - HTTP (80): full plaintext request+response logged, including any OTA
       downloadUrl.
     - HTTPS (443): we first try our self-signed cert (does the plug validate
       govee.com certs?); regardless, bytes are relayed to the real server so
       the connection still works if the plug pins (we just can't read it).

Run elevated, then in the Govee app open the plug's settings and tap
"check for firmware update" when prompted.
    .venv\\Scripts\\python research\\wifi\\ota_capture.py --minutes 5
ARP is restored on exit.
"""

from __future__ import annotations

import argparse
import datetime as dt
import pathlib
import socket
import ssl
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from scapy.all import (  # type: ignore[import-untyped]
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    IP,
    UDP,
    Ether,
    conf,
    get_if_hwaddr,
    getmacbyip,
    sendp,
    sniff,
)

PLUG_IP = "192.168.0.202"
PLUG_MAC = "d0:c9:07:a2:93:c0"
GATEWAY_IP = "192.168.0.1"
SPOOF_SUFFIXES = (".govee.com.",)

_log_lock = threading.Lock()
_log_f = None


def log(msg: str) -> None:
    line = f"{dt.datetime.now().isoformat(timespec='milliseconds')}  {msg}"
    print(line, flush=True)
    with _log_lock:
        if _log_f:
            _log_f.write(line + "\n")
            _log_f.flush()


def make_cert(out_dir: pathlib.Path) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "*.govee.com")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("*.govee.com"), x509.DNSName("govee.com")]), False)
        .sign(key, hashes.SHA256())
    )
    cp, kp = out_dir / "fake-govee.crt", out_dir / "fake-govee.key"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return str(cp), str(kp)


def real_ip(host: str) -> str | None:
    """Resolve via the system resolver (this PC is not ARP-poisoned)."""
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None


def relay(a: socket.socket, b: socket.socket, tag: str, sink: list[bytes]) -> None:
    try:
        while True:
            data = a.recv(8192)
            if not data:
                break
            sink.append(data)
            b.sendall(data)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def summarise_http(upstream_host: str, to_server: bytes, from_server: bytes) -> None:
    try:
        req = to_server.split(b"\r\n\r\n", 1)
        head = req[0].decode("latin1")
        body = req[1] if len(req) > 1 else b""
        log(f"HTTP >>> to {upstream_host}:\n{head}")
        if body:
            log(f"HTTP request body ({len(body)} B): {body[:2000]!r}")
        resp = from_server.split(b"\r\n\r\n", 1)
        rhead = resp[0].decode("latin1")
        rbody = resp[1] if len(resp) > 1 else b""
        log(f"HTTP <<< from {upstream_host}:\n{rhead}")
        if rbody:
            log(f"HTTP response body ({len(rbody)} B): {rbody[:4000]!r}")
            low = rbody.lower()
            for kw in (b"downloadurl", b"download_url", b".bin", b"needupdate", b"firmware", b"md5"):
                if kw in low:
                    log(f"  *** OTA KEYWORD {kw!r} present in response — likely firmware metadata ***")
    except Exception as e:  # noqa: BLE001
        log(f"(could not parse HTTP: {e})")


def serve(port: int, ctx: ssl.SSLContext | None, stop: threading.Event) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(8)
    srv.settimeout(1)
    scheme = "https" if ctx else "http"
    while not stop.is_set():
        try:
            client, addr = srv.accept()
        except TimeoutError:
            continue
        threading.Thread(target=handle, args=(client, addr, port, ctx, scheme), daemon=True).start()
    srv.close()


def handle(client: socket.socket, addr, port: int, ctx: ssl.SSLContext | None, scheme: str) -> None:  # noqa: ANN001
    host_for_upstream = "app.govee.com"  # default; refined from SNI / Host header
    try:
        if ctx:
            log(f"TLS connect from {addr} on :{port}")
            try:
                tls = ctx.wrap_socket(client, server_side=True)
            except ssl.SSLError as e:
                log(f"  HTTPS handshake FAILED: {e.reason or e} -> plug validates govee.com cert (pinned); "
                    f"cannot read, relaying blindly not possible without SNI")
                client.close()
                return
            sni = tls.server_hostname or host_for_upstream
            host_for_upstream = sni
            log(f"  HTTPS handshake OK, SNI={sni} -> plug does NOT validate this host!")
            client = tls
        # peek the client's bytes (HTTP request or TLS already unwrapped)
        client.settimeout(10)
        first = client.recv(8192)
        if not first:
            client.close()
            return
        if not ctx:
            # parse Host header to pick upstream
            try:
                head = first.split(b"\r\n\r\n", 1)[0].decode("latin1")
                for line in head.split("\r\n"):
                    if line.lower().startswith("host:"):
                        host_for_upstream = line.split(":", 1)[1].strip().split(":")[0]
                        break
            except Exception:  # noqa: BLE001
                pass
        ip = real_ip(host_for_upstream)
        if not ip:
            log(f"  could not resolve real {host_for_upstream}; dropping")
            client.close()
            return
        up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        up.settimeout(10)
        up.connect((ip, port))
        if ctx:
            up = ssl.create_default_context().wrap_socket(up, server_hostname=host_for_upstream)
        up.sendall(first)
        to_srv, from_srv = [first], []
        t = threading.Thread(target=relay, args=(up, client, "down", from_srv), daemon=True)
        t.start()
        relay(client, up, "up", to_srv)
        t.join(timeout=5)
        if scheme == "http":
            summarise_http(host_for_upstream, b"".join(to_srv), b"".join(from_srv))
        else:
            log(f"  HTTPS {host_for_upstream}: relayed {sum(map(len, to_srv))}B up / "
                f"{sum(map(len, from_srv))}B down (encrypted, not logged)")
    except OSError as e:
        log(f"  connection error to {host_for_upstream}: {e!r}")
    finally:
        try:
            client.close()
        except OSError:
            pass


def main() -> None:
    global _log_f
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=5)
    ap.add_argument("--dns-ip", default="192.168.0.110")
    ap.add_argument("--out", default="research/data/captures")
    args = ap.parse_args()

    conf.verb = 0
    iface, my_ip, _ = conf.route.route(PLUG_IP)
    if "loopback" in str(iface).lower():
        raise SystemExit("Npcap driver stopped: run  sc.exe start npcap  (elevated)")
    my_mac = get_if_hwaddr(iface)
    spoof_ips = [GATEWAY_IP] + ([args.dns_ip] if args.dns_ip else [])
    real_macs = {ip: getmacbyip(ip) for ip in spoof_ips}
    for ip, mac in real_macs.items():
        if not mac or mac == "ff:ff:ff:ff:ff:ff":
            raise SystemExit(f"cannot resolve MAC for {ip}")

    out_dir = pathlib.Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    _log_f = (out_dir / f"ota-{stamp}.log").open("w", encoding="utf-8")
    log(f"iface={iface} me={my_mac}/{my_ip} spoofing *.govee.com -> {my_ip}")
    cp, kp = make_cert(out_dir)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cp, kp)

    stop = threading.Event()

    def poison() -> None:
        pkts = [Ether(dst=PLUG_MAC) / ARP(op=2, pdst=PLUG_IP, hwdst=PLUG_MAC, psrc=ip, hwsrc=my_mac) for ip in spoof_ips]
        while not stop.is_set():
            sendp(pkts, iface=iface)
            stop.wait(1)

    def restore() -> None:
        pkts = [Ether(dst=PLUG_MAC) / ARP(op=2, pdst=PLUG_IP, hwdst=PLUG_MAC, psrc=ip, hwsrc=mac)
                for ip, mac in real_macs.items()]
        for _ in range(5):
            sendp(pkts, iface=iface)
            time.sleep(0.5)

    def on_dns(pkt) -> None:  # noqa: ANN001
        if not (pkt.haslayer(DNS) and pkt.haslayer(UDP) and pkt[UDP].dport == 53 and pkt[DNS].qr == 0):
            return
        if pkt[Ether].src.lower() != PLUG_MAC or not pkt.haslayer(DNSQR):
            return
        qname = pkt[DNSQR].qname.decode(errors="replace")
        qtype = pkt[DNSQR].qtype
        if qtype == 1 and any(qname.lower().endswith(s) for s in SPOOF_SUFFIXES):
            answer, note = my_ip, "SPOOFED"
        else:
            answer = real_ip(qname.rstrip(".")) if qtype == 1 else None
            note = "real"
        log(f"DNS {qname} type={qtype} -> {answer} ({note})")
        resp = (Ether(src=my_mac, dst=PLUG_MAC) / IP(src=pkt[IP].dst, dst=PLUG_IP)
                / UDP(sport=53, dport=pkt[UDP].sport)
                / DNS(id=pkt[DNS].id, qr=1, aa=0, rd=1, ra=1, qd=pkt[DNS].qd,
                      an=DNSRR(rrname=qname, type="A", ttl=30, rdata=answer) if answer else None,
                      rcode=0 if (answer or qtype != 1) else 3))
        sendp(resp, iface=iface)

    threads = [
        threading.Thread(target=serve, args=(80, None, stop), daemon=True),
        threading.Thread(target=serve, args=(443, ctx, stop), daemon=True),
        threading.Thread(target=lambda: sniff(iface=iface, filter=f"udp port 53 and ether src {PLUG_MAC}",
                                              prn=on_dns, store=False, stop_filter=lambda _: stop.is_set()),
                         daemon=True),
    ]
    try:
        for t in threads:
            t.start()
        time.sleep(1)
        threading.Thread(target=poison, daemon=True).start()
        log(">>> NOW: in the Govee app open the plug -> Settings -> check for firmware update. "
            "Also toggle the plug a few times. Watching HTTP/HTTPS/DNS...")
        end = time.monotonic() + args.minutes * 60
        while time.monotonic() < end:
            time.sleep(0.5)
    except KeyboardInterrupt:
        log("interrupted")
    finally:
        stop.set()
        restore()
        log(">>> Done. ARP restored.")
        if _log_f:
            _log_f.close()


if __name__ == "__main__":
    main()
