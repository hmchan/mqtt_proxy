#!/usr/bin/env python3
import sys
import socket
import ssl
import threading
import configparser
import time
import struct
import os
from datetime import datetime, timedelta
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

# ----------------------------------------------------------------------
# Global: Debug Flag
# ----------------------------------------------------------------------
DEBUG = False

def debug_print(*args, **kwargs):
    if DEBUG:
        print(*args, **kwargs)

def hexdump(data, label=""):
    if not DEBUG or not data:
        return
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    print(f"\n{'='*80}")
    print(f"[{ts}] {label}")
    print(f"{'-'*80}")
    addr = 0
    line = ascii_line = ""
    for i, b in enumerate(data):
        line += f"{b:02x} "
        ascii_line += chr(b) if 32 <= b < 127 else "."
        if (i + 1) % 16 == 0:
            print(f"{addr:08x}  {line.ljust(48)}  |{ascii_line}|")
            line = ascii_line = ""
            addr += 16
    if line:
        print(f"{addr:08x}  {line.ljust(48)}  |{ascii_line.ljust(16)}|")
    print(f"{'='*80}\n")

# ----------------------------------------------------------------------
# DNS Lookup via 8.8.8.8
# ----------------------------------------------------------------------
def resolve_host_via_google(host: str) -> str:
    try:
        tid = 0x1234
        flags = 0x0100
        qdcount = 1
        header = struct.pack("!HHHHHH", tid, flags, qdcount, 0, 0, 0)

        question = b""
        for part in host.split('.'):
            question += bytes([len(part)]) + part.encode()
        question += b"\x00"
        question += struct.pack("!HH", 1, 1)

        query = header + question

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.sendto(query, ('8.8.8.8', 53))
        data, _ = s.recvfrom(4096)
        s.close()

        if len(data) < 12:
            raise ValueError("Truncated DNS header")

        tid_r, flags_r, qdcount_r, ancount_r, _, _ = struct.unpack("!HHHHHH", data[:12])
        if tid_r != tid or ancount_r == 0:
            raise ValueError("Invalid DNS response")

        pos = 12
        for _ in range(qdcount_r):
            while pos < len(data) and data[pos] != 0:
                pos += data[pos] + 1
            pos += 5

        for _ in range(ancount_r):
            while True:
                length = data[pos]
                if length & 0xC0 == 0xC0:
                    pos += 2
                    break
                if length == 0:
                    pos += 1
                    break
                pos += length + 1

            if pos + 10 > len(data):
                break
            type_, class_, ttl, rdlength = struct.unpack("!HHIH", data[pos:pos+10])
            pos += 10

            if type_ == 1 and rdlength == 4:
                ip = '.'.join(map(str, data[pos:pos+4]))
                debug_print(f"[DNS] Resolved {host} -> {ip} via 8.8.8.8")
                return ip

            pos += rdlength

        raise ValueError("No A record found")

    except Exception as e:
        debug_print(f"[!] DNS lookup failed for {host}: {e}")
        raise

# ----------------------------------------------------------------------
# MQTT: Skip CONNECT
# ----------------------------------------------------------------------
def is_connect_packet(data: bytes) -> bool:
    return bool(data and data[0] == 0x10)

# ----------------------------------------------------------------------
# MQTT: Buffer and Extract Full Packets
# ----------------------------------------------------------------------
def extract_mqtt_packets(buffer: bytearray) -> tuple[list[bytes], bytearray]:
    packets = []
    i = 0
    while i + 1 < len(buffer):
        rem_len = 0
        multiplier = 1
        j = i + 1
        while j < len(buffer):
            byte = buffer[j]
            rem_len += (byte & 0x7F) * multiplier
            multiplier *= 128
            j += 1
            if not (byte & 0x80):
                break
        else:
            break
        packet_len = j - i + rem_len
        if i + packet_len > len(buffer):
            break
        packet = bytes(buffer[i:i + packet_len])
        packets.append(packet)
        i += packet_len
    return packets, buffer[i:]

# ----------------------------------------------------------------------
# MQTT: Prefix topic
# ----------------------------------------------------------------------
def modify_topic_in_packet(data: bytes, prefix: str) -> bytes:
    if not data or len(data) < 4 or not prefix:
        return data

    pkt_type = data[0] >> 4
    if pkt_type not in (3, 8, 10):
        return data

    # Decode Remaining Length
    rl_start = 1
    pos = 1
    rem_len = 0
    multiplier = 1
    while pos < len(data):
        byte = data[pos]
        rem_len += (byte & 0x7F) * multiplier
        multiplier *= 128
        pos += 1
        if not (byte & 0x80):
            break
    else:
        return data

    if pos + rem_len > len(data):
        return data

    new_variable_and_payload = bytearray()
    delta = 0

    if pkt_type == 3:  # PUBLISH
        if pos + 2 > len(data):
            return data
        topic_len = int.from_bytes(data[pos:pos+2], 'big')
        topic_start = pos + 2
        topic_end = topic_start + topic_len
        if topic_end > len(data):
            return data

        try:
            topic = data[topic_start:topic_end].decode('utf-8')
        except UnicodeDecodeError:
            return data

        new_topic = prefix + topic
        new_topic_bytes = new_topic.encode('utf-8')
        new_topic_len = len(new_topic_bytes)
        delta += new_topic_len - topic_len

        new_variable_and_payload.extend(new_topic_len.to_bytes(2, 'big'))
        new_variable_and_payload.extend(new_topic_bytes)
        new_variable_and_payload.extend(data[topic_end:])

    else:  # SUBSCRIBE / UNSUBSCRIBE
        if pos + 2 > len(data):
            return data
        new_variable_and_payload.extend(data[pos:pos+2])
        pos += 2

        while pos < len(data):
            if pos + 2 > len(data):
                return data
            topic_len = int.from_bytes(data[pos:pos+2], 'big')
            topic_start = pos + 2
            topic_end = topic_start + topic_len
            if topic_end > len(data):
                return data

            try:
                topic = data[topic_start:topic_end].decode('utf-8')
            except UnicodeDecodeError:
                return data

            new_topic = prefix + topic
            new_topic_bytes = new_topic.encode('utf-8')
            new_topic_len = len(new_topic_bytes)
            delta += new_topic_len - topic_len

            new_variable_and_payload.extend(new_topic_len.to_bytes(2, 'big'))
            new_variable_and_payload.extend(new_topic_bytes)

            pos = topic_end

            if pkt_type == 8 and pos < len(data):
                new_variable_and_payload.extend(data[pos:pos+1])
                pos += 1

    # New Remaining Length
    new_rem_len = rem_len + delta
    rl_bytes = []
    tmp = new_rem_len
    while True:
        byte = tmp % 128
        tmp //= 128
        if tmp > 0:
            byte |= 0x80
        rl_bytes.append(byte)
        if tmp == 0:
            break

    # Rebuild
    new_packet = bytearray()
    new_packet.append(data[0])
    new_packet.extend(rl_bytes)
    new_packet.extend(new_variable_and_payload)

    return bytes(new_packet)

# ----------------------------------------------------------------------
# CA & Server Cert
# ----------------------------------------------------------------------
def generate_ca():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, u"MITM Proxy CA")])
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(name)
    builder = builder.not_valid_before(datetime.utcnow())
    builder = builder.not_valid_after(datetime.utcnow() + timedelta(days=3650))
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.public_key(key.public_key())
    builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return builder.sign(private_key=key, algorithm=hashes.SHA256(), backend=default_backend()), key

def generate_server_cert(ca_cert, ca_key, host):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    san = x509.SubjectAlternativeName([x509.DNSName(host)])
    builder = x509.CertificateBuilder().subject_name(name).issuer_name(ca_cert.subject)
    builder = builder.not_valid_before(datetime.utcnow())
    builder = builder.not_valid_after(datetime.utcnow() + timedelta(days=365))
    builder = builder.serial_number(x509.random_serial_number())
    builder = builder.public_key(key.public_key())
    builder = builder.add_extension(san, critical=False)
    return builder.sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend()), key

# ----------------------------------------------------------------------
# Load Config
# ----------------------------------------------------------------------
if len(sys.argv) != 2:
    print("Usage: ./mitm_ssl_proxy.py <config_file>")
    sys.exit(1)

config_file = sys.argv[1]
cfg = configparser.ConfigParser()
cfg.read(config_file)

# Proxy settings
listen_port = int(cfg['proxy']['listen_port'])
dest_host   = cfg['proxy']['dest_host']
dest_port   = int(cfg['proxy']['dest_port'])
DEBUG = cfg['proxy'].getboolean('debug', fallback=False)

# Certificate paths
CA_CERT_PATH     = cfg['proxy'].get('ca_cert', 'ca.crt')
SERVER_CERT_PATH = cfg['proxy'].get('server_cert', 'server.crt')
SERVER_KEY_PATH  = cfg['proxy'].get('server_key', 'server.key')

# Mirror settings
MIRROR_HOST = cfg['mirror']['host']
MIRROR_PORT = int(cfg['mirror']['port'])
MIRROR_USER = cfg['mirror']['username']
MIRROR_PASS = cfg['mirror']['password']

raw_prefix = cfg['mirror'].get('topic_prefix', '').strip()
if raw_prefix:
    TOPIC_PREFIX = raw_prefix.rstrip('/') + '/'
    debug_print(f"   Topic prefix ENABLED: '{TOPIC_PREFIX}'")
else:
    TOPIC_PREFIX = ''
    debug_print("   Topic prefix: DISABLED")

debug_print(f"MITM proxy: :{listen_port} to {dest_host}:{dest_port} (TLS)")
debug_print(f"Mirror to {MIRROR_HOST}:{MIRROR_PORT} (non-TLS, user={MIRROR_USER})")
debug_print(f"Using CA: {CA_CERT_PATH}, Server Cert: {SERVER_CERT_PATH}, Key: {SERVER_KEY_PATH}")

# ----------------------------------------------------------------------
# Generate Certs (if not exist)
# ----------------------------------------------------------------------
def ensure_certs():
    if not os.path.exists(CA_CERT_PATH) or not os.path.exists(SERVER_CERT_PATH) or not os.path.exists(SERVER_KEY_PATH):
        debug_print("[*] Generating certificates...")
        ca_cert, ca_key = generate_ca()
        with open(CA_CERT_PATH, "wb") as f:
            f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
        srv_cert, srv_key = generate_server_cert(ca_cert, ca_key, dest_host)
        with open(SERVER_CERT_PATH, "wb") as f:
            f.write(srv_cert.public_bytes(serialization.Encoding.PEM))
        with open(SERVER_KEY_PATH, "wb") as f:
            f.write(srv_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))
        debug_print(f"[+] Certificates generated: {CA_CERT_PATH}, {SERVER_CERT_PATH}, {SERVER_KEY_PATH}")
    else:
        debug_print(f"[+] Using existing certificates: {CA_CERT_PATH}, {SERVER_CERT_PATH}, {SERVER_KEY_PATH}")

ensure_certs()

# ----------------------------------------------------------------------
# MQTT CONNECT for Mirror
# ----------------------------------------------------------------------
def build_mqtt_connect(client_id="mitm-mirror"):
    proto = b"MQTT"
    level = bytes([4])
    flags = 0xC2
    keepalive = 60
    cid = client_id.encode()
    usr = MIRROR_USER.encode()
    pwd = MIRROR_PASS.encode()
    var = (len(proto).to_bytes(2, "big") + proto + level + bytes([flags]) +
           keepalive.to_bytes(2, "big"))
    pay = (len(cid).to_bytes(2, "big") + cid +
           len(usr).to_bytes(2, 'big') + usr +
           len(pwd).to_bytes(2, 'big') + pwd)
    rem_len = len(var) + len(pay)
    rl = []
    while True:
        b = rem_len % 128
        rem_len //= 128
        if rem_len: b |= 0x80
        rl.append(b)
        if not rem_len: break
    return bytes([0x10]) + bytes(rl) + var + pay

# ----------------------------------------------------------------------
# Global Mirror Socket
# ----------------------------------------------------------------------
mirror_sock = None
mirror_lock = threading.Lock()

def get_mirror_socket():
    global mirror_sock
    with mirror_lock:
        if mirror_sock:
            try:
                mirror_sock.send(b"", socket.MSG_PEEK)
                return mirror_sock
            except Exception:
                try: mirror_sock.close()
                except: pass
                mirror_sock = None
        debug_print("[*] Connecting to mirror broker...")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect((MIRROR_HOST, MIRROR_PORT))
        s.sendall(build_mqtt_connect())
        ack = s.recv(4)
        if len(ack) < 4 or ack[0] != 0x20 or ack[3] != 0x00:
            s.close()
            raise RuntimeError("Mirror auth failed")
        debug_print("[+] Mirror authenticated")
        mirror_sock = s
        return s

def mirror_send(data: bytes):
    max_retries = 3
    for attempt in range(max_retries):
        try:
            sock = get_mirror_socket()
            sock.sendall(data)
            return
        except Exception as e:
            debug_print(f"[!] Mirror send failed (attempt {attempt + 1}): {e}")
            with mirror_lock:
                if mirror_sock:
                    try: mirror_sock.close()
                    except: pass
                    mirror_sock = None
            if attempt == max_retries - 1:
                debug_print("[!] Mirror send FAILED permanently")
                return
            time.sleep(0.1)

# ----------------------------------------------------------------------
# Listen
# ----------------------------------------------------------------------
listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listen_sock.bind(('', listen_port))
listen_sock.listen(5)

# ----------------------------------------------------------------------
# Client Handler
# ----------------------------------------------------------------------
def handle_client(client_raw):
    addr = client_raw.getpeername()
    debug_print(f"[+] Client {addr}")

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.load_cert_chain(SERVER_CERT_PATH, SERVER_KEY_PATH)
    try:
        client_ssl = srv_ctx.wrap_socket(client_raw, server_side=True)
    except ssl.SSLError as e:
        debug_print(f"[!] TLS error: {e}")
        client_raw.close()
        return

    try:
        dest_ip = resolve_host_via_google(dest_host)
    except Exception:
        debug_print(f"[!] Cannot resolve {dest_host}, closing client")
        client_ssl.close()
        return

    dest_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        dest_sock.connect((dest_ip, dest_port))
    except Exception as e:
        debug_print(f"[!] Failed to connect to {dest_ip}:{dest_port}: {e}")
        client_ssl.close()
        return

    cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cli_ctx.check_hostname = False
    cli_ctx.verify_mode = ssl.CERT_NONE
    dest_ssl = cli_ctx.wrap_socket(dest_sock, server_hostname=dest_host)

    def client_to_dest():
        buffer = bytearray()
        while True:
            try:
                data = client_ssl.recv(4096)
                if not data:
                    break
                buffer.extend(data)

                packets, buffer = extract_mqtt_packets(buffer)
                for pkt in packets:
                    hexdump(pkt, f"CLIENT to DEST ({dest_ip}:{dest_port})")
                    dest_ssl.sendall(pkt)

                    if is_connect_packet(pkt):
                        debug_print("[*] Skipping CONNECT to mirror")
                        continue

                    pkt_type = pkt[0] >> 4
                    if pkt_type in (3, 8, 10):  # PUBLISH, SUBSCRIBE, UNSUBSCRIBE
                        if TOPIC_PREFIX:
                            modified = modify_topic_in_packet(pkt, TOPIC_PREFIX)
                            hexdump(modified, f"CLIENT to MIRROR [prefixed]")
                            mirror_send(modified)
                        else:
                            hexdump(pkt, f"CLIENT to MIRROR")
                            mirror_send(pkt)
                    else:
                        hexdump(pkt, f"CLIENT to MIRROR (type={pkt_type})")
                        mirror_send(pkt)

            except Exception as e:
                debug_print(f"[!] client_to_dest: {e}")
                break

    def dest_to_client():
        while True:
            try:
                data = dest_ssl.recv(4096)
                if not data:
                    break
                client_ssl.sendall(data)
            except Exception:
                break

    t1 = threading.Thread(target=client_to_dest, daemon=True)
    t2 = threading.Thread(target=dest_to_client, daemon=True)
    t1.start(); t2.start()
    t1.join(); t2.join()

    client_ssl.close()
    dest_ssl.close()
    debug_print(f"[-] Client {addr} disconnected")

# ----------------------------------------------------------------------
# Main Loop
# ----------------------------------------------------------------------
try:
    while True:
        cli, _ = listen_sock.accept()
        threading.Thread(target=handle_client, args=(cli,), daemon=True).start()
except KeyboardInterrupt:
    print("\n[!] Shutting down...")
finally:
    listen_sock.close()
    with mirror_lock:
        if mirror_sock:
            try: mirror_sock.close()
            except: pass
