#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
万能 DNS + 万能代理（Python 版，功能对齐 WanNengDns.exe）

包含：
  1. 万能 DNS：任意域名统一解析到指定 IPv4/IPv6，UDP+TCP，查询日志与 CSV 导出
  2. 万能代理：HTTP 明文转发、HTTPS 透明/显式 MITM、纯 TCP 隧道
  3. 证书模式：auto 自动签发（自建根 CA）/ fixed 指定证书 / none 不解密隧道
  4. 证书降级：允许 TLS1.0/1.1 或强制 TLS1.2，关闭 OpenSSL SECLEVEL 限制
  5. 链接替换：通配符 URL -> 本地文件，命中后不回源，改文件立即生效
  6. 会话抓取：请求/响应摘要落盘，支持导出可读 txt

启动：
  python3 tools/universal.py --dns-port 15353 --proxy-ports 18080,18443 \
      --target4 127.0.0.1 --cert-mode auto --out universal-out

导出：
  python3 tools/universal.py --out universal-out --export-sessions sessions.txt
  python3 tools/universal.py --out universal-out --export-dns domains.csv
"""
import argparse
import fnmatch
import ipaddress
import json
import mimetypes
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time
import warnings

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BASE = (os.path.dirname(os.path.abspath(sys.executable))
        if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

warnings.filterwarnings("ignore", category=DeprecationWarning, module="ssl")

ROOT_CERT_NAME = "wannengdns-ca.crt"
ROOT_KEY_NAME = "wannengdns-ca.key.pem"
ROOT_PFX_NAME = "wannengdns-ca.pfx"

_state = {"stop": threading.Event(), "out": BASE, "capture_limit": 64}


def log(msg, level="INFO"):
    line = "[%s] [%s] %s" % (time.strftime("%H:%M:%S"), level, msg)
    print(line, flush=True)
    try:
        with open(os.path.join(_state["out"], "universal.log"), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- DNS
def parse_dns_query(data):
    if len(data) < 12:
        return None
    qd = struct.unpack("!H", data[4:6])[0]
    if qd < 1:
        return None
    off = 12
    labels = []
    saw_pointer = False
    while off < len(data):
        length = data[off]
        if length == 0:
            off += 1
            break
        if length & 0xC0:
            saw_pointer = True
            off += 2
            break
        labels.append(data[off + 1:off + 1 + length].decode("ascii", errors="replace"))
        off += 1 + length
    if saw_pointer or off + 4 > len(data):
        return None
    qtype, qclass = struct.unpack("!HH", data[off:off + 4])
    return {
        "id": struct.unpack("!H", data[0:2])[0],
        "qname": ".".join(labels) or ".",
        "qtype": qtype,
        "qclass": qclass,
        "question": data[12:off + 4],
    }


def build_dns_response(query, target4, target6, ttl):
    answer = b""
    count = 0
    if query["qtype"] == 1 and target4:
        try:
            rdata = socket.inet_aton(target4)
            answer = struct.pack("!HHHIH", 0xC00C, 1, query["qclass"], ttl, 4) + rdata
            count = 1
        except OSError:
            pass
    elif query["qtype"] == 28 and target6:
        try:
            rdata = socket.inet_pton(socket.AF_INET6, target6)
            answer = struct.pack("!HHHIH", 0xC00C, 28, query["qclass"], ttl, 16) + rdata
            count = 1
        except OSError:
            pass
    head = struct.pack("!HHHHHH", query["id"], 0x8180, 1, count, 0, 0)
    return head + query["question"] + answer


def make_dns_query(name, qtype=1):
    qname = b""
    for part in name.split("."):
        if not part:
            continue
        qname += bytes([len(part)]) + part.encode("idna")
    qname += b"\x00"
    head = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return head + qname + struct.pack("!HH", qtype, 1)


def parse_dns_answer(data, want_type=1):
    if len(data) < 12:
        return None
    qd, an = struct.unpack("!HH", data[4:8])
    off = 12
    for _ in range(qd):
        while off < len(data) and data[off] != 0:
            off += data[off] + 1
        off += 5
    for _ in range(an):
        if off >= len(data):
            break
        if data[off] & 0xC0 == 0xC0:
            off += 2
        else:
            while off < len(data) and data[off] != 0:
                off += data[off] + 1
            off += 1
        if off + 10 > len(data):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == want_type and rdlen == 4:
            return socket.inet_ntoa(rdata)
    return None


def resolve_upstream(host, servers, timeout=3.0):
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    pkt = make_dns_query(host)
    for server in servers:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (server, 53))
            data, _ = s.recvfrom(4096)
            ip = parse_dns_answer(data)
            if ip:
                return ip
        except OSError:
            pass
        finally:
            s.close()
    raise OSError("上游 DNS 解析失败: %s" % host)


class DNSServer:
    def __init__(self, bind, port, target4, target6, ttl, tcp_enabled, out):
        self.bind = bind
        self.port = port
        self.target4 = target4
        self.target6 = target6
        self.ttl = ttl
        self.tcp_enabled = tcp_enabled
        self.out = out
        self.sock = None
        self.count = 0

    def start(self):
        if not self.port:
            return
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.bind, self.port))
        threading.Thread(target=self._udp_loop, daemon=True).start()
        if self.tcp_enabled:
            t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((self.bind, self.port))
            t.listen(64)
            threading.Thread(target=self._tcp_loop, args=(t,), daemon=True).start()
        log("万能 DNS 已启动 %s:%d -> A=%s AAAA=%s TTL=%d (%s)" % (
            self.bind, self.port, self.target4 or "空", self.target6 or "空",
            self.ttl, "UDP+TCP" if self.tcp_enabled else "仅 UDP"), "OK")

    def _record(self, query, peer, answer):
        self.count += 1
        rec = {
            "ts": time.time(), "client": "%s:%s" % peer, "domain": query["qname"],
            "type": query["qtype"], "answer": answer,
        }
        with open(os.path.join(self.out, "dns-log.jsonl"), "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        log("DNS %s %s <- %s" % (query["qname"], answer, peer[0]))

    def _udp_loop(self):
        while not _state["stop"].is_set():
            try:
                data, peer = self.sock.recvfrom(4096)
            except OSError:
                break
            q = parse_dns_query(data)
            if not q:
                continue
            rsp = build_dns_response(q, self.target4, self.target6, self.ttl)
            self.sock.sendto(rsp, peer)
            typ = {1: "A", 28: "AAAA"}.get(q["qtype"], str(q["qtype"]))
            self._record(q, peer, typ)

    def _tcp_loop(self, listener):
        while not _state["stop"].is_set():
            try:
                conn, peer = listener.accept()
            except OSError:
                break
            threading.Thread(target=self._tcp_conn, args=(conn, peer), daemon=True).start()

    def _tcp_conn(self, conn, peer):
        try:
            while True:
                head = conn.recv(2)
                if len(head) < 2:
                    break
                length = struct.unpack("!H", head)[0]
                buf = b""
                while len(buf) < length:
                    chunk = conn.recv(length - len(buf))
                    if not chunk:
                        return
                    buf += chunk
                q = parse_dns_query(buf)
                if not q:
                    continue
                rsp = build_dns_response(q, self.target4, self.target6, self.ttl)
                conn.sendall(struct.pack("!H", len(rsp)) + rsp)
                typ = {1: "A", 28: "AAAA"}.get(q["qtype"], str(q["qtype"]))
                self._record(q, peer, typ)
        except OSError:
            pass
        finally:
            conn.close()


# ------------------------------------------------------------ 替换规则
class ReplaceRules:
    def __init__(self, path):
        self.path = path
        self.mtime = 0
        self.rules = []
        self.reload(force=True)

    def reload(self, force=False):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            if force:
                self.rules = []
            return
        if not force and mtime == self.mtime:
            return
        self.mtime = mtime
        rules = []
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    pattern, target = line.split("=", 1)
                    rules.append((pattern.strip().lower(), target.strip()))
        except OSError:
            pass
        self.rules = rules
        log("链接替换规则已加载 %d 条" % len(rules), "OK")

    def match(self, url):
        self.reload()
        low = url.lower()
        for pattern, target in self.rules:
            if fnmatch.fnmatch(low, pattern):
                return target
        return None


# ------------------------------------------------------------ 证书管理
class CertManager:
    def __init__(self, out, mode, cert_file, key_file, allow_weak, force_tls12):
        self.out = out
        self.mode = mode
        self.cert_file = cert_file
        self.key_file = key_file
        self.allow_weak = allow_weak
        self.force_tls12 = force_tls12
        self.cache = {}
        self.root_cert = None
        self.root_key = None
        self.fixed_ctx = None
        _state["out"] = out
        os.makedirs(os.path.join(out, "certs"), exist_ok=True)
        if mode == "auto":
            self._ensure_root()
        elif mode == "fixed":
            self._load_fixed()

    def _configure(self, ctx):
        legacy = (
            "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
            "AES256-GCM-SHA384:AES128-GCM-SHA256:"
            "ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-SHA256:"
            "ECDHE-ECDSA-AES256-SHA384:ECDHE-ECDSA-AES128-SHA256:"
            "ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:"
            "ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:"
            "AES256-SHA256:AES128-SHA256:AES256-SHA:AES128-SHA:DES-CBC3-SHA"
            ":@SECLEVEL=0")
        try:
            ctx.set_ciphers(legacy if self.allow_weak else "DEFAULT:@SECLEVEL=0")
        except Exception:
            try:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except Exception:
                pass
        import warnings as _w
        with _w.catch_warnings():
            _w.simplefilter("ignore", DeprecationWarning)
            try:
                if self.force_tls12:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                elif self.allow_weak:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                else:
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            except Exception:
                pass
        ctx.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        return ctx

    def _ensure_root(self):
        cert_path = os.path.join(self.out, ROOT_CERT_NAME)
        key_path = os.path.join(self.out, ROOT_KEY_NAME)
        if os.path.exists(cert_path) and os.path.exists(key_path):
            self.root_cert = x509.load_pem_x509_certificate(open(cert_path, "rb").read())
            self.root_key = serialization.load_pem_private_key(
                open(key_path, "rb").read(), None)
            log("已加载自建根 CA: %s" % cert_path, "OK")
        else:
            self.root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, "WanNengDns Root CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "90apt.com"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "WanNengDns"),
            ])
            now = __import__("datetime").datetime.now(__import__("datetime").timezone.utc)
            self.root_cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(self.root_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - __import__("datetime").timedelta(days=1))
                .not_valid_after(now + __import__("datetime").timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=True, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False), critical=True)
                .sign(self.root_key, hashes.SHA256()))
            with open(cert_path, "wb") as f:
                f.write(self.root_cert.public_bytes(serialization.Encoding.PEM))
            with open(key_path, "wb") as f:
                f.write(self.root_key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
            log("已生成自建根 CA: %s" % cert_path, "OK")
        pfx = os.path.join(self.out, ROOT_PFX_NAME)
        if not os.path.exists(pfx):
            try:
                data = pkcs12.serialize_key_and_certificates(
                    b"WanNengDns", self.root_key, self.root_cert, None,
                    serialization.NoEncryption())
                with open(pfx, "wb") as f:
                    f.write(data)
                log("已导出根证书 PFX: %s" % pfx, "OK")
            except Exception as e:
                log("导出 PFX 失败: %s" % e, "WARN")

    def _load_fixed(self):
        if not self.cert_file or not os.path.exists(self.cert_file):
            raise SystemExit("指定证书文件不存在: %s" % self.cert_file)
        if not self.key_file or not os.path.exists(self.key_file):
            raise SystemExit("指定私钥文件不存在: %s" % self.key_file)
        certs = x509.load_pem_x509_certificates(open(self.cert_file, "rb").read())
        if not certs:
            raise SystemExit("证书文件里没有证书: %s" % self.cert_file)
        key = serialization.load_pem_private_key(open(self.key_file, "rb").read(), None)

        # 叶子必须在最前；后端按 issuer->subject 排序去重，保证 OpenSSL 能建链
        leaf, rest = certs[0], certs[1:]
        chain = [leaf]
        pool = list(rest)
        while pool:
            cur = chain[-1]
            nxt = next((c for c in pool if c.subject == cur.issuer
                        and c.public_bytes(serialization.Encoding.DER)
                        != cur.public_bytes(serialization.Encoding.DER)), None)
            if nxt is None:
                break
            chain.append(nxt)
            pool.remove(nxt)
        # 排序后剩下的（另一条交叉签名路径）原样附在末尾，路径构建会自己回溯
        for c in pool:
            if all(c.public_bytes(serialization.Encoding.DER) !=
                   x.public_bytes(serialization.Encoding.DER) for x in chain):
                chain.append(c)

        chain_path = os.path.join(self.out, "cert-chain.pem")
        with open(chain_path, "wb") as f:
            for c in chain:
                f.write(c.public_bytes(serialization.Encoding.PEM))

        ctx = self._configure(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        ctx.load_cert_chain(certfile=chain_path, keyfile=self.key_file)
        self.fixed_ctx = ctx
        self.cert_file = chain_path        # 后续诊断按归一化后的链看

        same = (hasattr(leaf.public_key(), "public_numbers") and
                leaf.public_key().public_numbers() == key.public_key().public_numbers())
        log("指定证书 %s，私钥匹配=%s，下发证书链 %d 张" % (
            os.path.basename(chain_path), same, len(chain)), "OK" if same else "ERROR")
        for i, c in enumerate(chain):
            log("  链 %d: %s  <-  %s" % (
                i, c.subject.rfc4514_string()[:64], c.issuer.rfc4514_string()[:52]))
        if not same:
            log("私钥与叶子证书不匹配，握手一定失败：请重新生成或指定配套的 cert/key", "ERROR")

        leaf_key = type(leaf.public_key()).__name__
        if "EllipticCurve" in leaf_key:
            log("叶子是 EC 密钥：只能用 ECDHE_ECDSA 套件，老车机常因套件不匹配握手失败；"
                "建议在 GUI 把「叶子密钥」改成 RSA 2048 重新生成", "WARN")

        roots = {c.issuer.rfc4514_string() for c in chain if c.subject != c.issuer}
        chain_subjects = {c.subject.rfc4514_string() for c in chain}
        missing = [r for r in roots if r not in chain_subjects]
        if len(chain) <= 2:
            log("链只有 %d 张、仅一条信任路径；设备若没有 %s 这张根，会报 "
                "certificate unknown。重新「生成弱证书」会把两条交叉签名路径一起写进 chain.pem"
                % (len(chain), missing[0] if missing else "对应根"), "WARN")
        log("证书模式：固定证书（SAN 以外的域名会报域名不匹配）", "WARN")

    def context_for(self, host):
        if self.mode == "none":
            return None
        if self.mode == "fixed":
            return self.fixed_ctx
        if host in self.cache:
            return self.cache[host]
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in host)
        cert_path = os.path.join(self.out, "certs", safe + ".crt")
        key_path = os.path.join(self.out, "certs", safe + ".key.pem")
        if not (os.path.exists(cert_path) and os.path.exists(key_path)):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            import datetime as dt
            now = dt.datetime.now(dt.timezone.utc)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
            sans = [x509.DNSName(host)]
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(host)))
            except ValueError:
                pass
            builder = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(self.root_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=825))
                .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                               critical=False))
            leaf = builder.sign(self.root_key, hashes.SHA256())
            with open(cert_path, "wb") as f:
                f.write(leaf.public_bytes(serialization.Encoding.PEM))
                f.write(self.root_cert.public_bytes(serialization.Encoding.PEM))
            with open(key_path, "wb") as f:
                f.write(key.private_bytes(
                    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption()))
            log("为 %s 签发证书 -> %s" % (host, cert_path))
        ctx = self._configure(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        self.cache[host] = ctx
        return ctx


# ------------------------------------------------------------ HTTP 工具
def read_http_request(sock):
    buf = bytearray()
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        raise OSError("HTTP 请求头不完整")
    head = bytes(buf[:idx]).decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    first = lines[0]
    parts = first.split()
    method = parts[0] if parts else ""
    path = parts[1] if len(parts) > 1 else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    body = bytes(buf[idx + 4:])
    try:
        need = int(headers.get("content-length", "0") or 0)
    except ValueError:
        need = 0
    while len(body) < need:
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return method, path, headers, body[:need] if need else body, first


def response_complete(buf):
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        return False
    head = buf[:idx].decode("latin-1", errors="replace").lower()
    body = buf[idx + 4:]
    if "transfer-encoding: chunked" in head:
        return b"\r\n0\r\n" in body or body.rstrip().endswith(b"0")
    import re
    m = re.search(r"content-length:\s*(\d+)", head)
    if m:
        return len(body) >= int(m.group(1))
    return False


def read_http_response(sock):
    buf = bytearray()
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
        if response_complete(bytes(buf)):
            break
    return bytes(buf)


def send_response(sock, status, headers, body):
    head = "HTTP/1.1 %s\r\n" % status
    for k, v in headers.items():
        head += "%s: %s\r\n" % (k, v)
    head += "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
    sock.sendall(head.encode("latin-1") + body)


def parse_sni(peek):
    if len(peek) < 9 or peek[0] != 22 or peek[1] != 3:
        return None
    htype = peek[5]
    hlen = int.from_bytes(peek[6:9], "big")
    data = peek[9:9 + hlen]
    if htype != 1 or len(data) < 34:
        return None
    off = 34
    sid = data[off]
    off += 1 + sid
    if off + 2 > len(data):
        return None
    cs = int.from_bytes(data[off:off + 2], "big")
    off += 2 + cs
    if off >= len(data):
        return None
    comp = data[off]
    off += 1 + comp
    if off + 2 > len(data):
        return None
    ext_len = int.from_bytes(data[off:off + 2], "big")
    off += 2
    end = min(len(data), off + ext_len)
    while off + 4 <= end:
        etype = int.from_bytes(data[off:off + 2], "big")
        elen = int.from_bytes(data[off + 2:off + 4], "big")
        off += 4
        val = data[off:off + elen]
        off += elen
        if etype == 0 and len(val) >= 5:
            nlen = int.from_bytes(val[3:5], "big")
            return val[5:5 + nlen].decode("ascii", errors="replace")
    return None


def record_session(client, method, url, status, note, req_raw, rsp_raw):
    limit = _state["capture_limit"] * 1024
    rec = {
        "ts": time.time(), "client": client, "method": method, "url": url,
        "status": status, "note": note,
        "request": req_raw[:limit].decode("latin-1", errors="replace"),
        "response": rsp_raw[:limit].decode("latin-1", errors="replace"),
        "request_bytes": len(req_raw), "response_bytes": len(rsp_raw),
    }
    with open(os.path.join(_state["out"], "proxy-sessions.jsonl"), "a",
              encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    log("%s %s -> %s [%s] %s" % (method, url, status, note, client))


# ------------------------------------------------------------ 代理核心
class Proxy:
    def __init__(self, args):
        self.args = args
        self.servers = [s.strip() for s in args.upstream_dns.split(",") if s.strip()]
        self.rules = ReplaceRules(args.replace_rules)
        self.certs = CertManager(args.out, args.cert_mode, args.cert_file,
                                 args.key_file, args.allow_weak_tls, args.force_tls12)
        if args.cert_mode == "auto":
            log("证书模式：自动签发。根证书给设备安装后即可解密：%s" %
                os.path.join(args.out, ROOT_CERT_NAME), "OK")
        elif args.cert_mode == "none":
            log("证书模式：不解密（纯 TCP 隧道）", "WARN")
        log("上游 DNS: %s" % ", ".join(self.servers))

    def start(self):
        for port in self.args.proxy_ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((self.args.proxy_bind, port))
            except OSError as e:
                extra = ""
                if getattr(e, "errno", None) in (48, 98, 10048):
                    extra = (" 端口已被别的进程占用：抓包代理(capture_proxy)也默认监听 443，"
                             "两者不能同时抢同一个端口。抓包请让流量走本服务，"
                             "或在抓包页把端口改成 8443 之类")
                log("绑定 %s:%d 失败: %s%s" % (self.args.proxy_bind, port, e, extra), "ERROR")
                continue
            s.listen(128)
            threading.Thread(target=self._accept_loop, args=(s, port), daemon=True).start()
            log("代理已监听 %s:%d" % (self.args.proxy_bind, port), "OK")

    def _accept_loop(self, listener, port):
        while not _state["stop"].is_set():
            try:
                conn, addr = listener.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr, port), daemon=True).start()

    def _handle(self, conn, addr, port):
        client = "%s:%s" % addr
        try:
            peek = conn.recv(4096, socket.MSG_PEEK)
            if not peek:
                return
            if peek[:1] == b"\x16" and peek[1:2] == b"\x03":
                self._handle_tls(conn, client, None)
                return
            method, path, headers, body, _raw = read_http_request(conn)
            if method.upper() == "CONNECT":
                host = path.split(":")[0]
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self._handle_tls(conn, client, host)
                return
            self._handle_http(conn, client, method, path, headers, body, False)
        except Exception as e:
            log("%s 处理异常: %s: %s" % (client, type(e).__name__, e), "ERROR")
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _handle_tls(self, conn, client, connect_host):
        try:
            peek = conn.recv(4096, socket.MSG_PEEK)
            host = connect_host or parse_sni(peek) or "unknown"
            if self.args.cert_mode == "none":
                self._tunnel(conn, client, host, 443)
                return
            ctx = self.certs.context_for(host)
            tls = ctx.wrap_socket(conn, server_side=True)
            try:
                method, path, headers, body, _raw = read_http_request(tls)
                self._handle_http(tls, client, method, path, headers, body, True, host)
            finally:
                tls.close()
        except Exception as e:
            msg = "%s: %s" % (type(e).__name__, e)
            hint = ""
            low = msg.lower()
            if "certificate_unknown" in low or "unknown ca" in low:
                hint = ("设备不认这条链。三种处置：① 重新「生成弱证书」拿到 4 张双路径链；"
                        "② 把叶子密钥换成 RSA 2048 再生成；"
                        "③ 改用「自动签发」并把自建根证书装进设备信任库")
            elif "unknown_ca" in low or "self signed" in low or "unable to get" in low:
                hint = "设备信任库缺少链根，走「自动签发 + 装根」这条最稳"
            elif "no shared cipher" in low or "wrong version number" in low:
                hint = "设备与代理没有共同套件/协议版本：勾选「允许弱 TLS 1.0/1.1」或换 RSA 叶子"
            log("TLS %s 处理失败: %s%s" % (client, msg, (" | 提示：" + hint) if hint else ""),
                "ERROR")

    def _tunnel(self, conn, client, host, port):
        try:
            ip = resolve_upstream(host, self.servers)
            up = socket.create_connection((ip, port), timeout=10)
        except Exception as e:
            log("隧道连接上游失败 %s:%d: %s" % (host, port, e), "ERROR")
            return
        log("[隧道] %s -> %s:%d (%s)" % (client, host, port, ip))

        def relay(src, dst):
            try:
                while not _state["stop"].is_set():
                    r, _, _ = select.select([src], [], [], 1.0)
                    if not r:
                        continue
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=relay, args=(conn, up), daemon=True)
        t2 = threading.Thread(target=relay, args=(up, conn), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        up.close()

    def _handle_http(self, sock, client, method, path, headers, body, tls, sni=None):
        host = headers.get("host", sni or "").split(":")[0]
        if not host and path.startswith("http"):
            host = path.split("/")[2].split(":")[0]
        if not host:
            send_response(sock, "400 Bad Request", {}, b"missing Host")
            record_session(client, method, path, "400", "缺少 Host", b"", b"")
            return
        scheme = "https" if tls else "http"
        url = "%s://%s%s" % (scheme, host, path if path.startswith("/") else "/" + path)
        target = self.rules.match(url)
        if target:
            full = target if os.path.isabs(target) else os.path.join(BASE, target)
            if os.path.exists(full):
                data = open(full, "rb").read()
                ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
                send_response(sock, "200 OK", {"Content-Type": ctype}, data)
                record_session(client, method, url, "200", "替换 -> " + target,
                               body, data)
            else:
                msg = ("替换规则指向的本地文件不存在: " + full).encode("utf-8")
                send_response(sock, "404 Not Found", {"Content-Type": "text/plain"}, msg)
                record_session(client, method, url, "404", "替换文件缺失", body, msg)
            return

        port = 443 if tls else 80
        try:
            ip = resolve_upstream(host, self.servers)
            up = socket.create_connection((ip, port), timeout=15)
            if tls:
                uctx = ssl._create_unverified_context()
                uctx.minimum_version = ssl.TLSVersion.TLSv1_2
                up = uctx.wrap_socket(up, server_hostname=host)
        except Exception as e:
            msg = ("Bad Gateway: %s" % e).encode("utf-8")
            send_response(sock, "502 Bad Gateway", {"Content-Type": "text/plain"}, msg)
            record_session(client, method, url, "502", "上游失败", body, msg)
            return
        req = ("%s %s HTTP/1.1\r\n" % (method, path)).encode("latin-1")
        for k, v in headers.items():
            if k in ("proxy-connection", "connection"):
                continue
            req += ("%s: %s\r\n" % (k, v)).encode("latin-1")
        req += b"Connection: close\r\n"
        if body:
            req += b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        req += b"\r\n" + body
        try:
            up.sendall(req)
            raw = read_http_response(up)
            sock.sendall(raw)
            status = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            record_session(client, method, url, status, "回源 " + ip, body, raw)
        except Exception as e:
            log("回源转发失败 %s: %s" % (url, e), "ERROR")
        finally:
            up.close()


# ---------------------------------------------------------------- 导出
def export_sessions(path):
    src = os.path.join(_state["out"], "proxy-sessions.jsonl")
    if not os.path.exists(src):
        raise SystemExit("没有会话记录: %s" % src)
    lines = []
    with open(src, "r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            lines.append("### %s  %s %s -> %s" % (
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts"])),
                r["method"], r["url"], r["status"]))
            lines.append("客户端: %s   备注: %s" % (r["client"], r["note"]))
            lines.append("---- 请求 (%d bytes) ----" % r["request_bytes"])
            lines.append(r["request"])
            lines.append("---- 响应 (%d bytes) ----" % r["response_bytes"])
            lines.append(r["response"])
            lines.append("")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print("已导出会话 -> %s" % path)


def export_dns(path):
    src = os.path.join(_state["out"], "dns-log.jsonl")
    if not os.path.exists(src):
        raise SystemExit("没有 DNS 记录: %s" % src)
    seen = {}
    with open(src, "r", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            d = r["domain"]
            if d not in seen:
                seen[d] = {"count": 0, "type": r["type"], "answer": r["answer"],
                           "first": r["ts"], "last": r["ts"]}
            seen[d]["count"] += 1
            seen[d]["last"] = r["ts"]
    with open(path, "w", encoding="utf-8") as f:
        f.write("域名,查询次数,查询类型,最近应答,首次出现,最近出现\n")
        for d, v in seen.items():
            f.write("%s,%d,%s,%s,%s,%s\n" % (
                d, v["count"], v["type"], v["answer"],
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["first"])),
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["last"]))))
    print("已导出域名 -> %s" % path)


# ---------------------------------------------------------------- 入口
def main():
    ap = argparse.ArgumentParser(description="万能 DNS + 万能代理")
    ap.add_argument("--out", default=os.path.join(BASE, "universal-out"))
    ap.add_argument("--dns-bind", default="0.0.0.0")
    ap.add_argument("--dns-port", type=int, default=53)
    ap.add_argument("--target4", default="192.168.137.1")
    ap.add_argument("--target6", default="")
    ap.add_argument("--ttl", type=int, default=60)
    ap.add_argument("--no-tcp-dns", action="store_true")
    ap.add_argument("--proxy-bind", default="0.0.0.0")
    ap.add_argument("--proxy-ports", default="80,443")
    ap.add_argument("--upstream-dns", default="223.5.5.5,114.114.114.114")
    ap.add_argument("--cert-mode", choices=["auto", "fixed", "none"], default="auto")
    ap.add_argument("--cert-file", default="")
    ap.add_argument("--key-file", default="")
    ap.add_argument("--allow-weak-tls", action="store_true")
    ap.add_argument("--force-tls12", action="store_true")
    ap.add_argument("--replace-rules", default=os.path.join(BASE, "replace-rules.txt"))
    ap.add_argument("--capture-limit", type=int, default=64, help="每条会话保留 KB")
    ap.add_argument("--export-sessions", metavar="FILE")
    ap.add_argument("--export-dns", metavar="FILE")
    ap.add_argument("--seconds", type=float, default=0)
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    _state["out"] = args.out
    _state["capture_limit"] = args.capture_limit

    if args.export_sessions:
        export_sessions(args.export_sessions)
        return 0
    if args.export_dns:
        export_dns(args.export_dns)
        return 0

    args.proxy_ports = [int(p.strip()) for p in args.proxy_ports.split(",")
                        if p.strip().isdigit()]

    dns = DNSServer(args.dns_bind, args.dns_port, args.target4, args.target6,
                    args.ttl, not args.no_tcp_dns, args.out)
    dns.start()
    proxy = Proxy(args)
    proxy.start()
    log("万能服务就绪。按 Ctrl+C 停止。", "OK")
    try:
        if args.seconds > 0:
            _state["stop"].wait(args.seconds)
        else:
            while not _state["stop"].is_set():
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        _state["stop"].set()
        log("万能服务已停止", "SYS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
