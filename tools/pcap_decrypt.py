#!/usr/bin/env python3
"""
离线解密 pcap 中的 TLS 流量（使用项目里的 RSA 叶子私钥）

适用范围：RSA 密钥交换的密码套件（TLS_RSA_WITH_*）。这类套件没有前向保密，
拿到服务器私钥即可还原会话密钥。ECDHE_RSA / ECDHE_ECDSA 无法用私钥直接解密，
请改用 tools/capture_proxy.py 主动解密。

用法：
  python3 tools/pcap_decrypt.py --pcap capture.pcap --out decrypted
  python3 tools/pcap_decrypt.py --pcap capture.pcap --key certs/keys/xxx.key.pem

输出（每个 TLS 连接一个子目录）：
  sslkey.log                 Wireshark 可直接加载的 CLIENT_RANDOM 会话密钥
  client_plaintext.bin       客户端->服务端的 TLS 应用层明文
  server_plaintext.bin       服务端->客户端的 TLS 应用层明文
  http.jsonl                 按消息拆开的 HTTP 摘要
  report.json                连接密码套件、随机数、master secret、统计
"""
import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SUITES = {
    0x000A: ("3DES_EDE_CBC_SHA",      "sha1",   24, 20, 8,  8, False),
    0x002F: ("AES_128_CBC_SHA",       "sha1",   16, 20, 16, 16, False),
    0x0035: ("AES_256_CBC_SHA",       "sha1",   32, 20, 16, 16, False),
    0x003C: ("AES_128_CBC_SHA256",    "sha256", 16, 32, 16, 16, False),
    0x003D: ("AES_256_CBC_SHA256",    "sha256", 32, 32, 16, 16, False),
    0x009C: ("AES_128_GCM_SHA256",    "sha256", 16, 0,  4, 16, True),
    0x009D: ("AES_256_GCM_SHA384",    "sha384", 32, 0,  4, 16, True),
}


def load_key(path):
    data = open(path, "rb").read()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise SystemExit("需要 RSA 私钥，当前文件是 %s" % type(key).__name__)
    return key


# ---------------------------------------------------------------- pcap 解析
def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        raise SystemExit("pcap 文件过短")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise SystemExit("未知 pcap magic: %s" % magic.hex())
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    packets = []
    div = 1000000000.0 if nano else 1000000.0
    while off + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl]
        off += incl
        packets.append((sec + frac / div, linktype, pkt))
    return packets


def link_payload(pkt, linktype):
    if linktype == 1:
        if len(pkt) < 14:
            return None
        etype = struct.unpack("!H", pkt[12:14])[0]
        off = 14
        if etype == 0x8100 and len(pkt) >= 18:
            etype = struct.unpack("!H", pkt[16:18])[0]
            off = 18
        if etype != 0x0800:
            return None
        return pkt[off:]
    if linktype == 101:
        return pkt
    if linktype == 113:
        return pkt[16:]
    return None


def parse_tcp_packet(ts, linktype, pkt):
    ip = link_payload(pkt, linktype)
    if not ip:
        return None
    ver = ip[0] >> 4
    if ver == 4:
        if len(ip) < 20 or ip[9] != 6:
            return None
        ihl = (ip[0] & 0x0F) * 4
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        tcp = ip[ihl:]
    elif ver == 6:
        if len(ip) < 40 or ip[6] != 6:
            return None
        src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
        tcp = ip[40:]
    else:
        return None
    if len(tcp) < 20:
        return None
    sport, dport, seq, _ack, off_flags = struct.unpack("!HHIIB", tcp[:13])
    doff = (off_flags >> 4) * 4
    if doff < 20 or doff > len(tcp):
        return None
    payload = tcp[doff:]
    return (src, sport, dst, dport), seq, payload, ts


def build_flows(packets):
    flows = {}
    for ts, linktype, pkt in packets:
        parsed = parse_tcp_packet(ts, linktype, pkt)
        if not parsed:
            continue
        key, seq, payload, ts = parsed
        if not payload:
            continue
        flows.setdefault(key, []).append((seq, payload, ts))
    return flows


def assemble(segs):
    segs = sorted(segs, key=lambda x: x[0])
    out = bytearray()
    expected = None
    gaps = 0
    for seq, payload, _ts in segs:
        if expected is None:
            expected = seq
        if seq < expected:
            skip = expected - seq
            payload = payload[skip:]
            seq = expected
        if not payload:
            continue
        if seq > expected:
            gap = seq - expected
            gaps += gap
            out.extend(b"\x00" * gap)
            expected = seq
        out.extend(payload)
        expected += len(payload)
    return bytes(out), gaps


def is_client_hello(stream):
    return (len(stream) >= 6 and stream[0] == 22 and
            stream[1] in (3, 0xFE) and stream[5] == 1)


# ---------------------------------------------------------------- TLS 解析
def parse_records(stream):
    out = []
    off = 0
    while off + 5 <= len(stream):
        typ, ver, length = struct.unpack("!BHH", stream[off:off + 5])
        frag = stream[off + 5:off + 5 + length]
        if len(frag) < length:
            break
        out.append({"type": typ, "version": ver, "data": frag})
        off += 5 + length
    return out


def parse_handshakes(stream):
    out = []
    for rec in parse_records(stream):
        if rec["type"] != 22:
            continue
        data = rec["data"]
        off = 0
        while off + 4 <= len(data):
            htype = data[off]
            length = int.from_bytes(data[off + 1:off + 4], "big")
            body = data[off + 4:off + 4 + length]
            if len(body) < length:
                break
            out.append((htype, body))
            off += 4 + length
    return out


def parse_client_hello(body):
    if len(body) < 34:
        return None
    rand = body[2:34]
    off = 34
    sid_len = body[off]
    off += 1 + sid_len
    if off + 2 > len(body):
        return None
    cs_len = int.from_bytes(body[off:off + 2], "big")
    off += 2
    suites = []
    for i in range(cs_len // 2):
        suites.append(int.from_bytes(body[off + i * 2:off + i * 2 + 2], "big"))
    return {"random": rand, "ciphers": suites}


def parse_server_hello(body):
    if len(body) < 35:
        return None
    version = int.from_bytes(body[:2], "big")
    rand = body[2:34]
    off = 34
    sid_len = body[off]
    off += 1 + sid_len
    if off + 2 > len(body):
        return None
    cipher = int.from_bytes(body[off:off + 2], "big")
    return {"version": version, "random": rand, "cipher": cipher}


def parse_cke(body):
    if len(body) < 2:
        return None
    length = int.from_bytes(body[:2], "big")
    return body[2:2 + length]


# ---------------------------------------------------------------- PRF / 密钥
def _prf_hash(hash_name, secret, seed, length):
    h = getattr(hashlib, hash_name)
    out = bytearray()
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, h).digest()
        out.extend(hmac.new(secret, a + seed, h).digest())
    return bytes(out[:length])


def tls_prf(secret, label, seed, length, version, prf_hash):
    if version >= (3, 3):
        return _prf_hash(prf_hash, secret, label + seed, length)
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[-half:]
    a = _prf_hash("md5", s1, label + seed, length)
    b = _prf_hash("sha1", s2, label + seed, length)
    return bytes(x ^ y for x, y in zip(a, b))


def suite_params(suite, version):
    if suite not in SUITES:
        return None
    name, mac_hash, key_len, mac_len, iv_len, block, gcm = SUITES[suite]
    digest = {"md5": 16, "sha1": 20, "sha256": 32, "sha384": 48}[mac_hash]
    prf_hash = mac_hash if version >= (3, 3) and mac_hash in ("sha256", "sha384") else "sha256"
    return {
        "name": name, "mac_hash": mac_hash, "mac_len": digest if not gcm else 0,
        "key_len": key_len, "iv_len": iv_len, "block": block,
        "gcm": gcm, "prf_hash": prf_hash,
    }


def derive_keys(premaster, cr, sr, version, params):
    master = tls_prf(premaster, b"master secret", cr + sr, 48, version, params["prf_hash"])
    if params["gcm"]:
        need = 2 * params["key_len"] + 8
    else:
        need = 2 * params["mac_len"] + 2 * params["key_len"] + 2 * params["iv_len"]
    kb = tls_prf(master, b"key expansion", sr + cr, need, version, params["prf_hash"])
    pos = 0

    def take(n):
        nonlocal pos
        v = kb[pos:pos + n]
        pos += n
        return v

    if params["gcm"]:
        return {
            "c_key": take(params["key_len"]),
            "s_key": take(params["key_len"]),
            "c_iv": take(4),
            "s_iv": take(4),
        }, master
    return {
        "c_mac": take(params["mac_len"]),
        "s_mac": take(params["mac_len"]),
        "c_key": take(params["key_len"]),
        "s_key": take(params["key_len"]),
        "c_iv": take(params["iv_len"]),
        "s_iv": take(params["iv_len"]),
    }, master


class CipherState:
    def __init__(self, params, version, key, mac_key, iv):
        self.p = params
        self.version = version
        self.key = key
        self.mac_key = mac_key
        self.iv = iv
        self.seq = 0
        self.last_ct = b""

    def _cipher(self, iv):
        if self.p["name"].startswith("3DES"):
            return Cipher(algorithms.TripleDES(self.key), modes.CBC(iv)).decryptor()
        return Cipher(algorithms.AES(self.key), modes.CBC(iv)).decryptor()

    def decrypt(self, rec_type, rec_version, data):
        p = self.p
        if p["gcm"]:
            nonce = self.iv + data[:8]
            ct = data[8:]
            ver = rec_version.to_bytes(2, "big")
            plain_len = max(0, len(ct) - 16)
            aad = (self.seq.to_bytes(8, "big") + bytes([rec_type]) + ver +
                   plain_len.to_bytes(2, "big"))
            pt = AESGCM(self.key).decrypt(nonce, ct, aad)
            self.seq += 1
            return pt

        if self.version == (3, 1):
            iv = self.iv if self.seq == 0 else self.last_ct[-p["block"]:]
            ct = data
            self.last_ct = ct
        else:
            iv = data[:p["block"]]
            ct = data[p["block"]:]
        dec = self._cipher(iv)
        raw = dec.update(ct) + dec.finalize()
        if len(raw) < 1:
            raise ValueError("空明文")
        pad_val = raw[-1]
        pad_len = pad_val + 1
        if pad_len > len(raw) or raw[-pad_len:] != bytes([pad_val]) * pad_len:
            raise ValueError("CBC padding 校验失败")
        body_mac = raw[:-pad_len]
        mac_len = p["mac_len"]
        if len(body_mac) < mac_len:
            raise ValueError("MAC 长度不足")
        content = body_mac[:-mac_len]
        mac = body_mac[-mac_len:]
        h = getattr(hashlib, p["mac_hash"])
        want = hmac.new(
            self.mac_key,
            self.seq.to_bytes(8, "big") + bytes([rec_type]) +
            rec_version.to_bytes(2, "big") + len(content).to_bytes(2, "big") + content,
            h).digest()
        if not hmac.compare_digest(mac, want):
            raise ValueError("HMAC 校验失败")
        self.seq += 1
        return content


def decrypt_stream(stream, recs, params, version, keys, side):
    key = keys[side + "_key"]
    mac = keys.get(side + "_mac", b"")
    iv = keys[side + "_iv"]
    state = CipherState(params, version, key, mac, iv)
    plaintext = bytearray()
    encrypted = False
    ok = 0
    errors = 0
    for rec in recs:
        if rec["type"] == 20:
            encrypted = True
            continue
        if not encrypted:
            continue
        if rec["type"] not in (22, 23):
            continue
        try:
            pt = state.decrypt(rec["type"], rec["version"], rec["data"])
            ok += 1
            if rec["type"] == 23:
                plaintext.extend(pt)
        except Exception:
            errors += 1
    return bytes(plaintext), ok, errors


# ---------------------------------------------------------------- HTTP 摘要
def decode_chunked(buf, start):
    out = bytearray()
    pos = start
    while pos < len(buf):
        nl = buf.find(b"\r\n", pos)
        if nl < 0:
            break
        try:
            size = int(buf[pos:nl].split(b";")[0].strip(), 16)
        except ValueError:
            break
        pos = nl + 2
        if size == 0:
            return bytes(out), pos + 2
        out.extend(buf[pos:pos + size])
        pos += size + 2
    return bytes(out), pos


def split_http_messages(buf):
    msgs = []
    off = 0
    while off < len(buf):
        idx = buf.find(b"\r\n\r\n", off)
        if idx < 0:
            break
        head = buf[off:idx].decode("latin-1", errors="replace")
        lines = head.split("\r\n")
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        start = idx + 4
        if "chunked" in headers.get("transfer-encoding", ""):
            body, end = decode_chunked(buf, start)
        else:
            try:
                clen = int(headers.get("content-length", "0") or 0)
            except ValueError:
                clen = 0
            end = start + clen
            body = buf[start:end]
        if end > len(buf):
            break
        msgs.append({"first": lines[0] if lines else "", "headers": headers, "body": body})
        off = end
    return msgs


def write_http(out_dir, c2s, s2c):
    lines = []
    for label, buf in (("request", c2s), ("response", s2c)):
        for i, m in enumerate(split_http_messages(buf), 1):
            body = m["body"]
            rec = {
                "direction": label,
                "index": i,
                "first_line": m["first"],
                "headers": m["headers"],
                "body_len": len(body),
                "body_preview": body[:200].decode("latin-1", errors="replace"),
            }
            lines.append(json.dumps(rec, ensure_ascii=False))
    with open(os.path.join(out_dir, "http.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))


# ---------------------------------------------------------------- 主流程
def process_flow(flow_id, client_key, server_key, c2s, s2c, key, out_root):
    out_dir = os.path.join(out_root, "flow-%03d" % flow_id)
    os.makedirs(out_dir, exist_ok=True)

    hs_c = parse_handshakes(c2s)
    hs_s = parse_handshakes(s2c)
    ch = sh = cke = None
    for htype, body in hs_c:
        if htype == 1 and ch is None:
            ch = parse_client_hello(body)
        elif htype == 16 and cke is None:
            cke = parse_cke(body)
    for htype, body in hs_s:
        if htype == 2 and sh is None:
            sh = parse_server_hello(body)
    report = {
        "flow": flow_id,
        "client": "%s:%d" % client_key[:2],
        "server": "%s:%d" % server_key[:2],
    }
    if not (ch and sh and cke):
        report["status"] = "缺少 ClientHello/ServerHello/ClientKeyExchange"
        json.dump(report, open(os.path.join(out_dir, "report.json"), "w"), ensure_ascii=False, indent=2)
        return report

    version = (sh["version"] >> 8, sh["version"] & 0xFF)
    params = suite_params(sh["cipher"], version)
    if not params:
        report["status"] = "不支持的密码套件 0x%04x" % sh["cipher"]
        json.dump(report, open(os.path.join(out_dir, "report.json"), "w"), ensure_ascii=False, indent=2)
        return report

    try:
        premaster = key.decrypt(cke, padding.PKCS1v15())
    except Exception as e:
        report["status"] = "RSA 解密 premaster 失败: %s" % e
        json.dump(report, open(os.path.join(out_dir, "report.json"), "w"), ensure_ascii=False, indent=2)
        return report
    if len(premaster) != 48:
        report["status"] = "premaster 长度异常: %d" % len(premaster)
        json.dump(report, open(os.path.join(out_dir, "report.json"), "w"), ensure_ascii=False, indent=2)
        return report

    keys, master = derive_keys(premaster, ch["random"], sh["random"], version, params)
    keylog = os.path.join(out_dir, "sslkey.log")
    with open(keylog, "w") as f:
        f.write("CLIENT_RANDOM %s %s\n" % (ch["random"].hex(), master.hex()))

    c2s_recs = parse_records(c2s)
    s2c_recs = parse_records(s2c)
    c_plain, c_ok, c_err = decrypt_stream(c2s, c2s_recs, params, version, keys, "c")
    s_plain, s_ok, s_err = decrypt_stream(s2c, s2c_recs, params, version, keys, "s")

    open(os.path.join(out_dir, "client_plaintext.bin"), "wb").write(c_plain)
    open(os.path.join(out_dir, "server_plaintext.bin"), "wb").write(s_plain)
    write_http(out_dir, c_plain, s_plain)

    report.update({
        "status": "ok",
        "version": "0x%04x" % sh["version"],
        "cipher_suite": "0x%04x" % sh["cipher"],
        "cipher_name": params["name"],
        "client_random": ch["random"].hex(),
        "server_random": sh["random"].hex(),
        "master_secret": master.hex(),
        "decrypted_records": {"client": c_ok, "server": s_ok},
        "decrypt_errors": {"client": c_err, "server": s_err},
        "plaintext_bytes": {"client": len(c_plain), "server": len(s_plain)},
        "keylog": keylog,
    })
    json.dump(report, open(os.path.join(out_dir, "report.json"), "w"),
              ensure_ascii=False, indent=2)
    return report


def main():
    ap = argparse.ArgumentParser(description="用 RSA 私钥离线解密 pcap 中的 TLS")
    ap.add_argument("--pcap", required=True)
    _base = (os.path.dirname(os.path.abspath(sys.executable))
             if getattr(sys, "frozen", False)
             else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--key", default=os.path.join(_base, "pki", "leaf.key.pem"))
    ap.add_argument("--out", default="decrypted")
    args = ap.parse_args()

    key = load_key(args.key)
    packets = read_pcap(args.pcap)
    flows = build_flows(packets)
    os.makedirs(args.out, exist_ok=True)

    seen = set()
    results = []
    flow_id = 0
    for k in sorted(flows):
        rev = (k[2], k[3], k[0], k[1])
        pair = frozenset((k, rev))
        if pair in seen or rev not in flows:
            continue
        seen.add(pair)
        a, _ = assemble(flows[k])
        b, _ = assemble(flows[rev])
        if is_client_hello(a):
            client_key, c2s, s2c = k, a, b
        elif is_client_hello(b):
            client_key, c2s, s2c = rev, b, a
        else:
            continue
        server_key = (client_key[2], client_key[3], client_key[0], client_key[1])
        flow_id += 1
        r = process_flow(flow_id, client_key, server_key, c2s, s2c, key, args.out)
        results.append(r)
        print("[flow-%03d] %s -> %s : %s" % (
            flow_id, r["client"], r["server"], r.get("status")))

    json.dump(results, open(os.path.join(args.out, "summary.json"), "w"),
              ensure_ascii=False, indent=2)
    print("[OK] 处理 %d 个 TLS 连接，输出目录: %s" % (len(results), args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
