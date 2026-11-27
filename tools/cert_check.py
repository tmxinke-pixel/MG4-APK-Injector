#!/usr/bin/env python3
"""
证书链自检：判断下发给设备的证书链为什么会被拒绝。

用法：
  python3 tools/cert_check.py                        # 默认检查 pki/chain.pem + pki/leaf.key.pem
  python3 tools/cert_check.py --chain x.pem --key y.pem
  python3 tools/cert_check.py --ca device-ca.pem     # 用设备信任库模拟握手
  python3 tools/cert_check.py --sni prod-r-platform.z-onesoft.com
  python3 tools/cert_check.py --no-handshake         # 只做离线结构检查
  python3 tools/cert_check.py --json                 # 机器可读输出

检查项：
  1. 链顺序、每级签名能否由上一级验证
  2. 叶子公钥与私钥是否匹配
  3. 有效期 / SAN / 密钥类型（EC 叶子在老旧设备上常被拒）
  4. 链有几条可达路径，终点是自签根还是"客户端信任库里的根"
  5. 本地模拟一次 TLS 握手，区分「信任失败」和「协议/套件失败」
"""
import argparse
import json
import os
import socket
import ssl
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import serialization

BASE = (os.path.dirname(os.path.abspath(sys.executable))
        if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_CHAIN = os.path.join(BASE, "pki", "chain.pem")
DEFAULT_KEY = os.path.join(BASE, "pki", "leaf.key.pem")


# ------------------------------------------------------------------ 基础工具
def load_certs(path):
    data = open(path, "rb").read()
    try:
        return x509.load_pem_x509_certificates(data)
    except Exception:
        import re
        blocks = re.findall(
            r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", data.decode("latin-1"), re.S)
        return [x509.load_pem_x509_certificate(b.encode()) for b in blocks]


def cn(name):
    for attr in name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME):
        return attr.value
    return name.rfc4514_string()


def key_info(cert):
    try:
        pub = cert.public_key()
        name = type(pub).__name__
        if "RSA" in name:
            return "RSA %d" % pub.key_size, "rsa"
        if "EllipticCurve" in name:
            return "EC P-%d" % pub.key_size, "ec"
        if "Ed25519" in name:
            return "Ed25519", "ed"
        return name, "other"
    except Exception:
        return "?", "other"


def is_self_signed(cert):
    return cert.subject == cert.issuer


def verify_link(child, parent):
    """用 parent 的公钥验证 child 的签名。返回 (ok, 原因)。"""
    try:
        child.verify_directly_issued_by(parent)
        return True, ""
    except Exception as e:
        return False, "%s: %s" % (type(e).__name__, e)


# ------------------------------------------------------------------ 链结构
def build_paths(certs):
    """
    以第一张为叶子，穷举 issuer->subject 能接上的路径。
    返回 [[cert, ...], ...]，每条路径从叶子走到链内能找到的最后一张。
    """
    leaf = certs[0]
    rest = certs[1:]
    paths = []

    def walk(chain, pool):
        cur = chain[-1]
        if is_self_signed(cur):
            paths.append(list(chain))
            return
        cands = [c for c in pool if c.subject == cur.issuer]
        if not cands:
            paths.append(list(chain))       # 断在信任库
            return
        for c in cands:
            remaining = [p for p in pool if p is not c]
            walk(chain + [c], remaining)

    walk([leaf], rest)
    if not paths:
        paths = [[leaf]]
    # 去重（同一串 DER 序列）
    seen, out = set(), []
    for p in paths:
        sig = tuple(c.public_bytes(serialization.Encoding.DER) for c in p)
        if sig not in seen:
            seen.add(sig)
            out.append(p)
    return out


def check_chain(chain_path, key_path):
    if not os.path.exists(chain_path):
        raise SystemExit("找不到证书链：%s" % chain_path)
    certs = load_certs(chain_path)
    if not certs:
        raise SystemExit("证书链为空：%s" % chain_path)

    rows = []
    for i, c in enumerate(certs):
        kt, kk = key_info(c)
        rows.append({
            "index": i,
            "common_name": cn(c.subject),
            "subject": c.subject.rfc4514_string(),
            "issuer": c.issuer.rfc4514_string(),
            "issuer_cn": cn(c.issuer),
            "key": kt,
            "key_kind": kk,
            "sig_alg": c.signature_algorithm_oid._name,
            "not_before": c.not_valid_before_utc.isoformat(),
            "not_after": c.not_valid_after_utc.isoformat(),
            "self_signed": is_self_signed(c),
        })
        try:
            san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            rows[-1]["san"] = [str(n.value) for n in san]
        except x509.ExtensionNotFound:
            rows[-1]["san"] = []

    result = {
        "chain_file": chain_path,
        "key_file": key_path,
        "count": len(certs),
        "certs": rows,
        "problems": [],
        "warnings": [],
        "paths": [],
    }

    # 1) 键匹配
    if key_path and os.path.exists(key_path):
        try:
            key = serialization.load_pem_private_key(open(key_path, "rb").read(), None)
            same = (hasattr(certs[0].public_key(), "public_numbers") and
                    certs[0].public_key().public_numbers() == key.public_key().public_numbers())
            result["key_match"] = same
            if not same:
                result["problems"].append("叶子公钥与私钥不匹配（设备握手会失败）")
        except Exception as e:
            result["key_match"] = None
            result["problems"].append("私钥读取失败：%s" % e)
    else:
        result["key_match"] = None
        result["warnings"].append("未提供私钥，跳过键匹配检查")

    # 2) 相邻级签名（只有签发者确实在链里时才校验，双路径链会跳过旁支）
    subjects = {c.subject.rfc4514_string() for c in certs}
    for i in range(len(certs) - 1):
        child, parent = certs[i], certs[i + 1]
        if child.issuer != parent.subject:
            if child.issuer.rfc4514_string() in subjects:
                result["warnings"].append(
                    "第 %d 张的签发者 (%s) 在链里存在，但没排在它后面；"
                    "顺序问题可能导致部分客户端建链失败" % (i, cn(child.issuer)))
            continue
        ok, why = verify_link(child, parent)
        if not ok:
            result["problems"].append("第 %d 张签名无法由第 %d 张验证：%s" % (i, i + 1, why))
    # 旁支证书也校验一次（顺序不同但签发者在链里的情况）
    for i, child in enumerate(certs):
        for parent in certs[i + 1:]:
            if child.issuer == parent.subject and child.subject != parent.subject:
                ok, why = verify_link(child, parent)
                if not ok:
                    result["problems"].append(
                        "第 %d 张签名无法由「%s」验证：%s" % (i, cn(parent.subject), why))

    # 3) 叶子属性
    leaf = certs[0]
    if not rows[0]["san"]:
        result["warnings"].append("叶子证书没有 SAN，现代客户端会直接拒绝")
    kt, kk = key_info(leaf)
    if kk == "ec":
        result["warnings"].append(
            "叶子是 EC 密钥（%s）：只支持 ECDHE_ECDSA 套件，"
            "老旧车机/Android 4.x 常因此握手失败，建议改用 RSA 2048 叶子" % kt)

    # 4) 路径
    paths = build_paths(certs)
    for p in paths:
        last = p[-1]
        result["paths"].append({
            "length": len(p),
            "chain": [cn(c.subject) for c in p],
            "terminal": cn(last.subject),
            "self_signed": is_self_signed(last),
            "note": ("链内自签根" if is_self_signed(last)
                     else "终止于客户端信任库中的根：%s" % cn(last.issuer)),
        })
    result["distinct_roots"] = sorted({p["terminal"] for p in result["paths"]})

    missing = [r for r in rows if not r["self_signed"] and
               r["issuer"] not in {x["subject"] for x in rows}]
    for m in missing:
        result["warnings"].append(
            "链中缺少「%s」的签发者 %s：需要设备信任库自带该根，否则报证书未知"
            % (m["common_name"], m["issuer_cn"]))
    return result, certs


# ------------------------------------------------------------------ 握手自检
def handshake_probe(chain_path, key_path, ca_file=None, sni=None, tls_max=None,
                    ciphers=None, timeout=6):
    """
    起一个只处理一次握手的本地 TLS 服务，用给定信任库去连。
    返回 dict：ok / error / verify_error / protocol / cipher。
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.set_ciphers(ciphers or "DEFAULT:@SECLEVEL=0")
    except Exception:
        pass
    import warnings as _w
    with _w.catch_warnings():
        _w.simplefilter("ignore", DeprecationWarning)
        if tls_max == "1.2":
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        elif tls_max == "1.0":
            ctx.maximum_version = ssl.TLSVersion.TLSv1
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.load_cert_chain(chain_path, key_path)

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    box = {}

    def serve():
        try:
            srv.settimeout(timeout)
            conn, _ = srv.accept()
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
                box["ok"] = True
                box["protocol"] = tls.version()
                box["cipher"] = tls.cipher()[0]
                tls.close()
            except Exception as e:
                box["ok"] = False
                box["error"] = "%s: %s" % (type(e).__name__, e)
        except Exception as e:
            box.setdefault("ok", False)
            box.setdefault("error", "server: %s: %s" % (type(e).__name__, e))
        finally:
            try:
                srv.close()
            except OSError:
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()

    cctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    cctx.check_hostname = False
    cctx.verify_mode = ssl.CERT_REQUIRED
    if ca_file:
        cctx.load_verify_locations(cafile=ca_file)
    else:
        cctx.load_default_certs()
    import warnings as _w2
    with _w2.catch_warnings():
        _w2.simplefilter("ignore", DeprecationWarning)
        if tls_max == "1.2":
            cctx.maximum_version = ssl.TLSVersion.TLSv1_2
    try:
        cctx.set_ciphers(ciphers or "DEFAULT:@SECLEVEL=0")
    except Exception:
        pass

    out = {"port": port, "ca_file": ca_file or "<系统默认信任库>"}
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        try:
            cli = cctx.wrap_socket(raw, server_hostname=sni or "localhost")
            out["ok"] = True
            out["protocol"] = cli.version()
            out["cipher"] = cli.cipher()[0]
            cli.close()
        except ssl.SSLCertVerificationError as e:
            out["ok"] = False
            out["verify_error"] = getattr(e, "verify_message", "") or str(e)
            out["error"] = "CERT_VERIFY: %s" % out["verify_error"]
        except Exception as e:
            out["ok"] = False
            out["error"] = "%s: %s" % (type(e).__name__, e)
    finally:
        t.join(timeout)
        try:
            srv.close()
        except OSError:
            pass
    if "ok" not in out:
        out["ok"] = bool(box.get("ok"))
        out["error"] = box.get("error", "握手超时")
    out["server_side"] = box
    return out


# ------------------------------------------------------------------ 输出
def print_report(res, hs=None):
    print("=" * 78)
    print("证书链自检   %s" % res["chain_file"])
    print("=" * 78)
    print("%-4s %-10s %-40s %-9s %-22s" % ("#", "类型", "主体 CN", "密钥", "签名算法"))
    print("-" * 78)
    for r in res["certs"]:
        kind = "叶子" if r["index"] == 0 else ("自签根" if r["self_signed"] else "中间")
        print("%-4d %-10s %-40s %-9s %-22s" % (
            r["index"], kind, r["common_name"][:40], r["key"], r["sig_alg"]))
        print("     签发者: %s" % r["issuer_cn"][:60])
        if r["san"]:
            print("     SAN   : %s" % ", ".join(r["san"])[:70])
        print("     有效期: %s ~ %s" % (r["not_before"][:10], r["not_after"][:10]))
    print("-" * 78)
    print("私钥匹配: %s" % {True: "是", False: "否", None: "未检查"}[res.get("key_match")])
    print("可达路径: %d 条" % len(res["paths"]))
    for i, p in enumerate(res["paths"], 1):
        print("  路径 %d（%d 张）: %s" % (i, p["length"], " -> ".join(p["chain"])))
        print("        终点: %s" % p["note"])

    if res["warnings"]:
        print("-" * 78)
        for w in res["warnings"]:
            print("[WARN] %s" % w)
    if res["problems"]:
        print("-" * 78)
        for p in res["problems"]:
            print("[ERROR] %s" % p)

    if hs is not None:
        print("-" * 78)
        print("本地握手模拟（信任库：%s）" % hs["ca_file"])
        if hs.get("ok"):
            print("[OK] 握手成功   协议 %s   套件 %s" % (hs.get("protocol"), hs.get("cipher")))
        else:
            print("[FAIL] %s" % hs.get("error"))
            if hs.get("verify_error"):
                print("       这是信任链问题：客户端不认我们的链，"
                      "不是端口或协议问题。")

    print("-" * 78)
    print("结论与处置：")
    for line in advise(res, hs):
        print("  - %s" % line)
    print()


def advise(res, hs):
    out = []
    if res["problems"]:
        out.append("先修链文件的结构/签名问题，再谈设备端兼容。")
    if res.get("key_match") is False:
        out.append("私钥与证书不匹配：重新执行「生成弱证书」或指定配套的 cert/key。")
    leaf_ec = False
    for r in res["certs"]:
        if r["index"] == 0 and r["key_kind"] == "ec":
            leaf_ec = True
    if leaf_ec:
        out.append("叶子换成 RSA 2048（GUI：叶子密钥 → RSA 2048），"
                   "老设备可用的套件从 ECDHE_ECDSA 扩到 ECDHE_RSA / RSA。")
    roots = res.get("distinct_roots") or []
    if len(roots) == 1 and "AAA" in roots[0]:
        out.append("当前只有 AAA Certificate Services 一条路径。"
                   "车机若没有这张老根就会报 certificate unknown；"
                   "重签时确保链里同时包含 emSign 交叉签名版中间证书，形成第二条路径。")
    if len(roots) >= 2:
        out.append("已同时带 AAA 与 emSign 两条路径，设备只要有其一即可建链。")
    if hs and not hs.get("ok") and hs.get("verify_error"):
        out.append("若设备仍报 certificate unknown，说明它的信任库里两条根都没有："
                   "改用「自动签发」自建根 CA，把根证书装进设备信任库。")
    if not out:
        out.append("结构无明显问题，失败原因更可能在设备端信任库或协议套件。")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="证书链自检")
    ap.add_argument("--chain", default=DEFAULT_CHAIN)
    ap.add_argument("--key", default=DEFAULT_KEY)
    ap.add_argument("--ca", default=None, help="用指定信任库模拟设备握手")
    ap.add_argument("--sni", default=None, help="握手时使用的 SNI")
    ap.add_argument("--tls-max", choices=["1.3", "1.2", "1.0"], default="1.2")
    ap.add_argument("--ciphers", default=None)
    ap.add_argument("--no-handshake", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    res, _ = check_chain(args.chain, args.key)
    hs = None
    if not args.no_handshake and args.key and os.path.exists(args.key):
        try:
            hs = handshake_probe(args.chain, args.key, args.ca, args.sni,
                                 None if args.tls_max == "1.3" else args.tls_max,
                                 args.ciphers)
        except Exception as e:
            hs = {"ok": False, "error": "握手模拟无法执行: %s: %s" % (type(e).__name__, e),
                  "ca_file": args.ca or "<系统默认信任库>"}

    if args.json:
        print(json.dumps({"chain": res, "handshake": hs}, ensure_ascii=False, indent=2))
    else:
        print_report(res, hs)
    bad = bool(res["problems"]) or (hs is not None and not hs.get("ok"))
    return 2 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
