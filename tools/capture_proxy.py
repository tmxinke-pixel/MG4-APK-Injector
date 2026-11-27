#!/usr/bin/env python3
"""
TLS 明文抓包代理（主动解密）

原理：直接用项目 pki/chain.pem + pki/leaf.key.pem 做 MITM，车机/目标设备在
TLS 层_AND_HTTP 层都与本工具通信，因此应用层明文天然可见。代理沿用
proxy_server.py 的全部规则（serve / patch / 透传），只额外把每个事务的
原始明文请求、响应、命中的规则、上游原始响应落盘。

用法：
  python3 tools/capture_proxy.py
  python3 tools/capture_proxy.py --out capture --gateway 192.168.137.1 --port 443
  PROXY_RULES=/path/to/store_rules.other.json python3 tools/capture_proxy.py

输出：
  OUT/sessions/000001-<ts>-<peer>.req.bin   客户端发来的明文 HTTP
  OUT/sessions/000001-<ts>-<peer>.rsp.bin   代理发给客户端的明文 HTTP
  OUT/capture.jsonl                         一行一个事务的摘要（可 grep）
  OUT/proxy.log                             代理运行日志
"""
import argparse
import json
import os
import re
import sys
import threading
import time

BASE = (os.path.dirname(os.path.abspath(sys.executable))
        if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, BASE)

import proxy_server as ps  # noqa: E402

_tls = threading.local()
_seq_lock = threading.Lock()
_seq = 0


def parse_http(data, request=True):
    """把一段 HTTP/1.1 明文拆成摘要字典。"""
    out = {"raw_len": len(data)}
    idx = data.find(b"\r\n\r\n")
    if idx < 0:
        out["parse_error"] = "no header terminator"
        return out
    head = data[:idx].decode("latin-1", errors="replace")
    lines = head.split("\r\n")
    first = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    out["headers"] = headers
    out["body_len"] = len(data) - idx - 4
    if request:
        parts = first.split()
        out["method"] = parts[0] if parts else ""
        out["path"] = parts[1] if len(parts) > 1 else ""
        out["version"] = parts[2] if len(parts) > 2 else ""
        out["host"] = headers.get("host", "")
    else:
        parts = first.split(None, 2)
        out["status"] = parts[1] if len(parts) > 1 else ""
        out["reason"] = parts[2] if len(parts) > 2 else ""
    return out


class RecReader:
    """包裹 makefile('rb') 返回的 reader，记录客户端发来的每一个字节。"""

    def __init__(self, f, rec):
        self._f = f
        self._rec = rec

    def readline(self, *a, **kw):
        b = self._f.readline(*a, **kw)
        if b:
            self._rec.req.extend(b)
        return b

    def read(self, *a, **kw):
        b = self._f.read(*a, **kw)
        if b:
            self._rec.req.extend(b)
        return b

    def __getattr__(self, name):
        return getattr(self._f, name)


class Recorder:
    """包裹 TLS socket，记录 sendall / makefile 的明文。"""

    def __init__(self, tls, peer):
        self._tls = tls
        self.peer = peer
        self.req = bytearray()
        self.rsp = bytearray()
        self.action = "pass"
        self.rule = None
        self.host = ""
        self.path = ""
        self.method = ""
        self.upstream_raw = b""
        self.upstream_meta = {}
        self.ts = time.time()

    def makefile(self, mode="rb", *a, **kw):
        f = self._tls.makefile(mode, *a, **kw)
        return RecReader(f, self)

    def sendall(self, data, *a, **kw):
        self.rsp.extend(data)
        return self._tls.sendall(data, *a, **kw)

    def send(self, data, *a, **kw):
        self.rsp.extend(data)
        return self._tls.send(data, *a, **kw)

    def close(self):
        return self._tls.close()

    def __getattr__(self, name):
        return getattr(self._tls, name)


def save_capture(rec, out_dir):
    global _seq
    with _seq_lock:
        _seq += 1
        n = _seq

    sess_dir = os.path.join(out_dir, "sessions")
    os.makedirs(sess_dir, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(rec.ts))
    peer = re.sub(r"[^0-9A-Za-z._-]", "_", "%s:%s" % (rec.peer[0], rec.peer[1]))
    stem = "%06d-%s-%s" % (n, stamp, peer)
    req_path = os.path.join(sess_dir, stem + ".req.bin")
    rsp_path = os.path.join(sess_dir, stem + ".rsp.bin")
    with open(req_path, "wb") as f:
        f.write(rec.req)
    with open(rsp_path, "wb") as f:
        f.write(rec.rsp)

    req = parse_http(bytes(rec.req), request=True)
    rsp = parse_http(bytes(rec.rsp), request=False)
    summary = {
        "seq": n,
        "ts": rec.ts,
        "peer": "%s:%s" % rec.peer,
        "method": req.get("method") or rec.method,
        "host": req.get("host") or rec.host,
        "path": req.get("path") or rec.path,
        "status": rsp.get("status", ""),
        "action": rec.action,
        "rule": rec.rule,
        "upstream": rec.upstream_meta,
        "request_bytes": len(rec.req),
        "response_bytes": len(rec.rsp),
        "upstream_raw_len": len(rec.upstream_raw),
        "files": {"request": req_path, "response": rsp_path},
    }
    with open(os.path.join(out_dir, "capture.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(summary, ensure_ascii=False) + "\n")
    return summary


class CaptureHandler(ps.Handler):
    recorder = None

    def handle(self):
        try:
            self.request.setsockopt(ps.socket.IPPROTO_TCP, ps.socket.TCP_NODELAY, 1)
            self.request.setsockopt(ps.socket.SOL_SOCKET, ps.socket.SO_SNDBUF, 1 << 20)
        except OSError:
            pass
        try:
            tls = self.ssl_ctx.wrap_socket(self.request, server_side=True)
        except Exception as e:
            ps.log("TLS 握手失败: %s" % e, "ERROR")
            return

        rec = Recorder(tls, self.client_address)
        _tls.rec = rec
        self.recorder = rec
        try:
            self.serve_http(rec)
        except Exception as e:
            ps.log("处理请求异常: %s: %s" % (type(e).__name__, e), "ERROR")
        finally:
            try:
                rec.close()
            except OSError:
                pass
            try:
                s = save_capture(rec, self.out_dir)
                ps.log("[capture] %s %s%s -> %s [%s] -> %s" % (
                    s["method"], s["host"], s["path"], s["status"],
                    s["action"], os.path.basename(s["files"]["request"])), "CAPTURE")
            except Exception as e:
                ps.log("落盘抓包失败: %s" % e, "ERROR")
            _tls.rec = None


_orig_match_serve = ps.Rules.match_serve
_orig_match_patch = ps.Rules.match_patch
_orig_upstream = ps.upstream_request


def _rec():
    return getattr(_tls, "rec", None)


def _match_serve(self, host, path):
    r = _orig_match_serve(self, host, path)
    if r:
        rec = _rec()
        if rec:
            rec.action = "serve"
            rec.rule = r
            rec.host = host
            rec.path = path
    return r


def _match_patch(self, host, path, method):
    r = _orig_match_patch(self, host, path, method)
    if r:
        rec = _rec()
        if rec:
            rec.action = "patch"
            rec.rule = r
            rec.host = host
            rec.path = path
            rec.method = method
    return r


def _upstream(method, host, path, headers, body, **kw):
    raw = _orig_upstream(method, host, path, headers, body, **kw)
    rec = _rec()
    if rec:
        rec.upstream_raw = raw
        rec.upstream_meta = {
            "method": method,
            "host": kw.get("upstream_host") or host,
            "path": path,
            "port": kw.get("port"),
            "ip": kw.get("ip"),
            "scheme": kw.get("scheme", "https"),
        }
    return raw


ps.Rules.match_serve = _match_serve
ps.Rules.match_patch = _match_patch
ps.upstream_request = _upstream


def main():
    ap = argparse.ArgumentParser(description="用项目证书做 MITM，抓取 TLS 明文 HTTP")
    ap.add_argument("--out", default=os.path.join(BASE, "capture"), help="抓包输出目录")
    ap.add_argument("--gateway", default=os.environ.get("PROXY_GATEWAY", "192.168.137.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PROXY_PORT", "443")))
    ap.add_argument("--rules", default=os.environ.get("PROXY_RULES", ps.CONFIG_PATH))
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    ps.LOG_PATH = os.path.join(args.out, "proxy.log")
    CaptureHandler.out_dir = args.out

    rules = ps.Rules(args.rules)
    ps.Handler.rules = rules
    CaptureHandler.rules = rules

    ctx = ps.ssl.SSLContext(ps.ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=ps.CHAIN_PATH, keyfile=ps.KEY_PATH)
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    CaptureHandler.ssl_ctx = ctx
    ps.Handler.ssl_ctx = ctx

    srv = ps.Server((args.gateway, args.port), CaptureHandler)
    ps.log("抓包代理已启动: https://%s:%s" % (args.gateway, args.port), "SYS")
    ps.log("证书: %s" % ps.CHAIN_PATH, "SYS")
    ps.log("规则: %s" % args.rules, "SYS")
    ps.log("输出: %s" % args.out, "SYS")
    ps.log("serve %d 条 / patch %d 条" % (len(rules.serve), len(rules.patch)), "SYS")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        ps.log("停止抓包代理", "SYS")
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
