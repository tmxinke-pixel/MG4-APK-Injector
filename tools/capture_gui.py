#!/usr/bin/env python3
"""抓包工具图形界面：主动 MITM 抓明文 + 离线 pcap 解密。

源码运行：python3 tools/capture_gui.py
冻结运行：单文件 exe，内置底层模块与默认证书/规则，首次启动自动释放到 exe 同目录
"""
import contextlib
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

IS_WIN = sys.platform.startswith("win")
if getattr(sys, "frozen", False):
    BASE = os.path.dirname(os.path.abspath(sys.executable))
    CAPTURE = os.path.join(BASE, "capture_proxy.exe" if IS_WIN else "capture_proxy")
    DECRYPT = os.path.join(BASE, "pcap_decrypt.exe" if IS_WIN else "pcap_decrypt")
    UNIVERSAL = os.path.join(BASE, "universal.exe" if IS_WIN else "universal")
    SIGN_SCRIPT = os.path.join(BASE, "sign_leaf.exe" if IS_WIN else "sign_leaf")
    CERT_CHECK = os.path.join(BASE, "cert_check.exe" if IS_WIN else "cert_check")
else:
    BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CAPTURE = os.path.join(BASE, "tools", "capture_proxy.py")
    DECRYPT = os.path.join(BASE, "tools", "pcap_decrypt.py")
    UNIVERSAL = os.path.join(BASE, "tools", "universal.py")
    SIGN_SCRIPT = os.path.join(BASE, "certs", "sign_leaf.py")
    CERT_CHECK = os.path.join(BASE, "tools", "cert_check.py")

RULES = os.path.join(BASE, "store_rules.json")
KEY = os.path.join(BASE, "pki", "leaf.key.pem")
FONT = ("Microsoft YaHei UI", 10) if IS_WIN else ("PingFang SC", 12)
C_BG = "#F4F6F8"
C_CARD = "#FFFFFF"
C_INK = "#111827"
C_MUTED = "#6B7280"
C_ACCENT = "#2563EB"
C_ERR = "#DC2626"
C_WARN = "#B45309"


FROZEN = getattr(sys, "frozen", False)

if FROZEN:
    # 单文件 exe 启动时把内置证书/规则释放到 exe 所在目录，供 proxy_server 读取。
    _src = getattr(sys, "_MEIPASS", BASE)
    for _rel in ("pki/chain.pem", "pki/leaf.key.pem", "store_rules.json",
                 "replace-rules.txt"):
        _dst = os.path.join(BASE, _rel)
        if not os.path.exists(_dst):
            _s = os.path.join(_src, _rel)
            if os.path.exists(_s):
                os.makedirs(os.path.dirname(_dst), exist_ok=True)
                shutil.copyfile(_s, _dst)
    _certs_dst = os.path.join(BASE, "certs")
    _certs_src = os.path.join(_src, "certs")
    if not os.path.exists(_certs_dst) and os.path.exists(_certs_src):
        shutil.copytree(_certs_src, _certs_dst)


def _script(path):
    """冻结 exe 直接运行；源码用当前 Python 解释器运行。"""
    if path.lower().endswith(".py"):
        return [sys.executable, "-u", path]
    return [path]


class _QueueWriter:
    def __init__(self, q):
        self.q = q

    def write(self, text):
        if text:
            self.q.put(text)

    def flush(self):
        pass


class _InternalProc:
    """内存任务句柄，接口对齐 subprocess.Popen 的 poll / terminate。"""

    def __init__(self, state):
        self.state = state
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.state["stop"].set()


def _run_internal(kind, argv, q, state, proc):
    """在单文件 exe 内直接调用底层模块，避免启动外部 exe。"""
    old_argv = sys.argv
    sys.argv = [kind] + list(argv)
    code = 0
    writer = _QueueWriter(q)
    try:
        with contextlib.redirect_stdout(writer), contextlib.redirect_stderr(writer):
            if kind == "capture":
                import capture_proxy as cp
                orig = cp.ps.Server.serve_forever

                def patched(self, poll_interval=0.3):
                    self.timeout = poll_interval
                    state["server"] = self
                    while not state["stop"].is_set():
                        self.handle_request()

                cp.ps.Server.serve_forever = patched
                try:
                    code = cp.main() or 0
                finally:
                    cp.ps.Server.serve_forever = orig
            elif kind == "decrypt":
                import pcap_decrypt as pd
                code = pd.main() or 0
            elif kind == "universal":
                import universal as uv
                uv._state["stop"] = state["stop"]
                code = uv.main() or 0
            elif kind == "sign":
                import importlib
                import sign_leaf
                sign_leaf = importlib.reload(sign_leaf)
                code = sign_leaf.main() or 0
            elif kind == "certcheck":
                import importlib
                import cert_check
                cert_check = importlib.reload(cert_check)
                code = cert_check.main() or 0
            else:
                raise ValueError("未知任务类型: %s" % kind)
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else 0
    except Exception as e:
        q.put("[ERROR] %s: %s\n" % (type(e).__name__, e))
        code = 1
    finally:
        sys.argv = old_argv
        proc.returncode = code
        q.put(("__exit__", code))


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("万能 DNS + 万能代理 · TLS 明文抓包控制台")
        self.geometry("1180x820")
        self.minsize(1040, 720)
        self.configure(bg=C_BG)
        self.q = queue.Queue()
        self.proc = None
        self.proc_kind = None
        self._build_style()
        self._build_ui()
        self.after(120, self._pump_ui)

    def _build_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", font=FONT, background=C_BG)
        st.configure("Card.TFrame", background=C_CARD, relief="flat")
        st.configure("Head.TLabel", background=C_CARD, foreground=C_INK,
                     font=(FONT[0], 12, "bold"))
        st.configure("Muted.TLabel", background=C_CARD, foreground=C_MUTED)
        st.configure("Primary.TButton", foreground="#FFFFFF", background=C_ACCENT)
        st.map("Primary.TButton", background=[("active", "#1D4ED8")])
        st.configure("Danger.TButton", foreground=C_ERR)

    def card(self, parent, title, subtitle=""):
        f = ttk.Frame(parent, style="Card.TFrame", padding=12)
        f.pack(fill="x", pady=(0, 10))
        ttk.Label(f, text=title, style="Head.TLabel").pack(anchor="w")
        if subtitle:
            ttk.Label(f, text=subtitle, style="Muted.TLabel",
                      wraplength=520, justify="left").pack(anchor="w", pady=(2, 8))
        return f

    def _make_text(self, parent):
        box = ttk.Frame(parent)
        box.pack(fill="both", expand=True)
        t = tk.Text(box, bg="#FFFFFF", fg=C_INK, insertbackground=C_INK,
                    font=("Menlo", 11) if not IS_WIN else ("Consolas", 10),
                    wrap="none", relief="flat", padx=8, pady=8,
                    highlightthickness=1, highlightbackground="#D8DEE6")
        t.tag_config("INFO", foreground=C_INK)
        t.tag_config("SYS", foreground=C_ACCENT)
        t.tag_config("WARN", foreground=C_WARN)
        t.tag_config("ERROR", foreground=C_ERR)
        sb = ttk.Scrollbar(box, command=t.yview)
        t.configure(yscrollcommand=sb.set)
        t.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        return t

    def _build_ui(self):
        # ── 顶部标题栏（参考版：标题 + 版本 + 双状态灯）─────────────
        head = tk.Frame(self, bg=C_CARD)
        head.pack(fill="x", side="top")
        tk.Label(head, text="万能 DNS + 万能代理", bg=C_CARD, fg=C_INK,
                 font=(FONT[0], 16, "bold")).pack(anchor="w", padx=14, pady=(8, 0))
        tk.Label(head, text="TLS 明文抓包 · 证书降级 · 16 张交叉签名弱证书 · 会话 / 域名统计",
                 bg=C_CARD, fg=C_MUTED, font=FONT).pack(anchor="w", padx=15, pady=(0, 8))
        self.lbl_state = tk.Label(head, text="抓包 已停止", bg="#FEE2E2", fg=C_ERR,
                                  font=(FONT[0], 9, "bold"), padx=9, pady=3)
        self.lbl_state.place(relx=1.0, x=-14, y=18, anchor="ne")
        self.lbl_dec_state = tk.Label(head, text="解密 空闲", bg="#FEE2E2", fg=C_ERR,
                                      font=(FONT[0], 9, "bold"), padx=9, pady=3)
        self.lbl_dec_state.place(relx=1.0, x=-104, y=18, anchor="ne")
        self.lbl_uni_state = tk.Label(head, text="代理 已停止", bg="#FEE2E2", fg=C_ERR,
                                      font=(FONT[0], 9, "bold"), padx=9, pady=3)
        self.lbl_uni_state.place(relx=1.0, x=-196, y=18, anchor="ne")

        # ── 变量默认值（与参考版一致）──────────────────────────────
        self.var_uni_out = tk.StringVar(value=os.path.join(BASE, "universal-out"))
        self.var_dns_bind = tk.StringVar(value="0.0.0.0")
        self.var_dns_port = tk.StringVar(value="53")
        self.var_target4 = tk.StringVar(value="192.168.137.1")
        self.var_target6 = tk.StringVar(value="")
        self.var_ttl = tk.StringVar(value="60")
        self.var_proxy_bind = tk.StringVar(value="0.0.0.0")
        self.var_proxy_ports = tk.StringVar(value="80,443")
        self.var_upstream_dns = tk.StringVar(value="223.5.5.5,114.114.114.114")
        self.var_capture_limit = tk.StringVar(value="64")
        self.var_cert_mode = tk.StringVar(value="自动签发（推荐）")
        self.var_cert_file = tk.StringVar(value=os.path.join(BASE, "pki", "chain.pem"))
        self.var_key_file = tk.StringVar(value=KEY)
        self.var_replace_rules = tk.StringVar(value=os.path.join(BASE, "replace-rules.txt"))
        self.var_weak_domains = tk.StringVar(
            value="prod-r-platform.z-onesoft.com,*.z-onesoft.com")
        self.var_dns_tcp = tk.BooleanVar(value=True)
        self.var_dns_log = tk.BooleanVar(value=True)
        self.var_allow_weak = tk.BooleanVar(value=True)
        self.var_force_tls12 = tk.BooleanVar(value=False)
        self.var_out = tk.StringVar(value=os.path.join(BASE, "capture"))
        self.var_gw = tk.StringVar(value="192.168.137.1")
        self.var_port = tk.StringVar(value="443")
        self.var_rules = tk.StringVar(value=RULES)
        self.var_pcap = tk.StringVar()
        self.var_key = tk.StringVar(value=KEY)
        self.var_dec_out = tk.StringVar(value=os.path.join(BASE, "decrypted"))

        # ── 配置区：左 DNS 服务器 / 右 代理与证书 ─────────────────
        cfg = ttk.Frame(self, padding=(10, 6, 10, 2))
        cfg.pack(fill="x")
        gdns = ttk.LabelFrame(cfg, text=" DNS 服务器 ", padding=(9, 5))
        gprx = ttk.LabelFrame(cfg, text=" 代理 / 证书 ", padding=(9, 5))
        gdns.pack(side="left", fill="both", expand=True, padx=(0, 5))
        gprx.pack(side="left", fill="both", expand=True, padx=(5, 0))

        def pair(parent, row, l1, v1, l2=None, v2=None, w1=8):
            ttk.Label(parent, text=l1, width=w1).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(parent, textvariable=v1).grid(row=row, column=1, sticky="ew", pady=2)
            if l2 is not None:
                ttk.Label(parent, text=l2, width=10).grid(
                    row=row, column=2, sticky="w", padx=(8, 0), pady=2)
                ttk.Entry(parent, textvariable=v2).grid(row=row, column=3, sticky="ew", pady=2)
            parent.columnconfigure(1, weight=3)
            parent.columnconfigure(3, weight=2)

        pair(gdns, 0, "监听地址", self.var_dns_bind, "端口", self.var_dns_port)
        pair(gdns, 1, "目标 IPv4", self.var_target4, "目标 IPv6", self.var_target6)
        pair(gdns, 2, "TTL", self.var_ttl, "输出目录", self.var_uni_out)
        chk = ttk.Frame(gdns)
        chk.grid(row=3, column=0, columnspan=4, sticky="w", pady=(5, 0))
        ttk.Checkbutton(chk, text="同时监听 TCP", variable=self.var_dns_tcp).pack(side="left")
        ttk.Checkbutton(chk, text="写入日志文件", variable=self.var_dns_log).pack(
            side="left", padx=(12, 0))
        ttk.Label(gdns, text="任意域名统一应答到「目标 IPv4」，IPv6 留空则 AAAA 返回空应答。",
                  style="Muted.TLabel").grid(row=4, column=0, columnspan=4, sticky="w",
                                             pady=(4, 0))

        pair(gprx, 0, "代理监听", self.var_proxy_bind, "代理端口", self.var_proxy_ports)
        ttk.Label(gprx, text="证书模式", width=8).grid(row=1, column=0, sticky="w", pady=2)
        ttk.Combobox(gprx, textvariable=self.var_cert_mode, state="readonly", width=18,
                     values=["自动签发（推荐）", "指定证书", "16 张弱证书链", "不解密（纯隧道）"]
                     ).grid(row=1, column=1, sticky="ew", pady=2)
        ttk.Label(gprx, text="上游 DNS", width=10).grid(row=1, column=2, sticky="w",
                                                        padx=(8, 0), pady=2)
        ttk.Entry(gprx, textvariable=self.var_upstream_dns).grid(row=1, column=3, sticky="ew", pady=2)
        gprx.columnconfigure(1, weight=3)
        gprx.columnconfigure(3, weight=2)

        for row, label, var, cmd in ((2, "证书文件", self.var_cert_file, self.browse_cert),
                                     (3, "私钥文件", self.var_key_file, self.browse_key),
                                     (5, "SAN 域名", self.var_weak_domains, None)):
            ttk.Label(gprx, text=label, width=8).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(gprx, textvariable=var).grid(row=row, column=1, columnspan=2,
                                                   sticky="ew", pady=2)
            if cmd:
                ttk.Button(gprx, text="…", width=3, command=cmd).grid(
                    row=row, column=3, sticky="w", padx=(6, 0))

        weak_names = self.weak_cert_names()
        self.var_weak_cert = tk.StringVar(value=weak_names[0] if weak_names else "")
        ttk.Label(gprx, text="弱证书链", width=8).grid(row=4, column=0, sticky="w", pady=2)
        ttk.Combobox(gprx, textvariable=self.var_weak_cert, values=weak_names,
                     state="readonly", width=28).grid(row=4, column=1, columnspan=2,
                                                      sticky="ew", pady=2)
        ttk.Button(gprx, text="生成弱证书", command=self.gen_weak_cert).grid(
            row=4, column=3, sticky="w", padx=(6, 0))

        chk2 = ttk.Frame(gprx)
        chk2.grid(row=6, column=0, columnspan=4, sticky="w", pady=(5, 0))
        ttk.Checkbutton(chk2, text="允许弱 TLS 1.0/1.1（证书降级）",
                        variable=self.var_allow_weak).pack(side="left")
        ttk.Checkbutton(chk2, text="强制 TLS1.2", variable=self.var_force_tls12).pack(
            side="left", padx=(10, 0))
        ttk.Label(chk2, text="捕获", style="Muted.TLabel").pack(side="left", padx=(10, 2))
        ttk.Entry(chk2, textvariable=self.var_capture_limit, width=5).pack(side="left")
        ttk.Label(chk2, text="KB/条", style="Muted.TLabel").pack(side="left")

        self.lbl_proxy_addr = ttk.Label(gprx, style="Muted.TLabel", text="客户端代理地址：—")
        self.lbl_proxy_addr.grid(row=7, column=0, columnspan=4, sticky="w", pady=(5, 0))
        self.update_proxy_addr()

        leaf = ttk.Frame(gprx)
        leaf.grid(row=8, column=0, columnspan=4, sticky="ew", pady=(4, 0))
        ttk.Label(leaf, text="叶子密钥", width=8).pack(side="left")
        self.var_leaf_key = tk.StringVar(value="RSA 2048（老设备兼容最好）")
        ttk.Combobox(leaf, textvariable=self.var_leaf_key, state="readonly", width=24,
                     values=["RSA 2048（老设备兼容最好）", "EC P-256（体积小）"]).pack(side="left")
        ttk.Button(leaf, text="证书链自检", command=self.run_cert_check).pack(
            side="left", padx=(8, 0))
        ttk.Label(leaf, text="握手被拒时先点这里", style="Muted.TLabel").pack(
            side="left", padx=(8, 0))

        # ── 操作区 ────────────────────────────────────────────────
        tools = ttk.Frame(self, padding=(10, 4, 10, 2))
        tools.pack(fill="x")
        self.btn_universal = ttk.Button(tools, text="▶ 启动 DNS / 代理",
                                        style="Primary.TButton", command=self.toggle_universal)
        self.btn_universal.pack(side="left")
        ttk.Button(tools, text="根证书", command=self.show_root_cert).pack(
            side="left", padx=(5, 0))
        ttk.Button(tools, text="导出会话", command=self.export_universal_sessions).pack(
            side="left", padx=(5, 0))
        ttk.Button(tools, text="导出域名", command=self.export_universal_dns).pack(
            side="left", padx=(5, 0))
        ttk.Separator(tools, orient="vertical").pack(side="left", fill="y", padx=8)
        self.btn_capture = ttk.Button(tools, text="▶ 抓包", command=self.toggle_capture)
        self.btn_capture.pack(side="left")
        ttk.Button(tools, text="规则…", command=self.browse_rules).pack(side="left", padx=(5, 0))
        ttk.Button(tools, text="打开输出", command=lambda: self.open_path(
            self.var_out.get())).pack(side="left", padx=(5, 0))
        ttk.Separator(tools, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Button(tools, text="pcap…", command=self.browse_pcap).pack(side="left")
        ttk.Button(tools, text="解密 pcap", command=self.run_decrypt).pack(side="left", padx=(5, 0))

        # ── 状态栏 ────────────────────────────────────────────────
        sb = tk.Frame(self, bg=C_CARD, height=26)
        sb.pack(fill="x", side="bottom")
        self.lbl_counts = tk.Label(sb, text="查询 0  |  唯一域名 0  |  会话 0  |  TLS 流 0  |  解密 0",
                                   bg=C_CARD, fg=C_MUTED, font=(FONT[0], 9))
        self.lbl_counts.pack(side="left", padx=12, pady=4)
        tk.Label(sb, text="作者 90apt.com  ·  万能 DNS + 万能代理  版本 1.0.0",
                 bg=C_CARD, fg=C_MUTED, font=(FONT[0], 9)).pack(side="right", padx=12)
        ttk.Button(sb, text="关于", command=self.show_about).pack(side="right", padx=(0, 4))
        ttk.Button(sb, text="刷新", command=self.refresh_all).pack(side="right", padx=(0, 6))
        ttk.Button(sb, text="清空日志", command=self.clear_log).pack(side="right", padx=(0, 4))
        ttk.Button(sb, text="复制日志", command=self.copy_log).pack(side="right", padx=(0, 4))

        # ── 主体：上「会话列表 | 请求 / 响应详情」，下「日志」────────
        body = ttk.Frame(self, padding=(10, 2, 10, 6))
        body.pack(fill="both", expand=True)
        vpane = ttk.PanedWindow(body, orient="vertical")
        vpane.pack(fill="both", expand=True)
        upper = ttk.Frame(vpane)
        lower = ttk.Frame(vpane)
        vpane.add(upper, weight=4)
        vpane.add(lower, weight=2)

        hpane = ttk.PanedWindow(upper, orient="horizontal")
        hpane.pack(fill="both", expand=True)
        listf = ttk.Frame(hpane)
        detailf = ttk.Frame(hpane)
        hpane.add(listf, weight=3)
        hpane.add(detailf, weight=2)

        nb = ttk.Notebook(listf)
        nb.pack(fill="both", expand=True)

        def make_tree(parent, columns, widths):
            frame = ttk.Frame(parent)
            tree = ttk.Treeview(frame, columns=columns, show="headings", height=10)
            for col, w in zip(columns, widths):
                tree.heading(col, text=col)
                tree.column(col, width=w, anchor="w")
            sb2 = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
            tree.configure(yscrollcommand=sb2.set)
            tree.pack(side="left", fill="both", expand=True)
            sb2.pack(side="right", fill="y")
            return frame, tree

        fcap, self.tree_cap = make_tree(nb, ["时间", "客户端", "方法", "主机", "路径/URL",
                                             "状态", "动作", "字节"],
                                        [70, 130, 55, 135, 210, 55, 62, 70])
        fdec, self.tree_dec = make_tree(nb, ["流", "客户端", "服务端", "密码套件",
                                             "状态", "明文字节", "错误"],
                                        [45, 130, 130, 150, 70, 80, 60])
        fdns, self.tree_dns = make_tree(nb, ["时间", "客户端", "查询域名", "类型", "应答"],
                                        [95, 130, 220, 60, 130])
        fdom, self.tree_dom = make_tree(nb, ["域名", "次数", "类型", "应答", "最近时间"],
                                        [240, 55, 55, 130, 130])
        nb.add(fcap, text="抓包会话")
        nb.add(fdec, text="解密流水")
        nb.add(fdns, text="DNS 查询")
        nb.add(fdom, text="域名统计")
        self.tree_cap.bind("<<TreeviewSelect>>", self.on_cap_select)
        self.tree_dec.bind("<<TreeviewSelect>>", self.on_dec_select)
        self.tree_dom.bind("<<TreeviewSelect>>", self.on_dom_select)
        self.cap_rows = {}
        self.dec_rows = {}
        self.dns_rows = {}
        self.dom_rows = {}

        dnb = ttk.Notebook(detailf)
        dnb.pack(fill="both", expand=True)
        freq = ttk.Frame(dnb, padding=4)
        frsp = ttk.Frame(dnb, padding=4)
        fdnsd = ttk.Frame(dnb, padding=4)
        dnb.add(freq, text="请求")
        dnb.add(frsp, text="响应 / 返回内容")
        dnb.add(fdnsd, text="DNS / 统计明细")
        self.detail_req = self._make_text(freq)
        self.detail = self._make_text(frsp)
        self.detail_dns = self._make_text(fdnsd)

        logbar = ttk.Frame(lower)
        logbar.pack(fill="x")
        ttk.Label(logbar, text="日志：", style="Muted.TLabel").pack(side="left")

        logbox = ttk.Frame(lower)
        logbox.pack(fill="both", expand=True)
        self.log = tk.Text(logbox, bg="#0F172A", fg="#E2E8F0", insertbackground="#E2E8F0",
                           font=("Menlo", 10) if not IS_WIN else ("Consolas", 9),
                           wrap="none", relief="flat", padx=8, pady=6)
        self.log.tag_config("INFO", foreground="#E2E8F0")
        self.log.tag_config("SYS", foreground="#7DD3FC")
        self.log.tag_config("WARN", foreground="#FCD34D")
        self.log.tag_config("ERROR", foreground="#FCA5A5")
        lsb = ttk.Scrollbar(logbox, command=self.log.yview)
        self.log.configure(yscrollcommand=lsb.set)
        self.log.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        self.write_log("[SYS] 万能 DNS / 代理控制台就绪", "SYS")
        self.refresh_all()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------------------------------------------------------------- 会话列表
    def refresh_all(self):
        n_cap = self.refresh_capture()
        n_dec = self.refresh_decrypt()
        n_q, n_dom = self.refresh_dns()
        self.lbl_counts.configure(
            text="查询 %d  |  唯一域名 %d  |  会话 %d  |  TLS 流 %d  |  解密 %d" % (
                n_q, n_dom, n_cap, n_dec, sum(1 for r in self.dec_rows.values()
                                              if r.get("status") == "ok")))
        self.update_proxy_addr()

    def refresh_capture(self):
        self.cap_rows.clear()
        for i in self.tree_cap.get_children():
            self.tree_cap.delete(i)
        path = os.path.join(self.var_out.get().strip(), "capture.jsonl")
        if not os.path.exists(path):
            return 0
        n = 0
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                n += 1
                iid = "cap%05d" % n
                self.cap_rows[iid] = r
                self.tree_cap.insert("", "end", iid=iid, values=(
                    r.get("ts", ""), r.get("peer", ""), r.get("method", ""),
                    r.get("host", ""), r.get("path", ""), r.get("status", ""),
                    r.get("action", ""), r.get("response_bytes", "")))
        return n

    def refresh_decrypt(self):
        self.dec_rows.clear()
        for i in self.tree_dec.get_children():
            self.tree_dec.delete(i)
        path = os.path.join(self.var_dec_out.get().strip(), "summary.json")
        if not os.path.exists(path):
            return 0
        try:
            rows = json.load(open(path, encoding="utf-8"))
        except Exception:
            return 0
        for r in rows:
            iid = "dec%03d" % r.get("flow", 0)
            self.dec_rows[iid] = r
            pb = r.get("plaintext_bytes") or {}
            err = r.get("decrypt_errors") or {}
            self.tree_dec.insert("", "end", iid=iid, values=(
                r.get("flow", ""), r.get("client", ""), r.get("server", ""),
                r.get("cipher_name", ""), r.get("status", ""),
                "%s/%s" % (pb.get("client", 0), pb.get("server", 0)),
                "%s/%s" % (err.get("client", 0), err.get("server", 0))))
        return len(rows)

    def on_cap_select(self, event=None):
        sel = self.tree_cap.selection()
        if not sel:
            return
        r = self.cap_rows.get(sel[0], {})
        files = r.get("files") or {}

        def dump(label, limit=8000):
            p = files.get(label)
            if not (p and os.path.exists(p)):
                return "（无 %s 数据）" % label
            data = open(p, "rb").read()
            text = data.decode("utf-8", errors="replace")
            if len(text) > limit:
                text = text[:limit] + "\n... [已截断，共 %d 字节]" % len(data)
            return "---- %s (%d B) ----\n%s" % (label, len(data), text)

        self.detail_req.delete("1.0", "end")
        self.detail_req.insert("1.0", "\n".join([
            "#%s  %s  %s" % (r.get("seq"), r.get("ts"), r.get("peer")),
            "%s %s  HTTP/%s" % (r.get("method"), r.get("path"), "1.1"),
            "Host: %s" % r.get("host"),
            "动作: %s   规则: %s" % (r.get("action"), r.get("rule")), "",
            dump("request")]))

        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join([
            "#%s  %s" % (r.get("seq"), r.get("ts")),
            "状态: %s   动作: %s   规则: %s" % (
                r.get("status"), r.get("action"), r.get("rule")),
            "请求 %s B / 响应 %s B   上游原始: %s B" % (
                r.get("request_bytes"), r.get("response_bytes"), r.get("upstream_raw_len")),
            "", dump("response")]))

    def on_dec_select(self, event=None):
        sel = self.tree_dec.selection()
        if not sel:
            return
        r = self.dec_rows.get(sel[0], {})
        self.detail_req.delete("1.0", "end")
        self.detail_req.insert("1.0", "解密流水：握手参数与密钥材料见右侧「响应 / 返回内容」。")
        self.detail.delete("1.0", "end")
        flow = os.path.join(self.var_dec_out.get().strip(),
                            "flow-%03d" % r.get("flow", 0))
        lines = ["flow-%03d  %s" % (r.get("flow"), r.get("cipher_name")),
                 "客户端: %s" % r.get("client"), "服务端: %s" % r.get("server"),
                 "套件: %s  版本: %s" % (r.get("cipher_suite"), r.get("version")),
                 "client_random: %s" % r.get("client_random"),
                 "server_random: %s" % r.get("server_random"),
                 "master_secret: %s" % r.get("master_secret"), ""]
        hp = os.path.join(flow, "http.jsonl")
        if os.path.exists(hp):
            lines.append("---- HTTP 摘要 ----")
            lines.append(open(hp, encoding="utf-8", errors="replace").read())
        for label in ("client_plaintext.bin", "server_plaintext.bin"):
            p = os.path.join(flow, label)
            if os.path.exists(p):
                data = open(p, "rb").read()
                text = data.decode("utf-8", errors="replace")
                if len(text) > 8000:
                    text = text[:8000] + "\n... [已截断，共 %d 字节]" % len(data)
                lines.append("---- %s (%s B) ----" % (label, len(data)))
                lines.append(text)
        self.detail.insert("1.0", "\n".join(lines))

    def export_sessions(self):
        out = self.var_out.get().strip()
        path = os.path.join(out, "capture.jsonl")
        if not os.path.exists(path):
            messagebox.showinfo("提示", "当前还没有抓包会话。")
            return
        p = filedialog.asksaveasfilename(title="导出会话", defaultextension=".txt",
                                         initialfile="抓包会话.txt",
                                         filetypes=[("文本文件", "*.txt")])
        if not p:
            return
        n = 0
        with open(p, "w", encoding="utf-8") as w:
            for iid, r in self.cap_rows.items():
                n += 1
                w.write("### #%s  %s  %s\n" % (n, r.get("ts"), r.get("peer")))
                w.write("%s %s %s\n" % (r.get("method"), r.get("path"), r.get("host")))
                w.write("动作: %s  状态: %s\n" % (r.get("action"), r.get("status")))
                files = r.get("files") or {}
                for label in ("request", "response"):
                    fp = files.get(label)
                    if fp and os.path.exists(fp):
                        w.write("---- %s ----\n" % label)
                        w.write(open(fp, "rb").read().decode("utf-8", errors="replace"))
                        w.write("\n")
                w.write("\n")
        messagebox.showinfo("完成", "已导出 %d 条会话：%s" % (n, p))

    # ---------------------------------------------------------------- 万能服务
    def cert_mode_value(self):
        """下拉里的中文标签映射到 universal.py 的 --cert-mode。"""
        m = {"自动签发（推荐）": "auto", "指定证书": "fixed",
             "16 张弱证书链": "fixed", "不解密（纯隧道）": "none"}
        v = self.var_cert_mode.get().strip()
        return m.get(v, v if v in ("auto", "fixed", "none") else "auto")

    def weak_cert_names(self):
        """16 张交叉签名弱中间证书（8 把私钥）。"""
        d = os.path.join(BASE, "certs", "inter")
        if os.path.isdir(d):
            return sorted(f[:-4] for f in os.listdir(d) if f.endswith(".pem"))
        return []

    def update_proxy_addr(self):
        ports = [p.strip() for p in self.var_proxy_ports.get().split(",") if p.strip()]
        first = ports[0] if ports else "80"
        bind = self.var_proxy_bind.get().strip() or "0.0.0.0"
        direct = "443" if "443" in ports else (ports[1] if len(ports) > 1 else "443")
        self.lbl_proxy_addr.configure(
            text="客户端代理地址：http://%s:%s  |  HTTPS 直连：%s:%s" % (
                bind, first, bind, direct))

    def browse_cert(self):
        p = filedialog.askopenfilename(title="选择证书",
                                       filetypes=[("证书", "*.pem *.crt *.cer"), ("全部", "*.*")])
        if p:
            self.var_cert_file.set(p)

    def toggle_universal(self):
        if self.proc and self.proc.poll() is None and self.proc_kind == "universal":
            self.proc.terminate()
            self.write_log("[SYS] 正在停止万能 DNS/代理 ...", "SYS")
            return
        if not FROZEN and not os.path.exists(UNIVERSAL):
            messagebox.showerror("错误", "找不到万能服务：%s" % UNIVERSAL)
            return
        out = self.var_uni_out.get().strip() or os.path.join(BASE, "universal-out")
        try:
            os.makedirs(out, exist_ok=True)
        except Exception as e:
            messagebox.showerror("错误", "无法创建输出目录：%s" % e)
            return
        argv = ["--out", out, "--dns-bind", self.var_dns_bind.get().strip(),
                "--dns-port", self.var_dns_port.get().strip(),
                "--target4", self.var_target4.get().strip(),
                "--target6", self.var_target6.get().strip(),
                "--ttl", self.var_ttl.get().strip(),
                "--proxy-bind", self.var_proxy_bind.get().strip(),
                "--proxy-ports", self.var_proxy_ports.get().strip(),
                "--upstream-dns", self.var_upstream_dns.get().strip(),
                "--cert-mode", self.cert_mode_value(),
                "--cert-file", self.var_cert_file.get().strip(),
                "--key-file", self.var_key_file.get().strip(),
                "--replace-rules", self.var_replace_rules.get().strip(),
                "--capture-limit", self.var_capture_limit.get().strip()]
        if not self.var_dns_tcp.get():
            argv.append("--no-tcp-dns")
        if self.var_allow_weak.get():
            argv.append("--allow-weak-tls")
        if self.var_force_tls12.get():
            argv.append("--force-tls12")
        cmd = _script(UNIVERSAL) + argv
        self.write_log("[SYS] 启动：%s" % " ".join(cmd), "SYS")
        if self._spawn(cmd, "universal"):
            self.btn_universal.configure(text="■ 停止 DNS / 代理")
            self.lbl_uni_state.configure(text="代理 运行中", bg="#DCFCE7", fg="#166534")
            self.update_proxy_addr()

    def leaf_key_value(self):
        return "ec" if self.var_leaf_key.get().startswith("EC") else "rsa"

    def run_cert_check(self):
        chain = self.var_cert_file.get().strip() or os.path.join(BASE, "pki", "chain.pem")
        key = self.var_key_file.get().strip() or os.path.join(BASE, "pki", "leaf.key.pem")
        if not os.path.exists(chain):
            messagebox.showerror("错误", "找不到证书链：%s" % chain)
            return
        if not os.path.exists(key):
            messagebox.showerror("错误", "找不到私钥：%s" % key)
            return
        argv = ["--chain", chain, "--key", key]
        self.write_log("[SYS] 证书链自检：%s" % chain, "SYS")
        self._spawn(_script(CERT_CHECK) + argv, "certcheck")

    def _port_busy(self, port):
        """检测端口是否已被占用；无权限绑定不算占用。"""
        try:
            p = int(str(port).strip())
        except ValueError:
            return False
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", p))
            return False
        except PermissionError:
            return False
        except OSError:
            return True
        finally:
            try:
                s.close()
            except OSError:
                pass

    def _universal_ports(self):
        return [p.strip() for p in self.var_proxy_ports.get().split(",") if p.strip()]

    def gen_weak_cert(self):
        slug = self.var_weak_cert.get().strip()
        if not slug:
            messagebox.showerror("错误", "没有可选择的弱证书链。")
            return
        env = os.environ.copy()
        env["MG4_INTER_SLUG"] = slug
        env["MG4_LEAF_DOMAINS"] = self.var_weak_domains.get().strip()
        env["MG4_LEAF_KEY"] = self.leaf_key_value()
        # 冻结内部调用读的是当前进程环境，源码子进程读 env 副本
        os.environ.update({"MG4_INTER_SLUG": slug,
                           "MG4_LEAF_DOMAINS": env["MG4_LEAF_DOMAINS"],
                           "MG4_LEAF_KEY": env["MG4_LEAF_KEY"]})
        cmd = _script(SIGN_SCRIPT)
        self.write_log("[SYS] 用弱证书链 %s 签发叶子证书（密钥 %s）..." % (
            slug, env["MG4_LEAF_KEY"].upper()), "SYS")
        if self._spawn(cmd, "sign", env):
            self.var_cert_mode.set("指定证书")
            self.var_cert_file.set(os.path.join(BASE, "pki", "chain.pem"))
            self.var_key_file.set(os.path.join(BASE, "pki", "leaf.key.pem"))
            self.write_log("[SYS] 生成后请在证书模式选 fixed，并重启代理生效。", "SYS")

    def show_about(self):
        messagebox.showinfo(
            "关于",
            "万能 DNS + 万能代理    版本 1.0.0\n\n"
            "图形界面：capture_gui\n"
            "同一窗口内完成：万能 DNS 解析、HTTP/HTTPS 透明代理、\n"
            "自动签发 / 指定证书 / 16 张弱证书链 / 纯隧道、\n"
            "证书降级（TLS1.0/1.1）、链接替换、会话与域名统计、\n"
            "TLS 明文抓包与 pcap 离线解密。\n\n"
            "作者 90apt.com")

    def show_root_cert(self):
        p = os.path.join(self.var_uni_out.get().strip(), "wannengdns-ca.crt")
        if not os.path.exists(p):
            messagebox.showinfo("根证书", "auto 模式启动后生成：%s" % p)
            return
        messagebox.showinfo("根证书", "auto 模式根证书：\n%s\n\n安装到目标设备即可解密 HTTPS。" % p)

    def export_universal_sessions(self):
        p = filedialog.asksaveasfilename(title="导出万能代理会话",
                                         defaultextension=".txt",
                                         initialfile="万能代理会话.txt",
                                         filetypes=[("文本文件", "*.txt")])
        if not p:
            return
        src = os.path.join(self.var_uni_out.get().strip(), "proxy-sessions.jsonl")
        if not os.path.exists(src):
            messagebox.showinfo("提示", "当前还没有万能代理会话。")
            return
        n = 0
        with open(p, "w", encoding="utf-8") as w:
            for line in open(src, encoding="utf-8"):
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                n += 1
                w.write("### #%s  %s  %s\n" % (n, r.get("client"),
                        time.strftime("%H:%M:%S", time.localtime(r.get("ts", 0)))))
                w.write("%s %s -> %s [%s]\n" % (r.get("method"), r.get("url"),
                        r.get("status"), r.get("note")))
                w.write("---- 请求 ----\n%s\n---- 响应 ----\n%s\n\n" % (
                    r.get("request", ""), r.get("response", "")))
        messagebox.showinfo("完成", "已导出 %d 条会话：%s" % (n, p))

    def export_universal_dns(self):
        import csv
        p = filedialog.asksaveasfilename(title="导出域名统计", defaultextension=".csv",
                                         initialfile="域名统计.csv",
                                         filetypes=[("CSV", "*.csv"), ("文本文件", "*.txt")])
        if not p:
            return
        src = os.path.join(self.var_uni_out.get().strip(), "dns-log.jsonl")
        if not os.path.exists(src):
            messagebox.showinfo("提示", "当前还没有 DNS 查询记录。")
            return
        agg = {}
        for line in open(src, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            d = r.get("domain", "")
            v = agg.setdefault(d, {"count": 0, "type": r.get("type"), "answer": r.get("answer"),
                                   "clients": set(), "last": 0})
            v["count"] += 1
            v["clients"].add(r.get("client", ""))
            v["last"] = max(v["last"], r.get("ts", 0))
        with open(p, "w", newline="", encoding="utf-8-sig") as w:
            cw = csv.writer(w)
            cw.writerow(["域名", "次数", "查询类型", "客户端数", "最近应答", "最近时间"])
            for d, v in sorted(agg.items(), key=lambda x: -x[1]["count"]):
                cw.writerow([d, v["count"], v["type"], len(v["clients"]), v["answer"],
                             time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(v["last"]))])
        messagebox.showinfo("完成", "已导出 %d 个域名：%s" % (len(agg), p))

    def refresh_dns(self):
        self.dns_rows.clear()
        self.dom_rows.clear()
        for tree in (self.tree_dns, self.tree_dom):
            for i in tree.get_children():
                tree.delete(i)
        src = os.path.join(self.var_uni_out.get().strip(), "dns-log.jsonl")
        if not os.path.exists(src):
            return 0, 0
        nq = 0
        agg = {}
        for line in open(src, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            nq += 1
            ts = time.strftime("%H:%M:%S", time.localtime(r.get("ts", 0)))
            self.dns_rows["dns%05d" % nq] = r
            self.tree_dns.insert("", "end", iid="dns%05d" % nq, values=(
                ts, r.get("client", ""), r.get("domain", ""), r.get("type", ""),
                r.get("answer", "")))
            d = r.get("domain", "")
            v = agg.setdefault(d, {"count": 0, "type": r.get("type"),
                                   "answer": r.get("answer"), "clients": set(),
                                   "last": 0, "records": []})
            v["count"] += 1
            v["clients"].add(r.get("client", ""))
            v["last"] = max(v["last"], r.get("ts", 0))
            v["records"].append(r)
        for d, v in sorted(agg.items(), key=lambda x: -x[1]["count"]):
            iid = "dom%05d" % len(self.dom_rows)
            self.dom_rows[iid] = {"domain": d, **v}
            self.tree_dom.insert("", "end", iid=iid, values=(
                d, v["count"], v["type"], v["answer"],
                time.strftime("%H:%M:%S", time.localtime(v["last"]))))
        return nq, len(agg)

    def on_dom_select(self, event=None):
        sel = self.tree_dom.selection()
        if not sel:
            return
        r = self.dom_rows.get(sel[0], {})
        self.detail_dns.delete("1.0", "end")
        lines = ["域名：%s" % r.get("domain"),
                 "查询次数：%s   类型：%s" % (r.get("count"), r.get("type")),
                 "客户端数：%s   最近应答：%s" % (len(r.get("clients", ())), r.get("answer")),
                 ""]
        for x in r.get("records", [])[:200]:
            lines.append("%s  %s  %s" % (
                time.strftime("%H:%M:%S", time.localtime(x.get("ts", 0))),
                x.get("client", ""), x.get("answer", "")))
        self.detail_dns.insert("1.0", "\n".join(lines))

    # ---------------------------------------------------------------- 文件选择
    def browse_rules(self):
        p = filedialog.askopenfilename(title="选择规则文件",
                                       filetypes=[("JSON", "*.json"), ("全部", "*.*")])
        if p:
            self.var_rules.set(p)

    def browse_pcap(self):
        p = filedialog.askopenfilename(title="选择 pcap 文件",
                                       filetypes=[("pcap", "*.pcap *.pcapng"), ("全部", "*.*")])
        if p:
            self.var_pcap.set(p)

    def browse_key(self):
        p = filedialog.askopenfilename(title="选择私钥",
                                       filetypes=[("PEM", "*.pem *.key"), ("全部", "*.*")])
        if p:
            self.var_key.set(p)

    @staticmethod
    def open_path(path):
        if not os.path.exists(path):
            messagebox.showinfo("提示", "目录尚不存在：%s" % path)
            return
        if IS_WIN:
            os.startfile(path)
        else:
            subprocess.run(["open", path])

    # ---------------------------------------------------------------- 进程管理
    def write_log(self, text, tag="INFO"):
        if isinstance(text, bytes):
            text = text.decode("utf-8", errors="replace")
        self.log.insert("end", text if text.endswith("\n") else text + "\n", tag)
        self.log.see("end")

    def clear_log(self):
        self.log.delete("1.0", "end")

    def copy_log(self):
        self.clipboard_clear()
        self.clipboard_append(self.log.get("1.0", "end"))

    @staticmethod
    def _pump(proc, q):
        try:
            for line in proc.stdout:
                q.put(line)
        except Exception as e:
            q.put("[ERROR] 读取输出失败: %s\n" % e)
        q.put(("__exit__", proc.poll()))

    def _pump_ui(self):
        try:
            while True:
                item = self.q.get_nowait()
                if isinstance(item, tuple) and item[0] == "__exit__":
                    if self.proc_kind == "capture":
                        self.btn_capture.configure(text="▶ 抓包")
                        self.lbl_state.configure(text="抓包 已停止", bg="#FEE2E2", fg=C_ERR)
                    elif self.proc_kind == "decrypt":
                        self.lbl_dec_state.configure(text="解密 空闲", bg="#FEE2E2", fg=C_ERR)
                    elif self.proc_kind == "universal":
                        self.btn_universal.configure(text="▶ 启动 DNS / 代理")
                        self.lbl_uni_state.configure(text="代理 已停止", bg="#FEE2E2", fg=C_ERR)
                    self.write_log("[SYS] 子进程退出，返回码 %s" % item[1], "SYS")
                    self.proc = None
                    self.proc_kind = None
                    self.refresh_all()
                else:
                    self.write_log(item)
        except queue.Empty:
            pass
        self.after(120, self._pump_ui)

    def _spawn(self, cmd, kind, env=None):
        if self.proc and self.proc.poll() is None:
            messagebox.showinfo("提示", "已有任务在运行，请先停止或等待结束。")
            return False
        if FROZEN:
            state = {"stop": threading.Event(), "server": None}
            proc = _InternalProc(state)
            self.proc = proc
            self.proc_kind = kind
            threading.Thread(target=_run_internal,
                             args=(kind, cmd[1:], self.q, state, proc),
                             daemon=True).start()
            return True
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, env=env, bufsize=1)
        except Exception as e:
            messagebox.showerror("启动失败", str(e))
            return False
        self.proc_kind = kind
        threading.Thread(target=self._pump, args=(self.proc, self.q), daemon=True).start()
        return True

    def toggle_capture(self):
        if self.proc and self.proc.poll() is None and self.proc_kind == "capture":
            self.proc.terminate()
            self.write_log("[SYS] 正在停止抓包代理 ...", "SYS")
            return
        checks = [("规则文件", self.var_rules.get())]
        if not FROZEN:
            checks.insert(0, ("抓包程序", CAPTURE))
        for name, path in checks:
            if not os.path.exists(path):
                messagebox.showerror("错误", "找不到%s：%s" % (name, path))
                return
        out = self.var_out.get().strip() or os.path.join(BASE, "capture")
        try:
            os.makedirs(out, exist_ok=True)
        except Exception as e:
            messagebox.showerror("错误", "无法创建输出目录：%s" % e)
            return
        port = self.var_port.get().strip()
        uni_alive = (self.proc is not None and self.proc.poll() is None
                     and self.proc_kind == "universal")
        if uni_alive and port in self._universal_ports():
            messagebox.showwarning(
                "端口冲突",
                "万能 DNS/代理正在监听 %s，抓包代理再绑 %s 会失败。\n\n"
                "抓包会话已经由万能服务记录在 universal-out/proxy-sessions.jsonl，"
                "直接在「抓包会话」页点刷新即可看到。\n\n"
                "若要单独跑 capture_proxy，先把代理端口改成不含 %s 的端口。"
                % (port, port, port))
            return
        if self._port_busy(port):
            messagebox.showwarning(
                "端口被占用",
                "%s 端口已被其它进程占用。\n"
                "先停掉占用的程序，或在「代理端口」里换一个不冲突的端口。" % port)
            return
        env = os.environ.copy()
        env["PROXY_RULES"] = self.var_rules.get()
        cmd = _script(CAPTURE) + ["--out", out, "--gateway", self.var_gw.get().strip(),
                                  "--port", self.var_port.get().strip()]
        self.write_log("[SYS] 启动：%s" % " ".join(cmd), "SYS")
        if self._spawn(cmd, "capture", env):
            self.btn_capture.configure(text="■ 停止抓包")
            self.lbl_state.configure(text="抓包 运行中", bg="#DCFCE7", fg="#166534")

    def run_decrypt(self):
        checks = [("pcap 文件", self.var_pcap.get()), ("私钥文件", self.var_key.get())]
        if not FROZEN:
            checks.insert(0, ("解密程序", DECRYPT))
        for name, path in checks:
            if not os.path.exists(path):
                messagebox.showerror("错误", "找不到%s：%s" % (name, path))
                return
        out = self.var_dec_out.get().strip() or os.path.join(BASE, "decrypted")
        try:
            os.makedirs(out, exist_ok=True)
        except Exception as e:
            messagebox.showerror("错误", "无法创建输出目录：%s" % e)
            return
        cmd = _script(DECRYPT) + ["--pcap", self.var_pcap.get(),
                                  "--key", self.var_key.get(), "--out", out]
        self.write_log("[SYS] 启动：%s" % " ".join(cmd), "SYS")
        if self._spawn(cmd, "decrypt"):
            self.lbl_dec_state.configure(text="解密 运行中", bg="#FEF3C7", fg=C_WARN)

    def on_close(self):
        if self.proc and self.proc.poll() is None:
            if not messagebox.askyesno("退出", "子进程仍在运行，确定要退出吗？"):
                return
            self.proc.terminate()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
