#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MG4 车机应用商店 · 第三方 APK 注入 —— 图形控制台 (Windows / 跨平台可运行)

只依赖 Python 标准库 (tkinter)。所有重活仍由原脚本完成，本文件只负责：
  1. 启停 proxy_server.py 并实时显示日志
  2. 选择 APK、自动换算体积、一键写回 store_rules.json
  3. 代跑 setup.ps1 (体检 / 一键配置 / 还原 hosts) 与 certs/sign_leaf.py
  4. 代跑 selftest.py 端到端自检

启动：python gui.py   (或双击 run_gui.bat)
"""
import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# PyInstaller onefile 下 __file__ 指向临时解包目录；规则、证书、日志、
# 同目录的子 exe 都必须以 exe 所在目录为根。
BASE = (os.path.dirname(os.path.abspath(sys.executable))
        if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.abspath(__file__)))
RULES_PATH = os.path.join(BASE, "store_rules.json")
PROXY_SCRIPT = os.path.join(BASE, "proxy_server.py")
SETUP_SCRIPT = os.path.join(BASE, "setup.ps1")
SELFTEST_SCRIPT = os.path.join(BASE, "selftest.py")
SIGN_SCRIPT = os.path.join(BASE, "certs", "sign_leaf.py")
UNIVERSAL_SCRIPT = os.path.join(BASE, "tools", "universal.py")
UNIVERSAL_OUT = os.path.join(BASE, "universal-out")
ROOT_CERT_NAME = "wannengdns-ca.crt"
CHAIN_PATH = os.path.join(BASE, "pki", "chain.pem")


def bundled_tool(exe_name, script_path):
    """返回 (argv 前缀, 实际入口路径)：打包后优先调用同目录的独立 exe。"""
    if getattr(sys, "frozen", False):
        exe = os.path.join(BASE, exe_name + ".exe")
        if os.path.exists(exe):
            return [exe], exe
    return [sys.executable, "-u", script_path], script_path

IS_WIN = sys.platform == "win32"

# 浅色主题
C_BG = "#F3F5F9"
C_CARD = "#FFFFFF"
C_INK = "#1F2937"
C_MUTED = "#6B7280"
C_ACCENT = "#2563EB"
C_BORDER = "#E5E7EB"
C_OK = "#059669"
C_WARN = "#D97706"
C_ERR = "#DC2626"
FONT = ("Microsoft YaHei UI", 10) if IS_WIN else ("PingFang SC", 11)


# --------------------------------------------------------------- 规则读写
def load_rules(path=RULES_PATH):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def apply_apk_to_rules(rules, apk_path, app_name, package, size):
    """把 GUI 字段写进规则对象；serve 全部同步，patch 四个字段全部同步。

    体积换算沿用原项目约定：
      appActualSize  = 字节 // 1024        (KB)
      appDisplaySize = 字节 // 1048576 + "M"
    """
    rel = os.path.relpath(apk_path, BASE).replace(os.sep, "/") \
        if os.path.abspath(apk_path).startswith(BASE) else apk_path
    rules["apk_path"] = rel
    rules["apk_size"] = int(size)
    for r in rules.get("serve", []):
        r["file"] = rel
    kb = int(size) // 1024
    mb = str(int(size) // (1024 * 1024)) + "M"
    for r in rules.get("patch", []):
        s = r.setdefault("set", {})
        if "data.appName" in s:
            s["data.appName"] = app_name
        if "data.appPackage" in s:
            s["data.appPackage"] = package
        if "data.appActualSize" in s:
            s["data.appActualSize"] = str(kb)
        if "data.appDisplaySize" in s:
            s["data.appDisplaySize"] = mb
    return rules


def save_rules(rules, path=RULES_PATH):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(rules, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def cert_expiry():
    """读取链中第一张证书 (叶子) 的到期时间；不依赖系统装了 openssl。"""
    if not os.path.exists(CHAIN_PATH):
        return "证书缺失"
    try:
        from cryptography import x509
        with open(CHAIN_PATH, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        exp = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        return exp.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        pass
    try:
        out = subprocess.run(
            ["openssl", "x509", "-in", CHAIN_PATH, "-noout", "-enddate"],
            capture_output=True, text=True, timeout=8).stdout
        m = re.search(r"notAfter=(.+)", out)
        return m.group(1).strip() if m else "到期时间未知"
    except Exception as e:
        return "读取失败: %s" % e


# ------------------------------------------------------------------- 主界面
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("MG4 车机 APK 注入 · 图形控制台")
        self.geometry("1120x780")
        self.minsize(980, 680)
        self.configure(bg=C_BG)

        self.q = queue.Queue()
        self.proc = None            # 当前子进程 (代理或辅助命令)
        self.proc_kind = None       # "proxy" / "tool"
        self.universal_proc = None  # 万能 DNS/代理独立子进程
        self.reader = None
        self.started_at = None
        self.log_count = 0
        self.cert_text = cert_expiry()

        self._build_style()
        self._build_ui()
        self._load_into_ui()
        self._refresh_status()
        self.after(100, self._drain_queue)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ------------------------------------------------------------- 样式
    def _build_style(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure("TFrame", background=C_BG)
        st.configure("Card.TFrame", background=C_CARD, relief="flat")
        st.configure("TLabel", background=C_CARD, foreground=C_INK, font=FONT)
        st.configure("Muted.TLabel", background=C_CARD, foreground=C_MUTED,
                     font=(FONT[0], 9))
        st.configure("Head.TLabel", background=C_CARD, foreground=C_INK,
                     font=(FONT[0], 11, "bold"))
        st.configure("TEntry", fieldbackground="#FFFFFF", foreground=C_INK,
                     bordercolor=C_BORDER, padding=5)
        st.configure("TButton", background=C_CARD, foreground=C_INK,
                     bordercolor=C_BORDER, padding=(8, 5), font=FONT)
        st.map("TButton", background=[("active", "#EFF6FF")])
        st.configure("Primary.TButton", background=C_ACCENT, foreground="#FFFFFF",
                     bordercolor=C_ACCENT, padding=(10, 6), font=(FONT[0], 10, "bold"))
        st.map("Primary.TButton", background=[("active", "#1D4ED8")])
        st.configure("Danger.TButton", background="#FEE2E2", foreground=C_ERR,
                     bordercolor="#FECACA", padding=(8, 5), font=FONT)
        st.configure("TNotebook", background=C_BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=C_BG, foreground=C_MUTED,
                     padding=(14, 7), font=FONT)
        st.map("TNotebook.Tab", background=[("selected", C_CARD)],
               foreground=[("selected", C_ACCENT)])

    def card(self, parent, title, subtitle=""):
        f = ttk.Frame(parent, style="Card.TFrame", padding=12)
        f.pack(fill="x", pady=(0, 10))
        ttk.Label(f, text=title, style="Head.TLabel").pack(anchor="w")
        if subtitle:
            ttk.Label(f, text=subtitle, style="Muted.TLabel",
                      wraplength=350, justify="left").pack(anchor="w", pady=(2, 8))
        return f

    # -------------------------------------------------------------- 构建 UI
    def _build_ui(self):
        # 顶部标题栏
        head = tk.Frame(self, bg="#FFFFFF", height=76)
        head.pack(fill="x", side="top")
        tk.Label(head, text="MG4 车机应用商店 · 第三方 APK 注入",
                 bg="#FFFFFF", fg=C_INK, font=(FONT[0], 16, "bold")).pack(
                     anchor="w", padx=18, pady=(12, 0))
        tk.Label(head,
                 text="笔记本热点 192.168.137.1 → hosts 劫持 → HTTPS 拦截 → 直投本地 APK",
                 bg="#FFFFFF", fg=C_MUTED, font=(FONT[0], 9)).pack(
                     anchor="w", padx=19, pady=(2, 10))
        self.lbl_state = tk.Label(head, text="● 代理未运行", bg="#FEE2E2",
                                  fg=C_ERR, font=(FONT[0], 10, "bold"),
                                  padx=12, pady=4)
        self.lbl_state.place(relx=1.0, x=-18, y=22, anchor="ne")

        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=12)
        left_outer = ttk.Frame(body)
        right_outer = ttk.Frame(body)
        body.add(left_outer, weight=0)
        body.add(right_outer, weight=1)

        # 左侧：操作面板 (可滚动)
        lcanvas = tk.Canvas(left_outer, bg=C_BG, highlightthickness=0, width=430)
        sb = ttk.Scrollbar(left_outer, orient="vertical", command=lcanvas.yview)
        self.left = ttk.Frame(lcanvas, padding=2)
        self.left.bind("<Configure>", lambda e: lcanvas.configure(
            scrollregion=lcanvas.bbox("all")))
        lcanvas.create_window((0, 0), window=self.left, anchor="nw")
        lcanvas.configure(yscrollcommand=sb.set)
        lcanvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        lcanvas.bind_all("<MouseWheel>", lambda e: lcanvas.yview_scroll(
            int(-1 * (e.delta / 120)), "units"))

        # --- 目标 APK
        c1 = self.card(self.left, "① 目标 APK",
                       "选择你自己的 APK，体积与商店展示信息会自动换算，保存后重启代理生效。")
        row = ttk.Frame(c1)
        row.pack(fill="x", pady=2)
        self.var_apk = tk.StringVar()
        ttk.Entry(row, textvariable=self.var_apk, width=34).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="浏览…", command=self.pick_apk).pack(side="left", padx=(6, 0))
        self.lbl_apk_size = ttk.Label(c1, style="Muted.TLabel", text="大小：—")
        self.lbl_apk_size.pack(anchor="w", pady=(4, 0))

        # --- 商店伪装信息
        c2 = self.card(self.left, "② 商店展示信息",
                       "详情页里显示的应用名、包名、实际体积 (KB) 与展示体积 (M)。")
        self.var_name = tk.StringVar()
        self.var_pkg = tk.StringVar()
        self.var_kb = tk.StringVar()
        self.var_mb = tk.StringVar()
        for label, var in (("应用名", self.var_name), ("包名", self.var_pkg),
                           ("实际体积 KB", self.var_kb), ("展示体积", self.var_mb)):
            r = ttk.Frame(c2)
            r.pack(fill="x", pady=2)
            ttk.Label(r, text=label, width=14).pack(side="left")
            ttk.Entry(r, textvariable=var).pack(side="left", fill="x", expand=True)
        ttk.Button(c2, text="保存规则到 store_rules.json",
                   style="Primary.TButton", command=self.save_current_rules).pack(
                       fill="x", pady=(10, 2))

        # --- 代理与网络
        c3 = self.card(self.left, "③ 代理与网络",
                       "默认绑定 Windows 移动热点网关；改端口后自检脚本需同步。")
        self.var_gw = tk.StringVar(value="192.168.137.1")
        self.var_port = tk.StringVar(value="443")
        self.var_dns = tk.StringVar(value="223.5.5.5")
        for label, var in (("网关 IP", self.var_gw), ("监听端口", self.var_port),
                           ("回源 DNS", self.var_dns)):
            r = ttk.Frame(c3)
            r.pack(fill="x", pady=2)
            ttk.Label(r, text=label, width=14).pack(side="left")
            ttk.Entry(r, textvariable=var).pack(side="left", fill="x", expand=True)
        rr = ttk.Frame(c3)
        rr.pack(fill="x", pady=(10, 2))
        self.btn_start = ttk.Button(rr, text="▶ 启动代理", style="Primary.TButton",
                                    command=self.toggle_proxy)
        self.btn_start.pack(side="left", fill="x", expand=True)
        ttk.Button(rr, text="运行自检", command=self.run_selftest).pack(
            side="left", fill="x", expand=True, padx=(6, 0))

        # --- 环境准备
        c4 = self.card(self.left, "④ 环境准备",
                       "hosts / 防火墙需要管理员权限；一键配置会弹 UAC 提权窗口。")
        g = ttk.Frame(c4)
        g.pack(fill="x")
        ttk.Button(g, text="环境体检", command=lambda: self.run_ps("-Check")).grid(
            row=0, column=0, sticky="ew", padx=(0, 4), pady=2)
        ttk.Button(g, text="一键配置", style="Primary.TButton",
                   command=lambda: self.run_ps("-All", elevate=True)).grid(
                       row=0, column=1, sticky="ew", padx=4, pady=2)
        ttk.Button(g, text="还原 hosts", style="Danger.TButton",
                   command=lambda: self.run_ps("-Restore", elevate=True)).grid(
                       row=0, column=2, sticky="ew", padx=(4, 0), pady=2)
        g.columnconfigure((0, 1, 2), weight=1)
        ttk.Button(c4, text="重签叶子证书 (certs/sign_leaf.py)",
                   command=self.resign_cert).pack(fill="x", pady=(6, 0))
        ttk.Label(c4, style="Muted.TLabel",
                  text="证书到期或商店更换下载域名时使用；重签后重启代理。").pack(
                      anchor="w", pady=(4, 0))

        # --- 万能 DNS / 代理 (参考 WanNengDns.exe)
        c5 = self.card(self.left, "⑤ 万能 DNS / 代理（参考版）",
                       "任意域名统一指到热点 IP；HTTPS 支持自动签发 / 指定证书 / 纯隧道，含弱 TLS 与链接替换。")
        g5 = ttk.Frame(c5)
        g5.pack(fill="x")

        def pair(parent, r, c, label, var, width=14):
            ttk.Label(parent, text=label).grid(row=r, column=c * 2, sticky="w", pady=2)
            ttk.Entry(parent, textvariable=var, width=width).grid(
                row=r, column=c * 2 + 1, sticky="ew", pady=2, padx=(4, 8))

        self.var_udns_bind = tk.StringVar(value="0.0.0.0")
        self.var_udns_port = tk.StringVar(value="53")
        self.var_utarget4 = tk.StringVar(value="192.168.137.1")
        self.var_utarget6 = tk.StringVar(value="")
        self.var_uttl = tk.StringVar(value="60")
        self.var_uproxy_bind = tk.StringVar(value="0.0.0.0")
        self.var_uproxy_ports = tk.StringVar(value="80,443")
        self.var_upstream_dns = tk.StringVar(value="223.5.5.5,114.114.114.114")
        self.var_capture_limit = tk.StringVar(value="64")
        self.var_cert_mode = tk.StringVar(value="auto")
        self.var_cert_file = tk.StringVar()
        self.var_key_file = tk.StringVar()
        self.var_replace_rules = tk.StringVar(
            value=os.path.join(BASE, "replace-rules.txt"))

        pair(g5, 0, 0, "DNS 监听", self.var_udns_bind)
        pair(g5, 0, 1, "DNS 端口", self.var_udns_port)
        pair(g5, 0, 2, "目标 IPv4", self.var_utarget4)
        pair(g5, 1, 0, "目标 IPv6", self.var_utarget6)
        pair(g5, 1, 1, "TTL", self.var_uttl)
        pair(g5, 1, 2, "代理监听", self.var_uproxy_bind)
        pair(g5, 2, 0, "代理端口", self.var_uproxy_ports)
        pair(g5, 2, 1, "回源 DNS", self.var_upstream_dns, 20)
        pair(g5, 2, 2, "捕获 KB", self.var_capture_limit)
        for col in (1, 3, 5):
            g5.columnconfigure(col, weight=1)

        rmode = ttk.Frame(c5)
        rmode.pack(fill="x", pady=2)
        ttk.Label(rmode, text="证书模式", width=12).pack(side="left")
        ttk.Combobox(rmode, textvariable=self.var_cert_mode, state="readonly",
                     values=["auto", "fixed", "none"], width=12).pack(side="left")
        ttk.Label(rmode, text="auto=自动签发 / fixed=指定证书 / none=纯隧道",
                  style="Muted.TLabel").pack(side="left", padx=(8, 0))

        for label, var, cmd in (
                ("证书文件", self.var_cert_file, self.browse_cert),
                ("私钥文件", self.var_key_file, self.browse_key),
                ("替换规则", self.var_replace_rules, self.browse_rules)):
            row = ttk.Frame(c5)
            row.pack(fill="x", pady=2)
            ttk.Label(row, text=label, width=12).pack(side="left")
            ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
            ttk.Button(row, text="…", width=3, command=cmd).pack(side="left", padx=(4, 0))

        opts = ttk.Frame(c5)
        opts.pack(fill="x", pady=4)
        self.var_udns_tcp = tk.BooleanVar(value=True)
        self.var_allow_weak = tk.BooleanVar(value=True)
        self.var_force_tls12 = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="DNS UDP+TCP", variable=self.var_udns_tcp).pack(side="left")
        ttk.Checkbutton(opts, text="允许弱 TLS 1.0/1.1",
                        variable=self.var_allow_weak).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(opts, text="强制 TLS1.2",
                        variable=self.var_force_tls12).pack(side="left", padx=(8, 0))

        bb = ttk.Frame(c5)
        bb.pack(fill="x", pady=(8, 2))
        self.btn_universal = ttk.Button(
            bb, text="▶ 启动万能 DNS/代理", style="Primary.TButton",
            command=self.toggle_universal)
        self.btn_universal.grid(row=0, column=0, columnspan=3, sticky="ew", pady=2)
        ttk.Button(bb, text="根证书", command=self.show_root_cert).grid(
            row=1, column=0, sticky="ew", padx=(0, 3))
        ttk.Button(bb, text="导出会话", command=self.export_universal_sessions).grid(
            row=1, column=1, sticky="ew", padx=3)
        ttk.Button(bb, text="导出域名", command=self.export_universal_dns).grid(
            row=1, column=2, sticky="ew", padx=(3, 0))
        bb.columnconfigure((0, 1, 2), weight=1)
        ttk.Label(c5, style="Muted.TLabel",
                  text="auto 模式：先把 universal-out/wannengdns-ca.crt 装到车机/手机；"
                       "fixed 模式填 cert+key；none 模式只看隧道不解密。",
                  wraplength=380, justify="left").pack(anchor="w", pady=(4, 0))

        # 右侧：日志
        lc = ttk.Frame(right_outer, style="Card.TFrame", padding=10)
        lc.pack(fill="both", expand=True)
        bar = ttk.Frame(lc)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text="运行日志", style="Head.TLabel").pack(side="left")
        ttk.Label(bar, text="proxy.log 同步落盘", style="Muted.TLabel").pack(
            side="left", padx=(10, 0))
        ttk.Button(bar, text="清空", command=self.clear_log).pack(side="right", padx=(4, 0))
        ttk.Button(bar, text="复制", command=self.copy_log).pack(side="right", padx=(4, 0))
        ttk.Button(bar, text="保存…", command=self.save_log).pack(side="right")

        self.log = tk.Text(lc, bg="#1E1E1E", fg="#D1D5DB", insertbackground="#FFFFFF",
                           font=("Consolas", 10) if IS_WIN else ("Menlo", 11),
                           wrap="none", relief="flat", padx=10, pady=8)
        self.log.tag_config("INFO", foreground="#D1D5DB")
        self.log.tag_config("WARN", foreground="#FBBF24")
        self.log.tag_config("ERROR", foreground="#F87171")
        self.log.tag_config("SERVE", foreground="#60A5FA")
        self.log.tag_config("PATCH", foreground="#34D399")
        self.log.tag_config("OK", foreground="#34D399")
        self.log.tag_config("SYS", foreground="#A78BFA")
        lsb = ttk.Scrollbar(lc, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=lsb.set)
        self.log.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")

        # 底部状态栏
        self.var_status = tk.StringVar()
        bar2 = tk.Frame(self, bg="#FFFFFF", height=30)
        bar2.pack(fill="x", side="bottom")
        tk.Label(bar2, textvariable=self.var_status, bg="#FFFFFF", fg=C_MUTED,
                 font=(FONT[0], 9), anchor="w").pack(fill="x", padx=16, pady=6)

        self.write_log("控制台就绪。流程：① ④ 环境准备 → ② 选 APK 并保存 → 开热点 → ③ 启动代理。", "SYS")
        self.write_log("证书：%s" % self.cert_text, "SYS")

    # -------------------------------------------------------------- 日志
    def write_log(self, line, tag=None):
        if not line:
            return
        if tag is None:
            up = line.upper()
            if "[ERROR]" in up or "FAIL" in up or "MISMATCH" in up or "TRACEBACK" in up:
                tag = "ERROR"
            elif "[WARN]" in up:
                tag = "WARN"
            elif "[SERVE]" in up or "投递" in line or "APK" in line:
                tag = "SERVE"
            elif "[PATCH]" in up or "改写" in line:
                tag = "PATCH"
            elif "OK" in up or "通过" in line or "成功" in line:
                tag = "OK"
            else:
                tag = "INFO"
        self.log.insert("end", line.rstrip("\r\n") + "\n", tag)
        self.log_count += 1
        if self.log_count > 2000:
            self.log.delete("1.0", "500.0")
            self.log_count -= 500
        self.log.see("end")

    def clear_log(self):
        self.log.delete("1.0", "end")
        self.log_count = 0

    def copy_log(self):
        self.clipboard_clear()
        self.clipboard_append(self.log.get("1.0", "end"))
        self.write_log("[SYS] 日志已复制到剪贴板", "SYS")

    def save_log(self):
        p = filedialog.asksaveasfilename(
            defaultextension=".log", initialfile="mg4-proxy.log",
            filetypes=[("日志文件", "*.log"), ("文本文件", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as f:
                f.write(self.log.get("1.0", "end"))
            self.write_log("[SYS] 日志已保存: %s" % p, "SYS")

    # ---------------------------------------------------------- 规则与 APK
    def _load_into_ui(self):
        try:
            rules = load_rules()
            apk = rules.get("apk_path", "")
            self.var_apk.set(apk)
            full = apk if os.path.isabs(apk) else os.path.join(BASE, apk)
            if os.path.exists(full):
                self.lbl_apk_size.config(text="大小：%d bytes" % os.path.getsize(full))
            patch = rules.get("patch", [{}])[0].get("set", {})
            self.var_name.set(patch.get("data.appName", ""))
            self.var_pkg.set(patch.get("data.appPackage", ""))
            self.var_kb.set(str(patch.get("data.appActualSize", "")))
            self.var_mb.set(str(patch.get("data.appDisplaySize", "")))
        except Exception as e:
            self.write_log("[ERROR] 读取规则失败: %s" % e, "ERROR")

    def pick_apk(self):
        p = filedialog.askopenfilename(
            title="选择要安装的 APK", filetypes=[("APK 文件", "*.apk"), ("所有文件", "*.*")])
        if not p:
            return
        size = os.path.getsize(p)
        self.var_apk.set(os.path.relpath(p, BASE).replace(os.sep, "/")
                         if os.path.abspath(p).startswith(BASE) else p)
        self.var_kb.set(str(size // 1024))
        self.var_mb.set(str(size // (1024 * 1024)) + "M")
        self.lbl_apk_size.config(text="大小：%d bytes" % size)
        self.write_log("[SYS] 已选 APK: %s (%d bytes)，记得点「保存规则」" % (p, size), "SYS")

    def save_current_rules(self):
        apk = self.var_apk.get().strip()
        if not apk:
            messagebox.showwarning("提示", "请先选择 APK")
            return
        full = apk if os.path.isabs(apk) else os.path.join(BASE, apk)
        if not os.path.exists(full):
            messagebox.showerror("错误", "APK 不存在：\n%s" % full)
            return
        try:
            rules = load_rules()
            apply_apk_to_rules(rules, apk, self.var_name.get().strip(),
                               self.var_pkg.get().strip(), os.path.getsize(full))
            save_rules(rules)
            self.write_log("[OK] 规则已保存: serve %d 条 / patch %d 条，APK=%s (%d bytes)" % (
                len(rules.get("serve", [])), len(rules.get("patch", [])),
                apk, os.path.getsize(full)), "OK")
            messagebox.showinfo("完成", "store_rules.json 已更新。\n若代理正在运行，请停止后重新启动。")
        except Exception as e:
            self.write_log("[ERROR] 保存规则失败: %s" % e, "ERROR")
            messagebox.showerror("错误", str(e))

    # ---------------------------------------------------------- 进程管理
    def _spawn(self, argv, kind, env_extra=None):
        if self.proc and self.proc.poll() is None:
            messagebox.showwarning("提示", "已有任务在运行，请先等待其结束")
            return False
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        if env_extra:
            env.update(env_extra)
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if IS_WIN else 0
        try:
            self.proc = subprocess.Popen(
                argv, cwd=BASE, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1, creationflags=flags)
        except Exception as e:
            self.write_log("[ERROR] 启动失败: %s" % e, "ERROR")
            return False
        self.proc_kind = kind
        self.reader = threading.Thread(target=self._pump, args=(self.proc,), daemon=True)
        self.reader.start()
        if kind == "proxy":
            self.started_at = time.time()
            self._set_proxy_ui(True)
        return True

    def _pump(self, proc):
        try:
            for line in proc.stdout:
                self.q.put(line)
        except Exception as e:
            self.q.put("[ERROR] 读取输出失败: %s\n" % e)
        self.q.put(("__exit__", proc.poll()))

    def _drain_queue(self):
        try:
            while True:
                item = self.q.get_nowait()
                if isinstance(item, tuple) and item[0] == "__exit__":
                    if self.proc_kind == "proxy":
                        self._set_proxy_ui(False)
                    self.write_log("[SYS] 子进程退出，返回码 %s" % item[1], "SYS")
                    self.proc = None
                    self.proc_kind = None
                elif isinstance(item, tuple) and item[0] == "__universal_exit__":
                    self.btn_universal.config(text="▶ 启动万能 DNS/代理")
                    self.write_log("[SYS] 万能服务退出，返回码 %s" % item[1], "SYS")
                    self.universal_proc = None
                else:
                    self.write_log(item)
        except queue.Empty:
            pass
        self._refresh_status()
        self.after(120, self._drain_queue)

    def toggle_proxy(self):
        if self.proc and self.proc_kind == "proxy" and self.proc.poll() is None:
            self.stop_proxy()
        else:
            self.start_proxy()

    def start_proxy(self):
        prefix, target = bundled_tool("proxy_server", PROXY_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到代理程序：%s" % target)
            return
        if not self._validate_port():
            return
        env = {"PROXY_GATEWAY": self.var_gw.get().strip(),
               "PROXY_PORT": self.var_port.get().strip()}
        self.write_log("[SYS] 启动代理 ... %s:%s" % (
            env["PROXY_GATEWAY"], env["PROXY_PORT"]), "SYS")
        if self._spawn(prefix, "proxy", env):
            self.write_log("[SYS] 车机上：设置 → 应用管理 → 应用商店 → 清除数据，再进详情页安装。", "SYS")

    def stop_proxy(self):
        p = self.proc
        if p is None or p.poll() is not None:
            self._set_proxy_ui(False)
            return
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"],
                               capture_output=True, timeout=10)
            else:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception as e:
            self.write_log("[WARN] 终止进程异常，尝试 terminate: %s" % e, "WARN")
            p.terminate()
        self.write_log("[SYS] 已发送停止指令", "SYS")
        self._set_proxy_ui(False)

    def _validate_port(self):
        try:
            port = int(self.var_port.get().strip())
            if 1 <= port <= 65535:
                return True
            raise ValueError
        except ValueError:
            messagebox.showerror("错误", "监听端口必须是 1-65535 的整数")
            return False

    def _set_proxy_ui(self, running):
        if running:
            self.lbl_state.config(text="● 代理运行中", bg="#D1FAE5", fg=C_OK)
            self.btn_start.config(text="■ 停止代理")
        else:
            self.lbl_state.config(text="● 代理未运行", bg="#FEE2E2", fg=C_ERR)
            self.btn_start.config(text="▶ 启动代理")
            self.started_at = None

    def _refresh_status(self):
        uptime = ""
        if self.started_at and self.proc and self.proc.poll() is None:
            s = int(time.time() - self.started_at)
            uptime = "  运行 %02d:%02d:%02d" % (s // 3600, s % 3600 // 60, s % 60)
        self.var_status.set("代理: %s%s   |   日志行: %d   |   证书: %s   |   %s" % (
            "运行中" if self.started_at and self.proc and self.proc.poll() is None else "未运行",
            uptime, self.log_count, self.cert_text, "Windows" if IS_WIN else sys.platform))

    # ---------------------------------------------------------- 辅助命令
    def run_ps(self, flag, elevate=False):
        if not os.path.exists(SETUP_SCRIPT):
            messagebox.showerror("错误", "找不到 setup.ps1")
            return
        if not IS_WIN:
            self.write_log("[WARN] 当前系统不是 Windows；对应命令为：powershell.exe -File setup.ps1 %s" % flag, "WARN")
            return
        self.write_log("[SYS] setup.ps1 %s%s" % (flag, " (提权)" if elevate else ""), "SYS")
        if elevate:
            ps = ("Start-Process -FilePath 'powershell.exe' -Verb RunAs -Wait "
                  "-ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%s\" %s'"
                  % (SETUP_SCRIPT, flag))
            try:
                subprocess.Popen(["powershell.exe", "-NoProfile", "-Command", ps], cwd=BASE)
                self.write_log("[SYS] 已弹出 UAC 窗口，请在窗口中确认；输出见该窗口。", "SYS")
            except Exception as e:
                self.write_log("[ERROR] 提权失败: %s" % e, "ERROR")
            return
        self._spawn(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                     "-File", SETUP_SCRIPT, flag], "tool")

    def run_selftest(self):
        prefix, target = bundled_tool("selftest", SELFTEST_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到自检程序：%s" % target)
            return
        port = self.var_port.get().strip()
        env = {"PROXY_PORT": port, "PROXY_GATEWAY": self.var_gw.get().strip()}
        self.write_log("[SYS] 运行端到端自检 (需代理已启动、上游可达、APK 就位) ...", "SYS")
        self._spawn(prefix, "tool", env)

    def resign_cert(self):
        prefix, target = bundled_tool("sign_leaf", SIGN_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到签证书程序：%s" % target)
            return
        if not messagebox.askyesno("确认", "重签叶子证书会覆盖 pki/ 下的证书文件。\n继续吗？"):
            return
        self.write_log("[SYS] 重签证书 ...", "SYS")
        if self._spawn(prefix, "tool"):
            self.after(1500, lambda: self._refresh_cert())

    def _refresh_cert(self):
        self.cert_text = cert_expiry()
        self.write_log("[SYS] 当前证书: %s" % self.cert_text, "SYS")

    # ------------------------------------------------------ 万能 DNS / 代理
    def universal_args(self):
        ports = self.var_uproxy_ports.get().strip()
        if not ports or not all(p.strip().isdigit() for p in ports.split(",")):
            messagebox.showerror("错误", "代理端口填 80,443 这类逗号分隔的数字")
            return None
        prefix, target = bundled_tool("universal", UNIVERSAL_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到万能服务程序：%s" % target)
            return None
        argv = list(prefix) + [
            "--dns-bind", self.var_udns_bind.get().strip(),
            "--dns-port", self.var_udns_port.get().strip(),
            "--target4", self.var_utarget4.get().strip(),
            "--ttl", self.var_uttl.get().strip(),
            "--proxy-bind", self.var_uproxy_bind.get().strip(),
            "--proxy-ports", ports,
            "--upstream-dns", self.var_upstream_dns.get().strip(),
            "--cert-mode", self.var_cert_mode.get(),
            "--out", UNIVERSAL_OUT,
            "--replace-rules", self.var_replace_rules.get().strip(),
            "--capture-limit", self.var_capture_limit.get().strip(),
        ]
        if self.var_utarget6.get().strip():
            argv += ["--target6", self.var_utarget6.get().strip()]
        if not self.var_udns_tcp.get():
            argv.append("--no-tcp-dns")
        if self.var_cert_mode.get() == "fixed":
            if not self.var_cert_file.get().strip() or not self.var_key_file.get().strip():
                messagebox.showerror("错误", "fixed 模式需要填写证书文件和私钥文件")
                return None
            argv += ["--cert-file", self.var_cert_file.get().strip(),
                     "--key-file", self.var_key_file.get().strip()]
        if self.var_allow_weak.get():
            argv.append("--allow-weak-tls")
        if self.var_force_tls12.get():
            argv.append("--force-tls12")
        return argv

    def start_universal(self):
        if self.universal_proc and self.universal_proc.poll() is None:
            return
        argv = self.universal_args()
        if not argv:
            return
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUNBUFFERED"] = "1"
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if IS_WIN else 0
        try:
            self.universal_proc = subprocess.Popen(
                argv, cwd=BASE, env=env, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1, creationflags=flags)
        except Exception as e:
            self.write_log("[ERROR] 万能服务启动失败: %s" % e, "ERROR")
            return
        self.btn_universal.config(text="■ 停止万能 DNS/代理")
        self.write_log("[SYS] 万能 DNS/代理已启动（输出目录 %s）" % UNIVERSAL_OUT, "SYS")
        threading.Thread(target=self._pump_universal,
                         args=(self.universal_proc,), daemon=True).start()

    def _pump_universal(self, proc):
        try:
            for line in proc.stdout:
                self.q.put(line)
        except Exception as e:
            self.q.put("[ERROR] 万能服务输出读取失败: %s\n" % e)
        self.q.put(("__universal_exit__", proc.poll()))

    def stop_universal(self):
        p = self.universal_proc
        if p is None or p.poll() is not None:
            self.btn_universal.config(text="▶ 启动万能 DNS/代理")
            return
        try:
            if IS_WIN:
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"],
                               capture_output=True, timeout=10)
            else:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception as e:
            self.write_log("[WARN] 终止万能服务异常，尝试 terminate: %s" % e, "WARN")
            p.terminate()
        self.write_log("[SYS] 已发送万能服务停止指令", "SYS")
        self.btn_universal.config(text="▶ 启动万能 DNS/代理")

    def toggle_universal(self):
        if self.universal_proc and self.universal_proc.poll() is None:
            self.stop_universal()
        else:
            self.start_universal()

    def browse_cert(self):
        p = filedialog.askopenfilename(
            title="选择证书链 PEM", filetypes=[("证书", "*.pem *.crt *.cer"), ("所有文件", "*.*")])
        if p:
            self.var_cert_file.set(p)

    def browse_key(self):
        p = filedialog.askopenfilename(
            title="选择私钥 PEM", filetypes=[("私钥", "*.pem *.key"), ("所有文件", "*.*")])
        if p:
            self.var_key_file.set(p)

    def browse_rules(self):
        p = filedialog.askopenfilename(
            title="选择链接替换规则", filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")])
        if p:
            self.var_replace_rules.set(p)

    def edit_replace_rules(self):
        p = self.var_replace_rules.get().strip() or os.path.join(BASE, "replace-rules.txt")
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write("# 格式：匹配模式 = 本地文件\n# 例：https://shop.example.com/apk/*.apk = apk/my.apk\n")
        try:
            if IS_WIN:
                os.startfile(p)
            elif sys.platform == "darwin":
                subprocess.Popen(["open", p])
            else:
                subprocess.Popen(["xdg-open", p])
            self.write_log("[SYS] 已打开替换规则: %s" % p, "SYS")
        except Exception as e:
            self.write_log("[WARN] 打开失败，请手动编辑: %s (%s)" % (p, e), "WARN")

    def show_root_cert(self):
        p = os.path.join(UNIVERSAL_OUT, ROOT_CERT_NAME)
        if not os.path.exists(p):
            messagebox.showinfo("提示", "先用 auto 模式启动一次万能服务，即可生成根证书：\n%s" % p)
            return
        messagebox.showinfo("万能根证书", "路径：%s\n\n"
                            "手机安装：设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书\n"
                            "安装后 HTTPS 页面不会再报证书错误，代理就能看到明文。" % p)

    def export_universal_sessions(self):
        p = filedialog.asksaveasfilename(
            defaultextension=".txt", initialfile="universal-sessions.txt",
            filetypes=[("文本文件", "*.txt")])
        if not p:
            return
        prefix, target = bundled_tool("universal", UNIVERSAL_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到万能服务程序：%s" % target)
            return
        self._spawn(list(prefix) + ["--out", UNIVERSAL_OUT,
                                    "--export-sessions", p], "tool")

    def export_universal_dns(self):
        p = filedialog.asksaveasfilename(
            defaultextension=".csv", initialfile="universal-domains.csv",
            filetypes=[("CSV 文件", "*.csv")])
        if not p:
            return
        prefix, target = bundled_tool("universal", UNIVERSAL_SCRIPT)
        if not os.path.exists(target):
            messagebox.showerror("错误", "找不到万能服务程序：%s" % target)
            return
        self._spawn(list(prefix) + ["--out", UNIVERSAL_OUT, "--export-dns", p], "tool")

    def on_close(self):
        if self.proc and self.proc.poll() is None:
            if not messagebox.askyesno("退出", "代理子进程仍在运行，确定要退出吗？"):
                return
            self.stop_proxy()
        if self.universal_proc and self.universal_proc.poll() is None:
            if not messagebox.askyesno("退出", "万能 DNS/代理仍在运行，确定要退出吗？"):
                return
            self.stop_universal()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
