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
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

IS_WIN = sys.platform.startswith("win")
if getattr(sys, "frozen", False):
    BASE = os.path.dirname(os.path.abspath(sys.executable))
    CAPTURE = os.path.join(BASE, "capture_proxy.exe" if IS_WIN else "capture_proxy")
    DECRYPT = os.path.join(BASE, "pcap_decrypt.exe" if IS_WIN else "pcap_decrypt")
else:
    BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    CAPTURE = os.path.join(BASE, "tools", "capture_proxy.py")
    DECRYPT = os.path.join(BASE, "tools", "pcap_decrypt.py")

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
            else:
                import pcap_decrypt as pd
                code = pd.main() or 0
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
        self.title("TLS 明文抓包控制台")
        self.geometry("980x680")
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

    def _build_ui(self):
        # 顶部：标题 + 运行状态（与万能 DNS 参考版一致）
        head = tk.Frame(self, bg=C_CARD, height=64)
        head.pack(fill="x", side="top")
        tk.Label(head, text="TLS 明文抓包 + 会话分析", bg=C_CARD, fg=C_INK,
                 font=(FONT[0], 15, "bold")).pack(anchor="w", padx=16, pady=(9, 0))
        tk.Label(head, text="主动 MITM 抓包 / 离线 pcap 解密  ·  会话列表与请求响应全文",
                 bg=C_CARD, fg=C_MUTED, font=FONT).pack(anchor="w", padx=17, pady=(1, 7))
        self.lbl_state = tk.Label(head, text="抓包 已停止", bg="#FEE2E2", fg=C_ERR,
                                  font=(FONT[0], 10, "bold"), padx=9, pady=3)
        self.lbl_state.place(relx=1.0, x=-104, y=17, anchor="ne")
        self.lbl_dec_state = tk.Label(head, text="解密 空闲", bg="#FEE2E2", fg=C_ERR,
                                      font=(FONT[0], 10, "bold"), padx=9, pady=3)
        self.lbl_dec_state.place(relx=1.0, x=-14, y=17, anchor="ne")

        # 配置区：左右两组，和参考版的上半部分一致
        top = ttk.Frame(self, padding=(12, 8, 12, 4))
        top.pack(fill="x")
        c1 = self.card(top, "① 主动抓包", "车机流量经过代理时应用层天然是明文，落盘完整请求/响应。")
        c1.pack(side="left", fill="x", expand=True, padx=(0, 5))
        c2 = self.card(top, "② 离线解密 pcap", "用 RSA 私钥还原会话密钥，导出 sslkey.log 与双向明文。")
        c2.pack(side="left", fill="x", expand=True, padx=(5, 0))

        self.var_out = tk.StringVar(value=os.path.join(BASE, "capture"))
        self.var_gw = tk.StringVar(value="192.168.137.1")
        self.var_port = tk.StringVar(value="443")
        self.var_rules = tk.StringVar(value=RULES)
        self.var_pcap = tk.StringVar()
        self.var_key = tk.StringVar(value=KEY)
        self.var_dec_out = tk.StringVar(value=os.path.join(BASE, "decrypted"))

        def fields(parent, items):
            for label, var, browse in items:
                row = ttk.Frame(parent)
                row.pack(fill="x", pady=2)
                ttk.Label(row, text=label, width=11).pack(side="left")
                ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
                if browse:
                    ttk.Button(row, text="…", width=3, command=browse).pack(
                        side="left", padx=(4, 0))

        fields(c1, [("输出目录", self.var_out, None), ("网关 IP", self.var_gw, None),
                    ("端口", self.var_port, None), ("规则文件", self.var_rules, self.browse_rules)])
        fields(c2, [("pcap 文件", self.var_pcap, self.browse_pcap),
                    ("私钥文件", self.var_key, self.browse_key),
                    ("输出目录", self.var_dec_out, None)])

        r1 = ttk.Frame(c1)
        r1.pack(fill="x", pady=(8, 0))
        self.btn_capture = ttk.Button(r1, text="启动抓包", style="Primary.TButton",
                                      command=self.toggle_capture)
        self.btn_capture.pack(side="left", fill="x", expand=True)
        ttk.Button(r1, text="打开输出", command=lambda: self.open_path(self.var_out.get())).pack(
            side="left", fill="x", expand=True, padx=(5, 0))
        r2 = ttk.Frame(c2)
        r2.pack(fill="x", pady=(8, 0))
        ttk.Button(r2, text="解密 pcap", style="Primary.TButton",
                   command=self.run_decrypt).pack(side="left", fill="x", expand=True)
        ttk.Button(r2, text="打开输出", command=lambda: self.open_path(self.var_dec_out.get())).pack(
            side="left", fill="x", expand=True, padx=(5, 0))

        # 会话区：左侧列表（三个标签页）+ 右侧详情，和参考版的下半部分一致
        mid = ttk.Frame(self, padding=(12, 6))
        mid.pack(fill="both", expand=True)
        pane = ttk.PanedWindow(mid, orient="horizontal")
        pane.pack(fill="both", expand=True)
        listf = ttk.Frame(pane)
        detailf = ttk.Frame(pane, style="Card.TFrame", padding=8)

        nb = ttk.Notebook(listf)
        nb.pack(fill="both", expand=True)

        def make_tree(parent, columns, widths):
            frame = ttk.Frame(parent)
            tree = ttk.Treeview(frame, columns=columns, show="headings", height=12)
            for col, w in zip(columns, widths):
                tree.heading(col, text=col)
                tree.column(col, width=w, anchor="w")
            sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
            tree.configure(yscrollcommand=sb.set)
            tree.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            return frame, tree

        fcap, self.tree_cap = make_tree(nb, ["时间", "客户端", "方法", "主机", "路径/URL", "状态", "动作", "字节"],
                                        [70, 130, 55, 130, 210, 55, 60, 65])
        fdec, self.tree_dec = make_tree(nb, ["流", "客户端", "服务端", "密码套件", "状态", "明文字节", "错误"],
                                        [45, 130, 130, 150, 70, 80, 60])
        flog = ttk.Frame(nb)
        nb.add(fcap, text="抓包会话")
        nb.add(fdec, text="解密流水")
        nb.add(flog, text="运行日志")
        self.tree_cap.bind("<<TreeviewSelect>>", self.on_cap_select)
        self.tree_dec.bind("<<TreeviewSelect>>", self.on_dec_select)
        self.cap_rows = {}
        self.dec_rows = {}

        bar = ttk.Frame(flog)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Button(bar, text="清空", command=self.clear_log).pack(side="right")
        ttk.Button(bar, text="复制", command=self.copy_log).pack(side="right", padx=(0, 4))
        self.log = tk.Text(flog, bg="#F8FAFC", fg=C_INK, insertbackground=C_INK,
                           font=("Menlo", 11) if not IS_WIN else ("Consolas", 10),
                           wrap="none", relief="flat", padx=8, pady=8)
        self.log.tag_config("INFO", foreground=C_INK)
        self.log.tag_config("SYS", foreground=C_ACCENT)
        self.log.tag_config("WARN", foreground=C_WARN)
        self.log.tag_config("ERROR", foreground=C_ERR)
        sb = ttk.Scrollbar(flog, command=self.log.yview)
        self.log.configure(yscrollcommand=sb.set)
        self.log.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        ttk.Label(detailf, text="请求 / 响应详情（点击上方任意行）",
                  style="Head.TLabel").pack(anchor="w", pady=(0, 6))
        self.detail = tk.Text(detailf, bg="#F8FAFC", fg=C_INK, insertbackground=C_INK,
                              font=("Menlo", 11) if not IS_WIN else ("Consolas", 10),
                              wrap="none", relief="flat", padx=8, pady=8)
        dsb = ttk.Scrollbar(detailf, command=self.detail.yview)
        self.detail.configure(yscrollcommand=dsb.set)
        self.detail.pack(side="left", fill="both", expand=True)
        dsb.pack(side="right", fill="y")

        pane.add(listf, weight=3)
        pane.add(detailf, weight=2)

        # 底部工具栏与状态栏
        tools = ttk.Frame(self, padding=(12, 0, 12, 4))
        tools.pack(fill="x")
        ttk.Button(tools, text="刷新列表", command=self.refresh_all).pack(side="left")
        ttk.Button(tools, text="导出会话", command=self.export_sessions).pack(side="left", padx=(5, 0))
        ttk.Button(tools, text="打开 pki", command=lambda: self.open_path(
            os.path.join(BASE, "pki"))).pack(side="left", padx=(5, 0))
        self.lbl_counts = ttk.Label(tools, text="会话 0  |  TLS 流 0  |  解密 0")
        self.lbl_counts.pack(side="right")

        self.write_log("[SYS] 抓包控制台就绪", "SYS")
        self.refresh_all()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------------------------------------------------------------- 会话列表
    def refresh_all(self):
        n_cap = self.refresh_capture()
        n_dec = self.refresh_decrypt()
        self.lbl_counts.configure(text="会话 %d  |  TLS 流 %d  |  解密 %d" % (
            n_cap, n_dec, sum(1 for r in self.dec_rows.values()
                              if r.get("status") == "ok")))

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
        self.detail.delete("1.0", "end")
        lines = ["#%s  %s  %s" % (r.get("seq"), r.get("ts"), r.get("peer")),
                 "%s %s %s" % (r.get("method"), r.get("path"), r.get("host")),
                 "动作: %s   规则: %s" % (r.get("action"), r.get("rule")),
                 "状态: %s   请求 %s B / 响应 %s B" % (
                     r.get("status"), r.get("request_bytes"), r.get("response_bytes")),
                 "上游原始: %s B" % r.get("upstream_raw_len"), ""]
        files = r.get("files") or {}
        for label in ("request", "response"):
            p = files.get(label)
            if p and os.path.exists(p):
                data = open(p, "rb").read()
                text = data.decode("utf-8", errors="replace")
                if len(text) > 8000:
                    text = text[:8000] + "\n... [已截断，共 %d 字节]" % len(data)
                lines.append("---- %s (%s B) ----" % (label, len(data)))
                lines.append(text)
        self.detail.insert("1.0", "\n".join(lines))

    def on_dec_select(self, event=None):
        sel = self.tree_dec.selection()
        if not sel:
            return
        r = self.dec_rows.get(sel[0], {})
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
                        self.btn_capture.configure(text="启动抓包")
                        self.lbl_state.configure(text="抓包 已停止", bg="#FEE2E2", fg=C_ERR)
                    else:
                        self.lbl_dec_state.configure(text="解密 空闲", bg="#FEE2E2", fg=C_ERR)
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
        env = os.environ.copy()
        env["PROXY_RULES"] = self.var_rules.get()
        cmd = _script(CAPTURE) + ["--out", out, "--gateway", self.var_gw.get().strip(),
                                  "--port", self.var_port.get().strip()]
        self.write_log("[SYS] 启动：%s" % " ".join(cmd), "SYS")
        if self._spawn(cmd, "capture", env):
            self.btn_capture.configure(text="停止抓包")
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
