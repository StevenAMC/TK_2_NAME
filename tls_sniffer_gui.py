#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tls_sniffer_gui.py - Sniffer pasivo (Tkinter) del protocolo serie Veeder-Root
TLS-300/350 (Serial Interface Manual 576013-635) con DOS conversores USB-RS232.

Cableado (solo escucha, TX de los conversores SIN conectar):
    Conversor A  RX  <-- RX del controlador (lo que el controlador RECIBE)
    Conversor B  RX  <-- TX del controlador (lo que el controlador ENVÍA)
    GND de ambos     <-- GND del RS232 del controlador (obligatorio)

Framing (manual §5 / §6):
    Comando    : <SOH>[seguridad 6]<función 6>[datos]       (sin terminador)
    Resp. PC   : <SOH><función><datos>&&<CCCC><ETX>
    Resp. Disp : <SOH><función><texto con CR/LF><ETX>
    Error      : <SOH>9999FF1B<ETX>
    Abortar    : <ESC>
    Checksum   : complemento a 2 (16 bits) de la suma de los bytes desde SOH
                 hasta '&&' inclusive (paridad limpia).

Requiere: pip install pyserial   (tkinter viene con Python en Windows)
"""

import datetime as dt
import heapq
import json
import os
import queue
import re
import struct
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import serial
    import serial.tools.list_ports
except ImportError:
    serial = None

APP_TITLE = "Sniffer Veeder-Root TLS"
SOH, ETX, ESC = 0x01, 0x03, 0x1B
CR, LF = 0x0D, 0x0A


# =================================================================== núcleo ==
def tls_checksum(data: bytes) -> int:
    s = sum(b & 0x7F for b in data) & 0xFFFF
    return (-s) & 0xFFFF


def hexfloat(h: str):
    try:
        return struct.unpack(">f", bytes.fromhex(h))[0]
    except ValueError:
        return None


def printable(data: bytes) -> str:
    names = {SOH: "<SOH>", ETX: "<ETX>", ESC: "<ESC>", CR: "<CR>", LF: "<LF>",
             0x00: "<NUL>", 0x02: "<STX>", 0x06: "<ACK>", 0x15: "<NAK>"}
    out = []
    for b in data:
        b7 = b & 0x7F
        if b7 in names:
            out.append(names[b7])
            if b7 == LF:
                out.append("\n")
        elif 0x20 <= b7 < 0x7F:
            out.append(chr(b7))
        else:
            out.append(f"<{b:02X}>")
    return "".join(out)


def hexdump(data: bytes, width=16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02X}" for b in chunk)
        asc = "".join(chr(b & 0x7F) if 0x20 <= (b & 0x7F) < 0x7F else "." for b in chunk)
        lines.append(f"{i:04X}  {hx:<{width * 3}} {asc}")
    return "\n".join(lines)


TANK_FIELDS = ["Volumen", "Vol.TC", "Ullage", "Altura", "Agua", "Temp", "Vol.Agua"]

ALARM_CAT = {
    "00": "Normal", "01": "Sistema", "02": "Tanque", "03": "Sensor líquido",
    "04": "Sensor vapor", "05": "Entrada", "06": "Line leak volum.",
    "07": "Agua subterránea", "08": "Sensor tipo A", "12": "Sensor tipo B",
    "13": "Sensor universal", "14": "Fax", "18": "Disp. mecánico",
    "19": "Disp. electrónico", "20": "Producto", "21": "PLLD",
    "26": "WPLLD", "28": "Smart sensor", "29": "Modbus", "99": "Externa",
}


def _fmt_date(s):
    try:
        return dt.datetime.strptime(s, "%y%m%d%H%M").strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return s


def decode_i201(body: str):
    lines = [f"Fecha consola: {_fmt_date(body[6:16])}"]
    p = 16
    while p + 9 <= len(body):
        tt, prod, st, nn = body[p:p + 2], body[p + 2], body[p + 3:p + 7], body[p + 7:p + 9]
        try:
            n, st_i = int(nn, 16), int(st, 16)
        except ValueError:
            lines.append(f"(no se pudo decodificar desde offset {p})")
            break
        p += 9
        vals = []
        for i in range(n):
            f = hexfloat(body[p:p + 8])
            p += 8
            name = TANK_FIELDS[i] if i < len(TANK_FIELDS) else f"F{i + 1}"
            vals.append(f"{name}={f:.2f}" if f is not None else f"{name}=?")
        flags = [n_ for b, n_ in ((1, "DESCARGA"), (2, "LEAK-TEST"), (4, "ALTURA-INVÁLIDA"))
                 if st_i & b]
        lines.append(f"Tanque {tt}  prod '{prod}'  estado={st}"
                     f"{'  [' + ','.join(flags) + ']' if flags else ''}")
        lines.append("   " + "  ".join(vals))
    return lines


def decode_i205(body: str):
    lines = [f"Fecha consola: {_fmt_date(body[6:16])}"]
    p = 16
    while p + 4 <= len(body):
        tt, nn = body[p:p + 2], body[p + 2:p + 4]
        try:
            n = int(nn, 16)
        except ValueError:
            break
        p += 4
        al = [body[p + 2 * i:p + 2 * i + 2] for i in range(n)]
        p += 2 * n
        lines.append(f"Tanque {tt}: {n} alarma(s) {' '.join(al)}")
    return lines


def decode_i101(body: str):
    lines = [f"Fecha consola: {_fmt_date(body[6:16])}"]
    p = 16
    while p + 6 <= len(body):
        aa, nn, tt = body[p:p + 2], body[p + 2:p + 4], body[p + 4:p + 6]
        p += 6
        lines.append(f"Cat {aa} ({ALARM_CAT.get(aa, '?')})  tipo {nn}  id {tt}")
    return lines


DECODERS = {"i201": decode_i201, "i205": decode_i205, "i101": decode_i101}


def analyze_frame(frame: bytes):
    """-> (tipo, función, resumen, ck_ok|None, líneas_decodificadas)"""
    raw7 = bytes(b & 0x7F for b in frame)
    if raw7 == bytes([ESC]):
        return "ESC", "", "Abortar respuesta (ESC)", None, []
    if not raw7 or raw7[0] != SOH:
        return "BASURA", "", f"{len(frame)} bytes sin SOH", None, []

    has_etx = raw7[-1] == ETX
    body = raw7[1:-1] if has_etx else raw7[1:]
    text = body.decode("ascii", errors="replace")

    if text.startswith("9999"):
        ok = tls_checksum(raw7[:5]) == 0xFF1B
        return "ERROR", "9999", "Comando no reconocido", ok, []

    m = re.search(r"&&([0-9A-Fa-f]{4})$", text)
    if m:
        recv = int(m.group(1), 16)
        calc = tls_checksum(raw7[:raw7.index(b"&&") + 2])
        ok = calc == recv
        payload = text[:m.start()]
        func = payload[:6]
        summ = f"{len(payload)} chars  " + ("CK OK" if ok else f"CK MAL calc={calc:04X} rx={recv:04X}")
        extra = []
        dec = DECODERS.get(payload[:4].lower())
        if dec:
            try:
                extra = dec(payload)
            except Exception as e:
                extra = [f"(error decodificando: {e})"]
        return "RESP-PC", func, summ, ok, extra

    if has_etx:
        t2 = text.lstrip("\r\n\x00 ")
        func = t2[:6]
        extra = [ln for ln in t2[6:].replace("\r", "").split("\n") if ln.strip()]
        return "RESP-DISP", func, f"{len(extra)} líneas", None, extra

    m = re.search(r"([IiSs])(\d{5})", text)
    if m and m.start() in (0, 6):
        sec, fc, data = text[:m.start()], text[m.start():m.start() + 6], text[m.start() + 6:]
        kind = {"i": "consulta PC", "I": "consulta display",
                "s": "setup PC", "S": "setup display"}[fc[0]]
        s = kind + (f"  seg='{sec}'" if sec else "") + (f"  datos='{data}'" if data else "")
        return "CMD", fc, s, None, []
    return "CMD?", "", repr(text), None, []


class Framer:
    """Separa un canal en tramas: inicio en SOH; fin en ETX, nuevo SOH o
    silencio > gap (los comandos no tienen terminador). ESC suelto = trama."""

    def __init__(self, gap_s):
        self.gap = gap_s
        self.buf = bytearray()
        self.t0 = None
        self.last = None

    def feed(self, data, t):
        out = []
        if self.buf and self.last is not None and t - self.last > self.gap:
            out.append((self.t0, bytes(self.buf)))
            self.buf.clear()
        for b in data:
            b7 = b & 0x7F
            if b7 == SOH:
                if self.buf:
                    out.append((self.t0, bytes(self.buf)))
                    self.buf.clear()
                self.t0 = t
                self.buf.append(b)
            elif b7 == ESC and (not self.buf or self.buf[0] & 0x7F != SOH):
                if self.buf:
                    out.append((self.t0, bytes(self.buf)))
                    self.buf.clear()
                out.append((t, bytes([b])))
            else:
                if not self.buf:
                    self.t0 = t
                self.buf.append(b)
                if b7 == ETX and self.buf[0] & 0x7F == SOH:
                    out.append((self.t0, bytes(self.buf)))
                    self.buf.clear()
        self.last = t
        return out

    def flush_if_idle(self, now):
        if self.buf and self.last is not None and now - self.last > self.gap:
            f = (self.t0, bytes(self.buf))
            self.buf.clear()
            return [f]
        return []


def reader(port_name, ch, ser_kwargs, q, stop):
    try:
        ser = serial.Serial(port_name, timeout=0.01, **ser_kwargs)
    except Exception as e:
        q.put(("ERR", ch, time.time(), f"No se pudo abrir {port_name}: {e}"))
        return
    try:
        ser.reset_input_buffer()
    except Exception:
        pass
    q.put(("INFO", ch, time.time(), f"{port_name} abierto"))
    while not stop.is_set():
        try:
            data = ser.read(ser.in_waiting or 1)
        except Exception as e:
            q.put(("ERR", ch, time.time(), f"{port_name}: {e}"))
            break
        if data:
            q.put(("DATA", ch, time.time(), data))
    try:
        ser.close()
    except Exception:
        pass


# ====================================================================== GUI ==
class App(tk.Tk):
    BAUDS = ["300", "1200", "2400", "4800", "9600", "19200"]
    FORMATS = ["8N1", "8N2", "8E1", "8O1", "7E1", "7O1", "7N1", "7E2", "7O2", "7N2"]
    COLS = ("n", "hora", "rel", "delta", "dir", "tipo", "func", "resumen")

    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("1250x760")
        self.minsize(950, 550)

        self.q = queue.Queue()
        self.stop_evt = threading.Event()
        self.threads = []
        self.running = False
        self.framers = {}
        self.pending = []
        self.seq = 0
        self.frames = []          # lista de dicts con todas las tramas
        self.t_start = None
        self.last_t = None
        self.log_jsonl = None
        self.log_txt = None
        self.stats = {"A": 0, "B": 0, "bytesA": 0, "bytesB": 0, "ckerr": 0}

        self._build_vars()
        self._build_ui()
        self.refresh_ports()
        self.after(20, self._poll)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------ variables -
    def _build_vars(self):
        self.v_port_a = tk.StringVar()
        self.v_port_b = tk.StringVar()
        self.v_baud = tk.StringVar(value="9600")
        self.v_fmt = tk.StringVar(value="8N1")
        self.v_gap = tk.StringVar(value="60")
        self.v_lab_a = tk.StringVar(value="HOST→CTRL")
        self.v_lab_b = tk.StringVar(value="CTRL→HOST")
        self.v_log = tk.BooleanVar(value=True)
        self.v_outdir = tk.StringVar(value=os.path.abspath("capturas"))
        self.v_autoscroll = tk.BooleanVar(value=True)
        self.v_show_a = tk.BooleanVar(value=True)
        self.v_show_b = tk.BooleanVar(value=True)
        self.v_hide_noise = tk.BooleanVar(value=False)
        self.v_filter = tk.StringVar()
        self.v_status = tk.StringVar(value="Detenido")
        for v in (self.v_show_a, self.v_show_b, self.v_hide_noise):
            v.trace_add("write", lambda *_: self._rebuild_table())
        self.v_filter.trace_add("write", lambda *_: self._rebuild_table())

    # ------------------------------------------------------------------ UI --
    def _build_ui(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=22, font=("Consolas", 10))
        style.configure("Run.TButton", foreground="#0a7a20")
        style.configure("Stop.TButton", foreground="#b00020")

        # --- configuración
        cfg = ttk.LabelFrame(self, text="Configuración")
        cfg.pack(fill="x", padx=8, pady=(8, 4))

        ttk.Label(cfg, text="Puerto A (RX del ctrl):").grid(row=0, column=0, sticky="e", padx=4, pady=3)
        self.cb_a = ttk.Combobox(cfg, textvariable=self.v_port_a, width=26)
        self.cb_a.grid(row=0, column=1, sticky="w", pady=3)
        ttk.Label(cfg, text="Etiqueta:").grid(row=0, column=2, sticky="e", padx=4)
        ttk.Entry(cfg, textvariable=self.v_lab_a, width=14).grid(row=0, column=3, sticky="w")

        ttk.Label(cfg, text="Puerto B (TX del ctrl):").grid(row=1, column=0, sticky="e", padx=4, pady=3)
        self.cb_b = ttk.Combobox(cfg, textvariable=self.v_port_b, width=26)
        self.cb_b.grid(row=1, column=1, sticky="w", pady=3)
        ttk.Label(cfg, text="Etiqueta:").grid(row=1, column=2, sticky="e", padx=4)
        ttk.Entry(cfg, textvariable=self.v_lab_b, width=14).grid(row=1, column=3, sticky="w")

        ttk.Button(cfg, text="⟳ Puertos", command=self.refresh_ports).grid(row=0, column=4, padx=8)

        ttk.Label(cfg, text="Baudios:").grid(row=0, column=5, sticky="e", padx=4)
        ttk.Combobox(cfg, textvariable=self.v_baud, values=self.BAUDS, width=7).grid(row=0, column=6, sticky="w")
        ttk.Label(cfg, text="Formato:").grid(row=1, column=5, sticky="e", padx=4)
        ttk.Combobox(cfg, textvariable=self.v_fmt, values=self.FORMATS, width=7,
                     state="readonly").grid(row=1, column=6, sticky="w")
        ttk.Label(cfg, text="Gap fin cmd (ms):").grid(row=0, column=7, sticky="e", padx=4)
        ttk.Entry(cfg, textvariable=self.v_gap, width=6).grid(row=0, column=8, sticky="w")

        ttk.Checkbutton(cfg, text="Guardar log en:", variable=self.v_log).grid(row=1, column=7, sticky="e")
        ttk.Entry(cfg, textvariable=self.v_outdir, width=28).grid(row=1, column=8, columnspan=2, sticky="we")
        ttk.Button(cfg, text="…", width=3, command=self._pick_dir).grid(row=1, column=10, padx=2)

        cfg.columnconfigure(9, weight=1)

        # --- barra de herramientas
        tb = ttk.Frame(self)
        tb.pack(fill="x", padx=8, pady=2)
        self.btn_run = ttk.Button(tb, text="▶ Iniciar", style="Run.TButton", width=12,
                                  command=self.toggle)
        self.btn_run.pack(side="left", padx=(0, 8), ipady=3)
        ttk.Button(tb, text="Limpiar", command=self.clear).pack(side="left")
        ttk.Button(tb, text="Abrir captura (.jsonl)…", command=self.replay).pack(side="left", padx=4)
        ttk.Button(tb, text="Exportar TXT…", command=self.export_txt).pack(side="left")
        ttk.Separator(tb, orient="vertical").pack(side="left", fill="y", padx=8)
        ttk.Checkbutton(tb, text="Canal A", variable=self.v_show_a).pack(side="left")
        ttk.Checkbutton(tb, text="Canal B", variable=self.v_show_b).pack(side="left")
        ttk.Checkbutton(tb, text="Ocultar ruido", variable=self.v_hide_noise).pack(side="left", padx=4)
        ttk.Label(tb, text="Filtro:").pack(side="left", padx=(8, 2))
        ttk.Entry(tb, textvariable=self.v_filter, width=18).pack(side="left")
        ttk.Checkbutton(tb, text="Auto-scroll", variable=self.v_autoscroll).pack(side="right")

        # --- tabla + detalle
        pw = ttk.PanedWindow(self, orient="vertical")
        pw.pack(fill="both", expand=True, padx=8, pady=4)

        tf = ttk.Frame(pw)
        self.tree = ttk.Treeview(tf, columns=self.COLS, show="headings", selectmode="browse")
        heads = {"n": ("#", 55), "hora": ("Hora", 105), "rel": ("t rel (s)", 85),
                 "delta": ("Δ ms", 75), "dir": ("Dirección", 110), "tipo": ("Tipo", 90),
                 "func": ("Función", 80), "resumen": ("Resumen", 560)}
        for col, (txt, w) in heads.items():
            self.tree.heading(col, text=txt)
            self.tree.column(col, width=w, stretch=(col == "resumen"),
                             anchor="e" if col in ("n", "rel", "delta") else "w")
        vs = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vs.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vs.pack(side="right", fill="y")
        self.tree.tag_configure("A", background="#e8f4fb")
        self.tree.tag_configure("B", background="#fdf6e3")
        self.tree.tag_configure("bad", foreground="#c00000")
        self.tree.tag_configure("noise", foreground="#888888")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        pw.add(tf, weight=3)

        nb = ttk.Notebook(pw)
        self.txt_dec = self._mk_text(nb)
        self.txt_asc = self._mk_text(nb)
        self.txt_hex = self._mk_text(nb)
        nb.add(self.txt_dec.master, text="Decodificado")
        nb.add(self.txt_asc.master, text="ASCII")
        nb.add(self.txt_hex.master, text="Hex")
        pw.add(nb, weight=2)

        # --- barra de estado
        sb = ttk.Frame(self)
        sb.pack(fill="x", side="bottom")
        ttk.Label(sb, textvariable=self.v_status, anchor="w").pack(side="left", padx=8, pady=2)
        self.lbl_stats = ttk.Label(sb, anchor="e")
        self.lbl_stats.pack(side="right", padx=8)
        self._update_stats()

    def _mk_text(self, parent):
        fr = ttk.Frame(parent)
        t = tk.Text(fr, font=("Consolas", 10), wrap="none", height=10)
        ys = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
        xs = ttk.Scrollbar(fr, orient="horizontal", command=t.xview)
        t.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        t.pack(fill="both", expand=True)
        return t

    # --------------------------------------------------------------- puertos -
    def refresh_ports(self):
        if serial is None:
            self.v_status.set("Falta pyserial:  pip install pyserial")
            return
        ports = [f"{p.device} — {p.description}" for p in serial.tools.list_ports.comports()]
        self.cb_a["values"] = ports
        self.cb_b["values"] = ports
        if ports and not self.v_port_a.get():
            self.v_port_a.set(ports[0])
        if len(ports) > 1 and not self.v_port_b.get():
            self.v_port_b.set(ports[1])
        self.v_status.set(f"{len(ports)} puerto(s) encontrados")

    @staticmethod
    def _dev(s):
        return s.split(" — ")[0].strip()

    def _pick_dir(self):
        d = filedialog.askdirectory(initialdir=self.v_outdir.get())
        if d:
            self.v_outdir.set(d)

    def _ser_kwargs(self):
        f = self.v_fmt.get().upper()
        return {
            "baudrate": int(self.v_baud.get()),
            "bytesize": serial.SEVENBITS if f[0] == "7" else serial.EIGHTBITS,
            "parity": {"N": serial.PARITY_NONE, "E": serial.PARITY_EVEN,
                       "O": serial.PARITY_ODD}[f[1]],
            "stopbits": serial.STOPBITS_ONE if f[2] == "1" else serial.STOPBITS_TWO,
        }

    # -------------------------------------------------------- iniciar/parar -
    def toggle(self):
        self.stop() if self.running else self.start()

    def _gap_s(self):
        try:
            return max(1.0, float(self.v_gap.get())) / 1000
        except ValueError:
            return 0.06

    def start(self):
        if serial is None:
            messagebox.showerror(APP_TITLE, "Falta pyserial.\n\npip install pyserial")
            return
        pa, pb = self._dev(self.v_port_a.get()), self._dev(self.v_port_b.get())
        if not pa or not pb:
            messagebox.showwarning(APP_TITLE, "Seleccione los puertos A y B.")
            return
        if pa == pb:
            messagebox.showwarning(APP_TITLE, "A y B deben ser puertos distintos.")
            return
        try:
            kw = self._ser_kwargs()
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Configuración inválida: {e}")
            return

        self.framers = {"A": Framer(self._gap_s()), "B": Framer(self._gap_s())}
        self.stop_evt = threading.Event()
        if self.t_start is None:
            self.t_start = time.time()

        if self.v_log.get():
            try:
                os.makedirs(self.v_outdir.get(), exist_ok=True)
                base = os.path.join(self.v_outdir.get(),
                                    "captura_" + dt.datetime.now().strftime("%Y%m%d_%H%M%S"))
                self.log_jsonl = open(base + ".jsonl", "w", encoding="utf-8")
                self.log_txt = open(base + ".txt", "w", encoding="utf-8")
                self.log_jsonl.write(json.dumps({"meta": {
                    "port_a": pa, "port_b": pb, "label_a": self.v_lab_a.get(),
                    "label_b": self.v_lab_b.get(), "baud": self.v_baud.get(),
                    "format": self.v_fmt.get()}}) + "\n")
            except OSError as e:
                messagebox.showerror(APP_TITLE, f"No se pudo crear el log: {e}")
                return

        self.threads = []
        for port, ch in ((pa, "A"), (pb, "B")):
            th = threading.Thread(target=reader, args=(port, ch, kw, self.q, self.stop_evt),
                                  daemon=True)
            th.start()
            self.threads.append(th)

        self.running = True
        self.btn_run.configure(text="■ Detener", style="Stop.TButton")
        self.v_status.set(f"Capturando  A={pa}  B={pb}  {self.v_baud.get()} {self.v_fmt.get()}"
                          + (f"   log: {base}.*" if self.v_log.get() else ""))

    def stop(self):
        self.stop_evt.set()
        for th in self.threads:
            th.join(timeout=0.5)
        self.threads = []
        for ch, fr in self.framers.items():
            for t, x in fr.flush_if_idle(float("inf")):
                self._enqueue_frame(ch, t, x)
        self._drain(None)
        for f in (self.log_jsonl, self.log_txt):
            if f:
                f.close()
        self.log_jsonl = self.log_txt = None
        self.running = False
        self.btn_run.configure(text="▶ Iniciar", style="Run.TButton")
        self.v_status.set("Detenido")

    # ------------------------------------------------------------- polling -
    def _poll(self):
        try:
            for _ in range(2000):
                kind, ch, t, data = self.q.get_nowait()
                if kind == "DATA":
                    self.stats["bytes" + ch] += len(data)
                    if self.log_jsonl:
                        self.log_jsonl.write(json.dumps(
                            {"t": round(t, 6), "ch": ch, "hex": data.hex()}) + "\n")
                    for tf, x in self.framers[ch].feed(data, t):
                        self._enqueue_frame(ch, tf, x)
                elif kind == "ERR":
                    self.v_status.set(data)
                    messagebox.showerror(APP_TITLE, data)
                    if self.running:
                        self.stop()
                else:  # INFO
                    self.v_status.set(self.v_status.get().split("   [")[0] + f"   [{data}]")
        except queue.Empty:
            pass
        if self.running:
            now = time.time()
            for ch, fr in self.framers.items():
                for tf, x in fr.flush_if_idle(now):
                    self._enqueue_frame(ch, tf, x)
            self._drain(now)
            if self.log_jsonl:
                self.log_jsonl.flush()
        self.after(20, self._poll)

    def _enqueue_frame(self, ch, t, frame):
        heapq.heappush(self.pending, (t, self.seq, ch, frame))
        self.seq += 1

    def _drain(self, now):
        """Emite las tramas ordenadas por tiempo (los comandos se cierran por
        silencio y podrían llegar después que su respuesta)."""
        hold = self._gap_s() + 0.15
        while self.pending and (now is None or self.pending[0][0] < now - hold):
            t, _, ch, frame = heapq.heappop(self.pending)
            self._add_frame(ch, t, frame)

    # ------------------------------------------------------------- tramas --
    def _add_frame(self, ch, t, frame):
        kind, func, summ, ok, extra = analyze_frame(frame)
        if self.t_start is None:
            self.t_start = t
        rec = {
            "n": len(self.frames) + 1, "ch": ch, "t": t, "raw": frame,
            "kind": kind, "func": func, "summ": summ, "ok": ok, "extra": extra,
            "delta": (t - self.last_t) * 1000 if self.last_t is not None else None,
            "dir": self.v_lab_a.get() if ch == "A" else self.v_lab_b.get(),
        }
        self.last_t = t
        self.frames.append(rec)
        self.stats[ch] += 1
        if ok is False:
            self.stats["ckerr"] += 1
        if self.log_txt:
            self.log_txt.write(self._rec_text(rec) + "\n")
            self.log_txt.flush()
        if self._visible(rec):
            self._insert_row(rec)
            if self.v_autoscroll.get():
                self.tree.see(str(rec["n"]))
        self._update_stats()

    def _visible(self, r):
        if r["ch"] == "A" and not self.v_show_a.get():
            return False
        if r["ch"] == "B" and not self.v_show_b.get():
            return False
        if self.v_hide_noise.get() and r["kind"] in ("BASURA", "CMD?"):
            return False
        flt = self.v_filter.get().strip().lower()
        if flt and flt not in (r["func"] + " " + r["kind"] + " " + r["summ"]).lower() \
                and flt not in printable(r["raw"]).lower():
            return False
        return True

    def _insert_row(self, r):
        tags = [r["ch"]]
        if r["ok"] is False:
            tags.append("bad")
        if r["kind"] in ("BASURA", "CMD?"):
            tags.append("noise")
        self.tree.insert("", "end", iid=str(r["n"]), tags=tags, values=(
            r["n"],
            dt.datetime.fromtimestamp(r["t"]).strftime("%H:%M:%S.%f")[:-3],
            f"{r['t'] - self.t_start:.3f}",
            "" if r["delta"] is None else f"{r['delta']:.1f}",
            r["dir"], r["kind"], r["func"], r["summ"]))

    def _rebuild_table(self):
        self.tree.delete(*self.tree.get_children())
        for r in self.frames:
            if self._visible(r):
                self._insert_row(r)

    def _on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        r = self.frames[int(sel[0]) - 1]
        hdr = (f"#{r['n']}  {r['dir']}  {r['kind']}  {r['func']}\n"
               f"{dt.datetime.fromtimestamp(r['t']).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}"
               f"   {len(r['raw'])} bytes\n{r['summ']}\n" + "-" * 70 + "\n")
        for w, content in ((self.txt_dec, hdr + "\n".join(r["extra"] or ["(sin decodificador)"])),
                           (self.txt_asc, printable(r["raw"])),
                           (self.txt_hex, hexdump(r["raw"]))):
            w.configure(state="normal")
            w.delete("1.0", "end")
            w.insert("1.0", content)
            w.configure(state="disabled")

    def _rec_text(self, r):
        ts = dt.datetime.fromtimestamp(r["t"]).strftime("%H:%M:%S.%f")[:-3]
        d = "" if r["delta"] is None else f"+{r['delta']:.1f}ms"
        s = f"{ts} {d:>11} {r['dir']:<12} {r['kind']:<9} {r['func']:<6} {r['summ']}\n"
        s += "    " + printable(r["raw"]).replace("\n", "") + "\n"
        s += "".join("    " + x + "\n" for x in r["extra"])
        return s

    def _update_stats(self):
        s = self.stats
        self.lbl_stats.configure(
            text=f"Tramas A: {s['A']}  B: {s['B']}   Bytes A: {s['bytesA']}  "
                 f"B: {s['bytesB']}   Errores CK: {s['ckerr']}")

    # -------------------------------------------------------------- acciones -
    def clear(self):
        self.frames.clear()
        self.pending.clear()
        self.tree.delete(*self.tree.get_children())
        self.t_start = time.time() if self.running else None
        self.last_t = None
        self.stats = {"A": 0, "B": 0, "bytesA": 0, "bytesB": 0, "ckerr": 0}
        for w in (self.txt_dec, self.txt_asc, self.txt_hex):
            w.configure(state="normal")
            w.delete("1.0", "end")
        self._update_stats()

    def export_txt(self):
        if not self.frames:
            messagebox.showinfo(APP_TITLE, "No hay tramas para exportar.")
            return
        fn = filedialog.asksaveasfilename(defaultextension=".txt",
                                          filetypes=[("Texto", "*.txt")])
        if fn:
            with open(fn, "w", encoding="utf-8") as f:
                for r in self.frames:
                    if self._visible(r):
                        f.write(self._rec_text(r) + "\n")
            self.v_status.set(f"Exportado: {fn}")

    def replay(self):
        if self.running:
            messagebox.showwarning(APP_TITLE, "Detenga la captura primero.")
            return
        fn = filedialog.askopenfilename(filetypes=[("Captura", "*.jsonl"), ("Todos", "*.*")])
        if not fn:
            return
        self.clear()
        framers = {"A": Framer(self._gap_s()), "B": Framer(self._gap_s())}
        try:
            with open(fn, encoding="utf-8") as f:
                for line in f:
                    r = json.loads(line)
                    if "meta" in r:
                        m = r["meta"]
                        self.v_lab_a.set(m.get("label_a", self.v_lab_a.get()))
                        self.v_lab_b.set(m.get("label_b", self.v_lab_b.get()))
                        continue
                    data = bytes.fromhex(r["hex"])
                    self.stats["bytes" + r["ch"]] += len(data)
                    for t, x in framers[r["ch"]].feed(data, r["t"]):
                        self._enqueue_frame(r["ch"], t, x)
            for ch, fr in framers.items():
                for t, x in fr.flush_if_idle(float("inf")):
                    self._enqueue_frame(ch, t, x)
            if self.pending:
                self.t_start = min(p[0] for p in self.pending)
            self._drain(None)
            self.v_status.set(f"Captura cargada: {fn}  ({len(self.frames)} tramas)")
        except Exception as e:
            messagebox.showerror(APP_TITLE, f"Error leyendo captura: {e}")

    def _on_close(self):
        if self.running:
            self.stop()
        self.destroy()


if __name__ == "__main__":
    App().mainloop()
