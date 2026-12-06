# -*- coding: utf-8 -*-
"""
Qedopa - простой GUI-клиент для VLESS / Shadowsocks поверх Xray-core.

- Можно вставить одну ссылку (vless://... или ss://...)
- Можно вставить ссылку-подписку (subscription) - список серверов,
  обычно закодированный в base64 - приложение скачает и разберёт его,
  дальше выбираешь нужный сервер из списка.

Требует лежащий рядом файл xray.exe.
Совместимо с Python 3 + Tkinter (стандартная библиотека), Windows 7+.
"""

import json
import os
import re
import subprocess
import sys
import base64
import winreg
import threading
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from urllib.parse import urlparse, parse_qs, unquote

APP_NAME = "Qedopa"
LOCAL_SOCKS_PORT = 1080

# ---------------- Цветовая схема (тёмная, современная) ----------------
BG = "#121318"
BG_PANEL = "#1b1d26"
BG_FIELD = "#22242f"
ACCENT = "#7c5cff"
ACCENT_HOVER = "#9279ff"
GREEN = "#3ddc84"
RED = "#ff5c5c"
TEXT = "#e8e8ef"
TEXT_DIM = "#9a9ba8"
FONT_MAIN = ("Segoe UI", 10)
FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_MONO = ("Consolas", 9)


def resource_path(name):
    if getattr(sys, "frozen", False):
        base = os.path.dirname(sys.executable)
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, name)


# ---------------- Парсинг ссылок ----------------

def parse_vless(link: str) -> dict:
    parsed = urlparse(link)
    uuid = parsed.username
    host = parsed.hostname
    port = parsed.port
    q = parse_qs(parsed.query)

    def g(key, default=""):
        v = q.get(key, [default])
        return v[0] if v else default

    security = g("security", "none")
    network = g("type", "tcp")
    flow = g("flow", "")
    sni = g("sni", host)
    fp = g("fp", "chrome")

    outbound = {
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [{"id": uuid, "encryption": "none", "flow": flow}]
            }]
        },
        "streamSettings": {"network": network}
    }

    if security == "reality":
        outbound["streamSettings"]["security"] = "reality"
        outbound["streamSettings"]["realitySettings"] = {
            "serverName": sni,
            "fingerprint": fp,
            "publicKey": g("pbk"),
            "shortId": g("sid"),
            "spiderX": unquote(g("spx", "")),
        }
    elif security == "tls":
        outbound["streamSettings"]["security"] = "tls"
        outbound["streamSettings"]["tlsSettings"] = {"serverName": sni, "allowInsecure": False}

    return outbound


def parse_shadowsocks(link: str) -> dict:
    body = link[len("ss://"):]
    body = body.split("#")[0]

    if "@" in body:
        userinfo_b64, hostport = body.split("@", 1)
        userinfo_b64 += "=" * (-len(userinfo_b64) % 4)
        userinfo = base64.urlsafe_b64decode(userinfo_b64).decode("utf-8", "ignore")
        method, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        port = int(port.split("/")[0])
    else:
        body_b64 = body + "=" * (-len(body) % 4)
        decoded = base64.urlsafe_b64decode(body_b64).decode("utf-8", "ignore")
        userinfo, hostport = decoded.split("@", 1)
        method, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        port = int(port)

    return {
        "protocol": "shadowsocks",
        "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]}
    }


def link_label(link: str) -> str:
    """Человекочитаемое имя сервера для списка (из #fragment или host)."""
    parsed = urlparse(link)
    if parsed.fragment:
        return unquote(parsed.fragment)
    return f"{parsed.hostname}:{parsed.port}"


def build_config(link: str) -> dict:
    link = link.strip()
    if link.startswith("vless://"):
        outbound = parse_vless(link)
    elif link.startswith("ss://"):
        outbound = parse_shadowsocks(link)
    else:
        raise ValueError("Поддерживаются только ссылки vless:// и ss://")

    return {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "port": LOCAL_SOCKS_PORT,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True}
        }],
        "outbounds": [outbound]
    }


def fetch_subscription(url: str):
    """Скачивает подписку и возвращает список ссылок vless://ss:// найденных в ней."""
    req = urllib.request.Request(url, headers={"User-Agent": "Qedopa/1.0"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read()

    text = raw.decode("utf-8", "ignore")

    # подписка часто - это один большой base64-блок
    stripped = text.strip()
    if re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", stripped) and "://" not in stripped:
        try:
            padded = stripped + "=" * (-len(stripped) % 4)
            text = base64.b64decode(padded).decode("utf-8", "ignore")
        except Exception:
            pass

    links = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(("vless://", "ss://"))]
    return links


# ---------------- Системный прокси (реестр, HKCU) ----------------

INET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def set_system_proxy(enable: bool, port: int = LOCAL_SOCKS_PORT):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_SETTINGS, 0, winreg.KEY_SET_VALUE)
        if enable:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"socks=127.0.0.1:{port}")
        else:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(key)
    except Exception as e:
        print("Не удалось изменить системный прокси:", e)


# ---------------- Стилизованные виджеты ----------------

def make_button(parent, text, command, bg=ACCENT, fg="white", width=16):
    btn = tk.Button(
        parent, text=text, command=command, bg=bg, fg=fg,
        activebackground=ACCENT_HOVER, activeforeground="white",
        font=("Segoe UI", 10, "bold"), relief="flat", width=width,
        cursor="hand2", bd=0, pady=8
    )
    return btn


# ---------------- GUI ----------------

class QedopaApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry("760x560")
        self.root.configure(bg=BG)
        self.root.minsize(680, 480)

        self.process = None
        self.servers = []  # список (label, link)

        self._build_header()
        self._build_body()
        self._build_log()

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    # ---------- UI сборка ----------

    def _build_header(self):
        header = tk.Frame(self.root, bg=BG, pady=18)
        header.pack(fill="x", padx=24)

        tk.Label(header, text=APP_NAME, bg=BG, fg=TEXT, font=FONT_TITLE).pack(side="left")

        self.status_dot = tk.Label(header, text="●", bg=BG, fg=RED, font=("Segoe UI", 14))
        self.status_dot.pack(side="right", padx=(0, 6))
        self.status_label = tk.Label(header, text="Отключено", bg=BG, fg=TEXT_DIM, font=FONT_MAIN)
        self.status_label.pack(side="right")

    def _build_body(self):
        panel = tk.Frame(self.root, bg=BG_PANEL)
        panel.pack(fill="x", padx=24, pady=(0, 14))

        inner = tk.Frame(panel, bg=BG_PANEL, padx=18, pady=16)
        inner.pack(fill="x")

        # --- режим: одна ссылка / подписка ---
        tk.Label(inner, text="Ссылка сервера или ссылка-подписка:",
                 bg=BG_PANEL, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")

        row = tk.Frame(inner, bg=BG_PANEL)
        row.pack(fill="x", pady=(6, 10))

        self.link_entry = tk.Entry(row, font=FONT_MONO, bg=BG_FIELD, fg=TEXT,
                                    insertbackground=TEXT, relief="flat")
        self.link_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))

        self.fetch_btn = make_button(row, "Обновить список", self.on_fetch_subscription,
                                      bg=BG_FIELD, fg=TEXT, width=16)
        self.fetch_btn.pack(side="left")

        # --- список серверов ---
        tk.Label(inner, text="Серверы:", bg=BG_PANEL, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")

        list_frame = tk.Frame(inner, bg=BG_PANEL)
        list_frame.pack(fill="x", pady=(6, 14))

        self.server_list = tk.Listbox(
            list_frame, height=6, bg=BG_FIELD, fg=TEXT, selectbackground=ACCENT,
            relief="flat", font=FONT_MAIN, highlightthickness=0, activestyle="none"
        )
        self.server_list.pack(fill="x")

        # --- кнопки подключения ---
        btn_row = tk.Frame(inner, bg=BG_PANEL)
        btn_row.pack(fill="x", pady=(4, 4))

        self.connect_btn = make_button(btn_row, "Подключить", self.connect, bg=GREEN, fg="#0d1a10")
        self.connect_btn.pack(side="left", padx=(0, 10))

        self.disconnect_btn = make_button(btn_row, "Отключить", self.disconnect, bg=RED, fg="#2a0d0d")
        self.disconnect_btn.config(state="disabled")
        self.disconnect_btn.pack(side="left")

        self.proxy_var = tk.BooleanVar(value=True)
        tk.Checkbutton(inner, text="Включить как системный прокси Windows",
                        variable=self.proxy_var, bg=BG_PANEL, fg=TEXT_DIM,
                        selectcolor=BG_PANEL, activebackground=BG_PANEL,
                        font=FONT_MAIN).pack(anchor="w", pady=(10, 0))

    def _build_log(self):
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="both", expand=True, padx=24, pady=(0, 20))

        tk.Label(frame, text="Журнал:", bg=BG, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")

        self.log = scrolledtext.ScrolledText(
            frame, bg="#0a0a0d", fg="#58e87a", font=FONT_MONO,
            relief="flat", insertbackground="#58e87a"
        )
        self.log.pack(fill="both", expand=True, pady=(6, 0))

    # ---------- логика ----------

    def log_print(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    def on_fetch_subscription(self):
        link = self.link_entry.get().strip()
        if not link:
            messagebox.showerror(APP_NAME, "Вставь ссылку перед обновлением списка")
            return

        if link.startswith("vless://") or link.startswith("ss://"):
            # это одиночная ссылка, а не подписка - просто кладём как единственный пункт
            self.servers = [(link_label(link), link)]
            self._refresh_server_list()
            return

        self.fetch_btn.config(state="disabled", text="Загрузка...")
        self.log_print(f"[i] Скачиваю подписку: {link}")

        def worker():
            try:
                links = fetch_subscription(link)
                self.servers = [(link_label(l), l) for l in links]
                self.root.after(0, self._on_fetch_done, None)
            except Exception as e:
                self.root.after(0, self._on_fetch_done, e)

        threading.Thread(target=worker, daemon=True).start()

    def _on_fetch_done(self, error):
        self.fetch_btn.config(state="normal", text="Обновить список")
        if error:
            self.log_print(f"[!] Ошибка загрузки подписки: {error}")
            messagebox.showerror(APP_NAME, f"Не удалось загрузить подписку:\n{error}")
            return
        self.log_print(f"[+] Найдено серверов: {len(self.servers)}")
        self._refresh_server_list()

    def _refresh_server_list(self):
        self.server_list.delete(0, "end")
        for label, _ in self.servers:
            self.server_list.insert("end", "  " + label)
        if self.servers:
            self.server_list.selection_set(0)

    def _selected_link(self):
        sel = self.server_list.curselection()
        if sel:
            return self.servers[sel[0]][1]
        # fallback - если список пуст, пробуем взять прямо из поля ввода
        link = self.link_entry.get().strip()
        if link.startswith(("vless://", "ss://")):
            return link
        return None

    def connect(self):
        link = self._selected_link()
        if not link:
            messagebox.showerror(APP_NAME, "Выбери сервер в списке (или вставь ссылку и нажми «Обновить список»)")
            return

        try:
            config = build_config(link)
        except Exception as e:
            messagebox.showerror("Ошибка разбора ссылки", str(e))
            return

        config_path = resource_path("xray_config.json")
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)

        xray_path = resource_path("xray.exe")
        if not os.path.exists(xray_path):
            messagebox.showerror(
                APP_NAME,
                f"Файл xray.exe не найден рядом с программой:\n{xray_path}"
            )
            return

        try:
            self.process = subprocess.Popen(
                [xray_path, "run", "-c", config_path],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW,
                universal_newlines=True
            )
        except Exception as e:
            messagebox.showerror("Не удалось запустить xray.exe", str(e))
            return

        self.status_label.config(text="Подключено", fg=GREEN)
        self.status_dot.config(fg=GREEN)
        self.connect_btn.config(state="disabled")
        self.disconnect_btn.config(state="normal")
        self.log_print(f"[+] Подключено, локальный SOCKS5: 127.0.0.1:{LOCAL_SOCKS_PORT}")

        if self.proxy_var.get():
            set_system_proxy(True)
            self.log_print("[+] Системный прокси Windows включён")

        self.root.after(200, self.poll_output)

    def poll_output(self):
        if self.process and self.process.poll() is None:
            self.root.after(500, self.poll_output)
        elif self.process:
            self.log_print("[!] Соединение завершилось")
            self.status_label.config(text="Отключено", fg=TEXT_DIM)
            self.status_dot.config(fg=RED)
            self.connect_btn.config(state="normal")
            self.disconnect_btn.config(state="disabled")

    def disconnect(self):
        if self.process:
            self.process.terminate()
            self.process = None
        set_system_proxy(False)
        self.status_label.config(text="Отключено", fg=TEXT_DIM)
        self.status_dot.config(fg=RED)
        self.connect_btn.config(state="normal")
        self.disconnect_btn.config(state="disabled")
        self.log_print("[-] Отключено, системный прокси выключен")

    def on_close(self):
        self.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = QedopaApp(root)
    root.mainloop()
