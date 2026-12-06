# -*- coding: utf-8 -*-
"""
Простой GUI-клиент для VLESS / Shadowsocks поверх Xray-core.
Вставляешь ссылку вида vless://... или ss://..., жмёшь "Подключить" -
скрипт сам строит конфиг для Xray и поднимает локальный SOCKS5-прокси
на 127.0.0.1:1080 (можно поменять порт ниже).

Требует лежащий рядом файл xray.exe (он скачивается и кладётся
автоматически в GitHub Actions при сборке).

Совместимо с Python 3 + Tkinter (стандартная библиотека).
"""

import json
import os
import subprocess
import sys
import base64
import winreg
import tkinter as tk
from tkinter import messagebox, scrolledtext
from urllib.parse import urlparse, parse_qs, unquote

LOCAL_SOCKS_PORT = 1080


def resource_path(name):
    """Путь к файлу рядом с exe (работает и из PyInstaller, и из обычного .py)."""
    if getattr(sys, "frozen", False):
        base = os.path.dirname(sys.executable)
    else:
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, name)


# ---------------- Парсинг ссылок ----------------

def parse_vless(link: str) -> dict:
    # vless://uuid@host:port?params...#name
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
                "users": [{
                    "id": uuid,
                    "encryption": "none",
                    "flow": flow
                }]
            }]
        },
        "streamSettings": {
            "network": network,
        }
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
        outbound["streamSettings"]["tlsSettings"] = {
            "serverName": sni,
            "allowInsecure": False,
        }

    return outbound


def parse_shadowsocks(link: str) -> dict:
    # ss://BASE64(method:password)@host:port#name   (SIP002)
    # либо ss://BASE64(method:password@host:port)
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
        "settings": {
            "servers": [{
                "address": host,
                "port": port,
                "method": method,
                "password": password,
            }]
        }
    }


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


# ---------------- GUI ----------------

class VpnApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Мой VPN-клиент")
        self.root.geometry("640x420")
        self.root.configure(bg="#1c1c1c")

        self.process = None

        tk.Label(root, text="Вставь ссылку (vless:// или ss://):",
                 bg="#1c1c1c", fg="white", font=("Arial", 11)).pack(pady=(15, 5))

        self.link_entry = tk.Entry(root, width=80, font=("Consolas", 10))
        self.link_entry.pack(pady=5)

        btn_frame = tk.Frame(root, bg="#1c1c1c")
        btn_frame.pack(pady=10)

        self.connect_btn = tk.Button(btn_frame, text="Подключить", width=15,
                                      command=self.connect, bg="#2e7d32", fg="white")
        self.connect_btn.grid(row=0, column=0, padx=5)

        self.disconnect_btn = tk.Button(btn_frame, text="Отключить", width=15,
                                         command=self.disconnect, bg="#b71c1c", fg="white",
                                         state="disabled")
        self.disconnect_btn.grid(row=0, column=1, padx=5)

        self.proxy_var = tk.BooleanVar(value=True)
        tk.Checkbutton(root, text="Включить как системный прокси (Windows)",
                        variable=self.proxy_var, bg="#1c1c1c", fg="white",
                        selectcolor="#1c1c1c").pack(pady=5)

        self.status_label = tk.Label(root, text="Статус: отключено",
                                      bg="#1c1c1c", fg="#ff5555", font=("Arial", 11, "bold"))
        self.status_label.pack(pady=5)

        tk.Label(root, text="Лог:", bg="#1c1c1c", fg="white").pack(anchor="w", padx=15)
        self.log = scrolledtext.ScrolledText(root, height=12, bg="#0d0d0d", fg="#00ff88",
                                              font=("Consolas", 9))
        self.log.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def log_print(self, text):
        self.log.insert("end", text + "\n")
        self.log.see("end")

    def connect(self):
        link = self.link_entry.get().strip()
        if not link:
            messagebox.showerror("Ошибка", "Вставь ссылку перед подключением")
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
                "Нет xray.exe",
                f"Файл xray.exe не найден рядом с программой:\n{xray_path}\n\n"
                "Убедись, что при распаковке архива xray.exe лежит в той же папке."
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

        self.status_label.config(text="Статус: подключено", fg="#55ff55")
        self.connect_btn.config(state="disabled")
        self.disconnect_btn.config(state="normal")
        self.log_print(f"[+] Запущен xray.exe, локальный SOCKS5: 127.0.0.1:{LOCAL_SOCKS_PORT}")

        if self.proxy_var.get():
            set_system_proxy(True)
            self.log_print("[+] Системный прокси Windows включён")

        self.root.after(200, self.poll_output)

    def poll_output(self):
        if self.process and self.process.poll() is None:
            self.root.after(500, self.poll_output)
        elif self.process:
            self.log_print("[!] Процесс xray.exe завершился")
            self.status_label.config(text="Статус: отключено", fg="#ff5555")
            self.connect_btn.config(state="normal")
            self.disconnect_btn.config(state="disabled")

    def disconnect(self):
        if self.process:
            self.process.terminate()
            self.process = None
        set_system_proxy(False)
        self.status_label.config(text="Статус: отключено", fg="#ff5555")
        self.connect_btn.config(state="normal")
        self.disconnect_btn.config(state="disabled")
        self.log_print("[-] Отключено, системный прокси выключен")

    def on_close(self):
        self.disconnect()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    app = VpnApp(root)
    root.mainloop()
