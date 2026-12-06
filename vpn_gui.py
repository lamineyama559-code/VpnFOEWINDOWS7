# -*- coding: utf-8 -*-
2
"""
3
Qedopa - простой GUI-клиент для VLESS / Shadowsocks поверх Xray-core.
4

5


- Можно вставить одну ссылку (vless://... или ss://...)
6
- Можно вставить ссылку-подписку (subscription) - список серверов,
7
  обычно закодированный в base64 - приложение скачает и разберёт его,
8
  дальше выбираешь нужный сервер из списка.
9

10
Требует лежащий рядом файл xray.exe.
11
Совместимо с Python 3 + Tkinter (стандартная библиотека), Windows 7+.
12
"""
13

14
import json
15
import os
16
import re
17
import subprocess
18
import sys
19
import base64
20
import winreg
21
import threading
22
import urllib.request
23
import tkinter as tk
24
from tkinter import ttk, messagebox, scrolledtext
25
from urllib.parse import urlparse, parse_qs, unquote
26

27
APP_NAME = "Qedopa"
28
LOCAL_SOCKS_PORT = 1080
29

30
# ---------------- Цветовая схема (тёмная, современная) ----------------
31
BG = "#121318"
32
BG_PANEL = "#1b1d26"
33
BG_FIELD = "#22242f"
34
ACCENT = "#7c5cff"
35
ACCENT_HOVER = "#9279ff"
36
GREEN = "#3ddc84"
37
RED = "#ff5c5c"
38
TEXT = "#e8e8ef"
39
TEXT_DIM = "#9a9ba8"
40
FONT_MAIN = ("Segoe UI", 10)
41
FONT_TITLE = ("Segoe UI", 16, "bold")
42
FONT_MONO = ("Consolas", 9)
43

44

45
def resource_path(name):
46
    if getattr(sys, "frozen", False):
47
        base = os.path.dirname(sys.executable)
48
    else:
49
        base = os.path.dirname(os.path.abspath(__file__))
50
    return os.path.join(base, name)
51

52

53
# ---------------- Парсинг ссылок ----------------
54

55
def parse_vless(link: str) -> dict:
56
    parsed = urlparse(link)
57
    uuid = parsed.username
58
    host = parsed.hostname
59
    port = parsed.port
60
    q = parse_qs(parsed.query)
61

62
    def g(key, default=""):
63
        v = q.get(key, [default])
64
        return v[0] if v else default
65

66
    security = g("security", "none")
67
    network = g("type", "tcp")
68
    flow = g("flow", "")
69
    sni = g("sni", host)
70
    fp = g("fp", "chrome")
71

72
    outbound = {
73
        "protocol": "vless",
74
        "settings": {
75
            "vnext": [{
76
                "address": host,
77
                "port": port,
78
                "users": [{"id": uuid, "encryption": "none", "flow": flow}]
79
            }]
80
        },
81
        "streamSettings": {"network": network}
82
    }
83

84
    if security == "reality":
85
        outbound["streamSettings"]["security"] = "reality"
86
        outbound["streamSettings"]["realitySettings"] = {
87
            "serverName": sni,
88
            "fingerprint": fp,
89
            "publicKey": g("pbk"),
90
            "shortId": g("sid"),
91
            "spiderX": unquote(g("spx", "")),
92
        }
93
    elif security == "tls":
94
        outbound["streamSettings"]["security"] = "tls"
95
        outbound["streamSettings"]["tlsSettings"] = {"serverName": sni, "allowInsecure": False}
96

97
    return outbound
98

99

100
def parse_shadowsocks(link: str) -> dict:
101
    body = link[len("ss://"):]
102
    body = body.split("#")[0]
103

104
    if "@" in body:
105
        userinfo_b64, hostport = body.split("@", 1)
106
        userinfo_b64 += "=" * (-len(userinfo_b64) % 4)
107
        userinfo = base64.urlsafe_b64decode(userinfo_b64).decode("utf-8", "ignore")
108
        method, password = userinfo.split(":", 1)
109
        host, port = hostport.rsplit(":", 1)
110
        port = int(port.split("/")[0])
111
    else:
112
        body_b64 = body + "=" * (-len(body) % 4)
113
        decoded = base64.urlsafe_b64decode(body_b64).decode("utf-8", "ignore")
114
        userinfo, hostport = decoded.split("@", 1)
115
        method, password = userinfo.split(":", 1)
116
        host, port = hostport.rsplit(":", 1)
117
        port = int(port)
118

119
    return {
120
        "protocol": "shadowsocks",
121
        "settings": {"servers": [{"address": host, "port": port, "method": method, "password": password}]}
122
    }
123

124

125
def link_label(link: str) -> str:
126
    """Человекочитаемое имя сервера для списка (из #fragment или host)."""
127
    parsed = urlparse(link)
128
    if parsed.fragment:
129
        return unquote(parsed.fragment)
130
    return f"{parsed.hostname}:{parsed.port}"
131

132

133
def build_config(link: str) -> dict:
134
    link = link.strip()
135
    if link.startswith("vless://"):
136
        outbound = parse_vless(link)
137
    elif link.startswith("ss://"):
138
        outbound = parse_shadowsocks(link)
139
    else:
140
        raise ValueError("Поддерживаются только ссылки vless:// и ss://")
141

142
    return {
143
        "log": {"loglevel": "warning"},
144
        "inbounds": [{
145
            "port": LOCAL_SOCKS_PORT,
146
            "listen": "127.0.0.1",
147
            "protocol": "socks",
148
            "settings": {"auth": "noauth", "udp": True}
149
        }],
150
        "outbounds": [outbound]
151
    }
152

153

154
def fetch_subscription(url: str):
155
    """Скачивает подписку и возвращает список ссылок vless://ss:// найденных в ней."""
156
    req = urllib.request.Request(url, headers={"User-Agent": "Qedopa/1.0"})
157
    with urllib.request.urlopen(req, timeout=15) as resp:
158
        raw = resp.read()
159

160
    text = raw.decode("utf-8", "ignore")
161

162
    # подписка часто - это один большой base64-блок
163
    stripped = text.strip()
164
    if re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", stripped) and "://" not in stripped:
165
        try:
166
            padded = stripped + "=" * (-len(stripped) % 4)
167
            text = base64.b64decode(padded).decode("utf-8", "ignore")
168
        except Exception:
169
            pass
170

171
    links = [ln.strip() for ln in text.splitlines() if ln.strip().startswith(("vless://", "ss://"))]
172
    return links
173

174

175
# ---------------- Системный прокси (реестр, HKCU) ----------------
176

177
INET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
178

179

180
def set_system_proxy(enable: bool, port: int = LOCAL_SOCKS_PORT):
181
    try:
182
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, INET_SETTINGS, 0, winreg.KEY_SET_VALUE)
183
        if enable:
184
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
185
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"socks=127.0.0.1:{port}")
186
        else:
187
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
188
        winreg.CloseKey(key)
189
    except Exception as e:
190
        print("Не удалось изменить системный прокси:", e)
191

192

193
# ---------------- Стилизованные виджеты ----------------
194

195
def make_button(parent, text, command, bg=ACCENT, fg="white", width=16):
196
    btn = tk.Button(
197
        parent, text=text, command=command, bg=bg, fg=fg,
198
        activebackground=ACCENT_HOVER, activeforeground="white",
199
        font=("Segoe UI", 10, "bold"), relief="flat", width=width,
200
        cursor="hand2", bd=0, pady=8
201
    )
202
    return btn
203

204

205
# ---------------- GUI ----------------
206

207
class QedopaApp:
208
    def __init__(self, root):
209
        self.root = root
210
        self.root.title(APP_NAME)
211
        self.root.geometry("760x560")
212
        self.root.configure(bg=BG)
213
        self.root.minsize(680, 480)
214

215
        self.process = None
216
        self.servers = []  # список (label, link)
217

218
        self._build_header()
219
        self._build_body()
220
        self._build_log()
221

222
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
223

224
    # ---------- UI сборка ----------
225

226
    def _build_header(self):
227
        header = tk.Frame(self.root, bg=BG, pady=18)
228
        header.pack(fill="x", padx=24)
229

230
        tk.Label(header, text=APP_NAME, bg=BG, fg=TEXT, font=FONT_TITLE).pack(side="left")
231

232
        self.status_dot = tk.Label(header, text="●", bg=BG, fg=RED, font=("Segoe UI", 14))
233
        self.status_dot.pack(side="right", padx=(0, 6))
234
        self.status_label = tk.Label(header, text="Отключено", bg=BG, fg=TEXT_DIM, font=FONT_MAIN)
235
        self.status_label.pack(side="right")
236

237
    def _build_body(self):
238
        panel = tk.Frame(self.root, bg=BG_PANEL)
239
        panel.pack(fill="x", padx=24, pady=(0, 14))
240

241
        inner = tk.Frame(panel, bg=BG_PANEL, padx=18, pady=16)
242
        inner.pack(fill="x")
243

244
        # --- режим: одна ссылка / подписка ---
245
        tk.Label(inner, text="Ссылка сервера или ссылка-подписка:",
246
                 bg=BG_PANEL, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")
247

248
        row = tk.Frame(inner, bg=BG_PANEL)
249
        row.pack(fill="x", pady=(6, 10))
250

251
        self.link_entry = tk.Entry(row, font=FONT_MONO, bg=BG_FIELD, fg=TEXT,
252
                                    insertbackground=TEXT, relief="flat")
253
        self.link_entry.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
254

255
        self.fetch_btn = make_button(row, "Обновить список", self.on_fetch_subscription,
256
                                      bg=BG_FIELD, fg=TEXT, width=16)
257
        self.fetch_btn.pack(side="left")
258

259
        # --- список серверов ---
260
        tk.Label(inner, text="Серверы:", bg=BG_PANEL, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")
261

262
        list_frame = tk.Frame(inner, bg=BG_PANEL)
263
        list_frame.pack(fill="x", pady=(6, 14))
264

265
        self.server_list = tk.Listbox(
266
            list_frame, height=6, bg=BG_FIELD, fg=TEXT, selectbackground=ACCENT,
267
            relief="flat", font=FONT_MAIN, highlightthickness=0, activestyle="none"
268
        )
269
        self.server_list.pack(fill="x")
270

271
        # --- кнопки подключения ---
272
        btn_row = tk.Frame(inner, bg=BG_PANEL)
273
        btn_row.pack(fill="x", pady=(4, 4))
274

275
        self.connect_btn = make_button(btn_row, "Подключить", self.connect, bg=GREEN, fg="#0d1a10")
276
        self.connect_btn.pack(side="left", padx=(0, 10))
277

278
        self.disconnect_btn = make_button(btn_row, "Отключить", self.disconnect, bg=RED, fg="#2a0d0d")
279
        self.disconnect_btn.config(state="disabled")
280
        self.disconnect_btn.pack(side="left")
281

282
        self.proxy_var = tk.BooleanVar(value=True)
283
        tk.Checkbutton(inner, text="Включить как системный прокси Windows",
284
                        variable=self.proxy_var, bg=BG_PANEL, fg=TEXT_DIM,
285
                        selectcolor=BG_PANEL, activebackground=BG_PANEL,
286
                        font=FONT_MAIN).pack(anchor="w", pady=(10, 0))
287

288
    def _build_log(self):
289
        frame = tk.Frame(self.root, bg=BG)
290
        frame.pack(fill="both", expand=True, padx=24, pady=(0, 20))
291

292
        tk.Label(frame, text="Журнал:", bg=BG, fg=TEXT_DIM, font=FONT_MAIN).pack(anchor="w")
293

294
        self.log = scrolledtext.ScrolledText(
295
            frame, bg="#0a0a0d", fg="#58e87a", font=FONT_MONO,
296
            relief="flat", insertbackground="#58e87a"
297
        )
298
        self.log.pack(fill="both", expand=True, pady=(6, 0))
299

300
    # ---------- логика ----------
301

302
    def log_print(self, text):
303
        self.log.insert("end", text + "\n")
304
        self.log.see("end")
305

306
    def on_fetch_subscription(self):
307
        link = self.link_entry.get().strip()
308
        if not link:
309
            messagebox.showerror(APP_NAME, "Вставь ссылку перед обновлением списка")
310
            return
311

312
        if link.startswith("vless://") or link.startswith("ss://"):
313
            # это одиночная ссылка, а не подписка - просто кладём как единственный пункт
314
            self.servers = [(link_label(link), link)]
315
            self._refresh_server_list()
316
            return
317

318
        self.fetch_btn.config(state="disabled", text="Загрузка...")
319
        self.log_print(f"[i] Скачиваю подписку: {link}")
320

321
        def worker():
322
            try:
323
                links = fetch_subscription(link)
324
                self.servers = [(link_label(l), l) for l in links]
325
                self.root.after(0, self._on_fetch_done, None)
326
            except Exception as e:
327
                self.root.after(0, self._on_fetch_done, e)
328

329
        threading.Thread(target=worker, daemon=True).start()
330

331
    def _on_fetch_done(self, error):
332
        self.fetch_btn.config(state="normal", text="Обновить список")
333
        if error:
334
            self.log_print(f"[!] Ошибка загрузки подписки: {error}")
335
            messagebox.showerror(APP_NAME, f"Не удалось загрузить подписку:\n{error}")
336
            return
337
        self.log_print(f"[+] Найдено серверов: {len(self.servers)}")
338
        self._refresh_server_list()
339

340
    def _refresh_server_list(self):
341
        self.server_list.delete(0, "end")
342
        for label, _ in self.servers:
343
            self.server_list.insert("end", "  " + label)
344
        if self.servers:
345
            self.server_list.selection_set(0)
346

347
    def _selected_link(self):
348
        sel = self.server_list.curselection()
349
        if sel:
350
            return self.servers[sel[0]][1]
351
        # fallback - если список пуст, пробуем взять прямо из поля ввода
352
        link = self.link_entry.get().strip()
353
        if link.startswith(("vless://", "ss://")):
354
            return link
355
        return None
356

357
    def connect(self):
358
        link = self._selected_link()
359
        if not link:
360
            messagebox.showerror(APP_NAME, "Выбери сервер в списке (или вставь ссылку и нажми «Обновить список»)")
361
            return
362

363
        try:
364
            config = build_config(link)
365
        except Exception as e:
366
            messagebox.showerror("Ошибка разбора ссылки", str(e))
367
            return
368

369
        config_path = resource_path("xray_config.json")
370
        with open(config_path, "w", encoding="utf-8") as f:
371
            json.dump(config, f, ensure_ascii=False, indent=2)
372

373
        xray_path = resource_path("xray.exe")
374
        if not os.path.exists(xray_path):
375
            messagebox.showerror(
376
                APP_NAME,
377
                f"Файл xray.exe не найден рядом с программой:\n{xray_path}"
378
            )
379
            return
380

381
        try:
382
            self.process = subprocess.Popen(
383
                [xray_path, "run", "-c", config_path],
384
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
385
                creationflags=subprocess.CREATE_NO_WINDOW,
386
                universal_newlines=True
387
            )
388
        except Exception as e:
389
            messagebox.showerror("Не удалось запустить xray.exe", str(e))
390
            return
391

392
        self.status_label.config(text="Подключено", fg=GREEN)
393
        self.status_dot.config(fg=GREEN)
394
        self.connect_btn.config(state="disabled")
395
        self.disconnect_btn.config(state="normal")
396
        self.log_print(f"[+] Подключено, локальный SOCKS5: 127.0.0.1:{LOCAL_SOCKS_PORT}")
397

398
        if self.proxy_var.get():
399
            set_system_proxy(True)
400
            self.log_print("[+] Системный прокси Windows включён")
401

402
        self.root.after(200, self.poll_output)
403

404
    def poll_output(self):
405
        if self.process and self.process.poll() is None:
406
            self.root.after(500, self.poll_output)
407
        elif self.process:
408
            self.log_print("[!] Соединение завершилось")
409
            self.status_label.config(text="Отключено", fg=TEXT_DIM)
410
            self.status_dot.config(fg=RED)
411
            self.connect_btn.config(state="normal")
412
            self.disconnect_btn.config(state="disabled")
413

414
    def disconnect(self):
415
        if self.process:
416
            self.process.terminate()
417
            self.process = None
418
        set_system_proxy(False)
419
        self.status_label.config(text="Отключено", fg=TEXT_DIM)
420
        self.status_dot.config(fg=RED)
421
        self.connect_btn.config(state="normal")
422
        self.disconnect_btn.config(state="disabled")
423
        self.log_print("[-] Отключено, системный прокси выключен")
424

425
    def on_close(self):
426
        self.disconnect()
427
        self.root.destroy()
428

429

430
if __name__ == "__main__":
431
    root = tk.Tk()
432
    app = QedopaApp(root)
433
    root.mainloop()
434
