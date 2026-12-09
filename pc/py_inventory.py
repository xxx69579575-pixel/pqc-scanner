#!/usr/bin/env python3
"""
py_inventory.py：這台電腦的 Python 用途盤點（步驟 2，只讀取，不修改任何設定）

盤點內容：
  1. Python 直譯器：Windows（py 啟動器、uv、PATH）與 WSL 的 python3；版本、內建 OpenSSL、
     OpenSSL 支援期限，並**實測**連 Cloudflare 公開檢測網址時伺服器回報的金鑰交換（kex 欄位）
  2. 虛擬環境：pyvenv.cfg 指向哪個 Python
  3. 排程工作：用哪個 Python、狀態、上次／下次執行、腳本所在專案、用到的連網套件與外部網域、敏感度、優先順序
     Cloudflare 的測試獨立列為直譯器能力。正式端點只有匯入對應證據才會顯示實測結果。
  4. 執行中的 Python 程序：依直譯器統計，只取腳本檔名（不取命令列參數）

隱私：網址只記網域（不記路徑、查詢字串，避免通知網址內的權杖）；IP 一律遮蔽；不讀設定值、環境變數。
用法：python -I -X utf8 pc/py_inventory.py [--venv-root D:/ --venv-root C:/Users/你]
輸出：evidence/pc-python-<時間>/（01_interpreters.json、02_tasks.json、03_report.md、SHA256SUMS）
"""
import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
HOME = str(Path.home())
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"
IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
# OpenSSL 支援期限（官方公告）
OPENSSL_EOL = {"1.1.1": "2023-09-11", "3.0": "2026-09-07", "3.1": "2025-03-14", "3.2": "2025-11-23",
               "3.3": "2026-04-09", "3.4": "2026-10-22", "3.5": "2030-04-08", "3.6": "2026-11-01"}
HIGH = {"shioaji", "fubon_neo", "esun_trade", "ccxt", "hyperliquid", "eth_account", "ib_insync", "ib_async", "ibapi",
        "MetaTrader5", "alpaca"}
MID = {"telegram", "discord", "linebot", "slack_sdk", "smtplib", "openai", "anthropic", "typesafe", "typesafe_sdk",
       "google", "googleapiclient", "gspread", "boto3", "supabase", "firebase_admin", "paramiko", "pymongo", "redis",
       "psycopg2", "selenium", "playwright"}
NET = HIGH | MID | {"requests", "httpx", "aiohttp", "urllib", "urllib3", "http", "websocket", "websockets", "socket",
                    "ssl", "yfinance", "FinMind", "feedparser", "twstock", "fugle_marketdata", "polygon", "databento",
                    "duckdb", "pyarrow"}
# 網址本身或請求內帶權杖／金鑰的服務（通知、AI、需要 API token 的資料服務）
TOKEN_DOMAINS = {"api.telegram.org", "discord.com", "discordapp.com", "hooks.slack.com", "slack.com",
                 "notify-api.line.me", "api.line.me", "api.openai.com", "api.anthropic.com", "api.finmindtrade.com",
                 "generativelanguage.googleapis.com", "api.github.com"}
DOM = re.compile(r"(?:https?|wss?)://([A-Za-z0-9.-]+\.[A-Za-z]{2,}|localhost|127\.0\.0\.1)")
PYFILE = re.compile(r"([A-Za-z]:[\\/][^\"'|<>*?\r\n]*?\.pyw?)(?![\w])", re.I)
IMP = re.compile(r"^\s*(?:from\s+(\.*[\w.]*)\s+import|import\s+([\w., ]+))", re.M)

PROBE = r'''
import json, platform, ssl, sys, urllib.request
r = {"version": platform.python_version(), "openssl": ssl.OPENSSL_VERSION,
     "set_groups": hasattr(ssl.SSLContext, "set_groups"), "kex": None, "tls": None, "error": None}
try:
    t = urllib.request.urlopen("%s", timeout=20).read().decode()
    for line in t.splitlines():
        if line.startswith("kex="): r["kex"] = line[4:]
        if line.startswith("tls="): r["tls"] = line[4:]
except Exception as e:
    r["error"] = type(e).__name__
print(json.dumps(r))
''' % TRACE


def short(p):
    return IPV4.sub("x.x.x.x", str(p).replace(HOME, "~"))


def run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, b"", str(e).encode()


def eol_of(openssl):
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", openssl or "")
    if not m:
        return None
    key = "1.1.1" if m.group(1) == "1" else f"{m.group(1)}.{m.group(2)}"
    return OPENSSL_EOL.get(key)


# ---------------- 1. 直譯器 ----------------
def find_interpreters():
    found = {}
    rc, out, _ = run(["py", "--list-paths"])
    for line in out.decode("utf-8", "replace").splitlines():
        m = re.search(r"([A-Za-z]:\\.+?python[w]?\.exe)\s*$", line.strip())
        if m:
            found.setdefault(os.path.normcase(m.group(1)), ("py 啟動器", m.group(1)))
    uv = shutil.which("uv")
    if uv:
        rc, out, _ = run([uv, "python", "list", "--only-installed", "--output-format", "json"])
        try:
            for it in json.loads(out.decode("utf-8", "replace") or "[]"):
                p = it.get("path")
                if p and p.lower().endswith(".exe"):
                    found.setdefault(os.path.normcase(p), ("uv", p))
        except json.JSONDecodeError:
            pass
    rc, out, _ = run(["where", "python"])
    for line in out.decode("mbcs", "replace").splitlines():
        line = line.strip()
        if line.lower().endswith("python.exe") and "windowsapps" not in line.lower():
            found.setdefault(os.path.normcase(line), ("PATH", line))
    return list(found.values())


def kind_of(path):
    p = path.lower()
    if "windowsapps" in p:
        return "Windows 應用程式別名（實際執行的版本見右欄）"
    if "\\uv\\python\\" in p:
        return "uv 安裝"
    if "\\.local\\bin\\" in p:
        return "uv 捷徑"
    if "programs\\python\\python3" in p:
        return "官網安裝"
    if "\\.runtime\\" in p:
        return "專案自帶執行環境"
    if (Path(path).parent.parent / "pyvenv.cfg").exists():
        return "虛擬環境"
    return "其他"


def probe(exe):
    rc, out, err = run([exe, "-I", "-c", PROBE], timeout=60)
    try:
        return json.loads(out.decode("utf-8", "replace").strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        return {"error": "無法執行"}


def running_exes():
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='python.exe' or Name='pythonw.exe'\" | "
          "Select-Object -ExpandProperty ExecutablePath | Sort-Object -Unique")
    rc, out, _ = run(["powershell", "-NoProfile", "-Command", ps], timeout=60)
    return [x.strip() for x in out.decode("mbcs", "replace").splitlines() if x.strip()]


def interpreters():
    rows = []
    cands = find_interpreters()
    known = {os.path.normcase(e) for _, e in cands}
    for exe in running_exes():
        # pythonw.exe 與同資料夾的 python.exe 是同一套，改測 python.exe（才有標準輸出）
        p = Path(exe)
        test = str(p.with_name("python.exe")) if p.name.lower() == "pythonw.exe" and p.with_name("python.exe").exists() else exe
        if os.path.normcase(test) not in known:
            known.add(os.path.normcase(test))
            cands.append(("執行中程序", test))
    for src, exe in cands:
        r = probe(exe)
        r.update({"source": f"{kind_of(exe)}（由 {src} 找到）", "path": short(exe), "exe": exe,
                  "openssl_eol": eol_of(r.get("openssl"))})
        rows.append(r)
    if shutil.which("wsl.exe"):
        rc, out, _ = run(["wsl.exe", "-e", "python3", "-I", "-c", PROBE], timeout=90)
        try:
            r = json.loads(out.decode("utf-8", "replace").strip().splitlines()[-1])
            r.update({"source": "WSL", "path": "WSL:/usr/bin/python3", "exe": None, "openssl_eol": eol_of(r.get("openssl"))})
            rows.append(r)
        except (json.JSONDecodeError, IndexError):
            pass
    return rows


# ---------------- 2. 虛擬環境 ----------------
def base_python(home_line):
    h = home_line.lower()
    m = re.search(r"cpython-([\d.]+)", h)
    if "\\uv\\python\\" in h or "/uv/python/" in h:
        return f"uv {m.group(1) if m else '?'}"
    m2 = re.search(r"python3(\d+)", h)
    if "programs\\python" in h and m2:
        return f"官網 3.{m2.group(1)}"
    return "其他"


def venvs(roots):
    rows = []
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            try:
                depth = len(Path(dirpath).relative_to(root).parts)
            except ValueError:
                depth = 0
            dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", "Lib", "site-packages",
                                                             "__pycache__", "work", "AppData", "$RECYCLE.BIN",
                                                             "System Volume Information")]
            if depth >= 5:
                dirnames[:] = []
            if "pyvenv.cfg" in filenames:
                cfg = (Path(dirpath) / "pyvenv.cfg").read_text(encoding="utf-8", errors="replace")
                home = re.search(r"^home\s*=\s*(.+)$", cfg, re.M)
                ver = re.search(r"^version(?:_info)?\s*=\s*([\d.]+)", cfg, re.M)
                rows.append({"project": short(Path(dirpath).parent), "base": base_python(home.group(1)) if home else "?",
                             "version": ver.group(1) if ver else "?"})
                dirnames[:] = []
    return rows


# ---------------- 3. 排程工作 ----------------
def classify_exe(exe):
    e = exe.lower()
    if "\\uv\\python\\" in e:
        m = re.search(r"cpython-([\d.]+)", e)
        return f"uv {m.group(1) if m else '?'}"
    p = Path(exe)
    for parent in (p.parent, p.parent.parent):
        cfg = parent / "pyvenv.cfg"
        if cfg.exists():
            t = cfg.read_text(encoding="utf-8", errors="replace")
            home = re.search(r"^home\s*=\s*(.+)$", t, re.M)
            return "venv→" + (base_python(home.group(1)) if home else "?")
    m = re.search(r"python3(\d+)", e)
    if m and "programs\\python" in e:
        return f"官網 3.{m.group(1)}"
    if m and "\\.runtime\\" in e:
        return f"專案自帶 3.{m.group(1)}（{short(Path(exe).parents[2])}）"
    if e in ("py.exe", "pyw.exe"):
        rc, out, _ = run(["py", "-c", "import sys; print(sys.executable)"])
        real = out.decode("utf-8", "replace").strip()
        return (classify_exe(real) + "（經 py 啟動器）") if real.lower().endswith(".exe") else "py 啟動器（無法解析）"
    if e in ("pythonw.exe", "python.exe"):
        real = shutil.which(exe)
        return (classify_exe(real) + "（經 PATH）") if real and os.path.isabs(real) and real.lower() != e else "PATH 上的 python（無法解析）"
    return "其他：" + Path(exe).name


def resolve(mod, bases):
    parts = [p for p in mod.strip(".").split(".") if p]
    if not parts:
        return []
    for b in bases:
        for cand in (b.joinpath(*parts).with_suffix(".py"), b.joinpath(*parts) / "__init__.py", b / f"{parts[0]}.py"):
            if cand.is_file():
                return [cand]
    return []


INDIRECT = re.compile(r"\bsubprocess\b|\bos\.system\(|\bPopen\(|\bos\.startfile\(|\brunpy\b|\bimportlib\b")


def scan(path, depth, seen, libs, doms, roots):
    if depth > 3 or path in seen or not path.is_file():
        return
    seen.add(path)
    t = path.read_text(encoding="utf-8", errors="replace")
    doms.update(d.lower() for d in DOM.findall(t))
    if INDIRECT.search(t):
        libs.add("(間接執行)")
    for a, b in IMP.findall(t):
        names = [a] if a else [x.strip().split(" ")[0] for x in b.split(",")]
        for n in names:
            top = n.lstrip(".").split(".")[0]
            if top in NET:
                libs.add(top)
            for f in resolve(n, [path.parent, *roots]):
                scan(f, depth + 1, seen, libs, doms, roots)


def script_of(cmd, start):
    toks = [a or b for a, b in re.findall(r'"([^"]+)"|(\S+)', cmd)]
    for i, t in enumerate(toks):
        if t.lower().endswith((".py", ".pyw")):
            p = Path(t)
            return p if p.is_absolute() else Path(start or ".") / p
        if t == "-m" and i + 1 < len(toks):
            r = resolve(toks[i + 1], [Path(start or ".")])
            return r[0] if r else Path(start or ".").joinpath(*toks[i + 1].split(".")) / "__main__.py"
    return None


def sensitivity(libs, doms):
    indirect = "(間接執行)" in libs
    libs = libs - {"(間接執行)"}
    if libs & HIGH:
        return "高", "交易／帳戶／金鑰：" + ",".join(sorted(libs & HIGH))
    tok = {d for d in doms if d in TOKEN_DOMAINS}
    if libs & MID or tok:
        return "中", "權杖或個資：" + ",".join(sorted((libs & MID) | tok))
    ext = {d for d in doms if d not in ("localhost", "127.0.0.1")}
    if libs or ext:
        return "低", "公開資料或一般 API"
    if indirect:
        return "未知", "本身未發現連網，但會啟動其他程式（可能間接連網）"
    return "無連網", "未發現連網套件或網址"


TASKS_PS = r'''
$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8
Get-ScheduledTask | ForEach-Object {
  $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
  foreach ($a in $_.Actions) {
    if ($a.Execute) {
      [pscustomobject]@{ name = $_.TaskName; path = $_.TaskPath; state = [string]$_.State;
        exe = [string]$a.Execute; args = [string]$a.Arguments; wd = [string]$a.WorkingDirectory;
        last = if ($i) { $i.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' };
        next = if ($i -and $i.NextRunTime) { $i.NextRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' };
        result = if ($i) { '0x{0:X}' -f $i.LastTaskResult } else { '' } }
    }
  }
} | ConvertTo-Json -Depth 3 -Compress
'''


def tasks():
    """用 Get-ScheduledTask 讀每個排程的執行檔、參數、工作目錄（參數只在程式內使用，不輸出）。"""
    rc, out, _ = run(["powershell", "-NoProfile", "-Command", TASKS_PS], timeout=300)
    try:
        items = json.loads(out.decode("utf-8", "replace") or "[]")
    except json.JSONDecodeError:
        return []
    if isinstance(items, dict):
        items = [items]
    result, done = [], set()
    for it in items:
        cmd = f'"{it["exe"]}" {it["args"]}'
        key = it["path"] + it["name"]
        if key in done or not re.search(r"python|pythonw|\bpyw?\.exe|\.pyw?\b", cmd, re.I):
            continue
        done.add(key)
        exes = re.findall(r'([A-Za-z]:\\[^"]*?python[w]?\.exe|\bpython[w]?\.exe|\bpy[w]?\.exe)', cmd, re.I)
        exe = exes[0] if exes else ""
        start = it["wd"] or ""
        files = PYFILE.findall(it["args"])
        sp = Path(files[0]) if files else script_of(it["args"], start)
        libs, doms = set(), set()
        found = bool(sp and sp.is_file())
        if found:
            scan(sp, 0, set(), libs, doms, ([Path(start)] if start else []) + [sp.parent])
        level, why = sensitivity(libs, doms)
        interp = classify_exe(exe) if exe else "（命令列看不出直譯器）"
        result.append({
            "_exe_key": real_exe(exe),
            "task": it["name"], "task_path": it["path"],
            "state": {"Ready": "已啟用", "Running": "執行中", "Disabled": "已停用"}.get(it["state"], it["state"]),
            "last_run": it["last"], "next_run": it["next"], "last_result": it["result"],
            "launch": "內嵌程式碼（-c）" if re.search(r"(^|\s)-c\s", it["args"]) else
                      ("經 wscript／cmd 間接啟動" if re.search(r"wscript|cscript|cmd\.exe", it["exe"], re.I) else "直接執行"),
            "interpreter": interp, "project": short("\\".join(sp.parts[:4])) if sp else "?",
            "script": sp.name if sp else "?", "script_found": found,
            "libs": sorted(libs), "domains": sorted(IPV4.sub("x.x.x.x", d) for d in doms if d not in ("localhost", "127.0.0.1")),
            "local_conn": any(d in ("localhost", "127.0.0.1") for d in doms),
            "sensitivity": level, "sensitivity_reason": why})
    return result


def real_exe(exe):
    """把命令列上的直譯器換成實際的 python.exe 路徑（bare 名稱經 PATH／py 啟動器解析；pythonw 換成同資料夾的 python）。"""
    if not exe:
        return None
    e = exe
    if Path(e).name.lower() in ("py.exe", "pyw.exe") and not os.path.isabs(e):
        rc, out, _ = run(["py", "-c", "import sys; print(sys.executable)"])
        e = out.decode("utf-8", "replace").strip() or e
    elif not os.path.isabs(e):
        e = shutil.which(e) or e
    p = Path(e)
    if p.name.lower() == "pythonw.exe" and p.with_name("python.exe").exists():
        p = p.with_name("python.exe")
    return os.path.normcase(str(p))


def lock_of(label, interp_rows):
    """依直譯器分類找出實測的 kex：官網 3.x → 對應版本的官網直譯器；uv x.y → 對應 uv 直譯器。"""
    m = re.search(r"(官網|uv) (3\.\d+)", label)
    if not m:
        return None
    kind, ver = m.groups()
    for r in interp_rows:
        if (r.get("version") or "").startswith(ver + ".") and (
                (kind == "官網" and "programs\\python" in (r.get("path") or "").lower()) or
                (kind == "uv" and "\\uv\\python\\" in (r.get("path") or "").lower())):
            return r.get("kex")
    return None


def priority(t):
    if t["state"] == "已停用":
        return "停用"
    if not t["script_found"]:
        return "?"
    return {"高": "P1", "中": "P2", "低": "P3", "無連網": "—", "未知": "?"}.get(t["sensitivity"], "?")


def load_endpoint_evidence(path):
    """選填的實測紀錄：以排程路徑、名稱、端點識別，保留每種證據來源最近一次觀測。"""
    if path is None:
        return {}
    rows = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(rows, list):
        raise ValueError("端點證據須為 JSON 陣列")
    evidence = defaultdict(dict)
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("每筆端點證據須為 JSON 物件")
        fields = ("task_path", "task", "endpoint", "scope", "observed_at", "kex", "evidence")
        if any(not isinstance(row.get(field), str) or not row[field].strip() for field in fields):
            raise ValueError("端點證據缺少必要欄位：" + ", ".join(fields))
        if row["scope"] not in {"production", "probe"}:
            raise ValueError("scope 須為 production 或 probe")
        observed_at = dt.datetime.fromisoformat(row["observed_at"])
        if observed_at.utcoffset() is None:
            raise ValueError("observed_at 須包含時區")
        endpoint = row["endpoint"].lower()
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+", endpoint) or IPV4.fullmatch(endpoint):
            raise ValueError("endpoint 須為對外網域")
        key = (row["task_path"].casefold(), row["task"].casefold(), endpoint)
        signature = row.get("signature")
        if signature is not None and not isinstance(signature, str):
            raise ValueError("signature 須為字串或 null")
        prior = evidence[key].get(row["scope"])
        if prior is None or observed_at >= dt.datetime.fromisoformat(prior["observed_at"]):
            evidence[key][row["scope"]] = {field: row[field] for field in ("scope", "observed_at", "kex", "evidence")}
            evidence[key][row["scope"]]["signature"] = signature
    return evidence


def endpoint_records(task, evidence):
    task_key = (task["task_path"].casefold(), task["task"].casefold())
    discovered = {host.lower() for host in task["domains"]}
    hosts = discovered | {host for path, name, host in evidence if (path, name) == task_key}
    return [{"endpoint": host, "discovery": "static" if host in discovered else "evidence",
             "observations": list(evidence.get((*task_key, host), {}).values())} for host in sorted(hosts)]


def md_cell(value):
    return " ".join(str(value or "—").splitlines()).replace("|", "\\|")


# ---------------- 4. 執行中的程序 ----------------
def processes(kex_by_exe):
    ps = ("Get-CimInstance Win32_Process -Filter \"Name='python.exe' or Name='pythonw.exe'\" | "
          "ForEach-Object { $s = ([regex]::Matches([string]$_.CommandLine, '[\\w.-]+\\.pyw?\\b') | Select-Object -First 1).Value; "
          "'{0}|{1}' -f $_.ExecutablePath, $s }")
    rc, out, _ = run(["powershell", "-NoProfile", "-Command", ps], timeout=60)
    cnt = Counter()
    scripts = defaultdict(Counter)
    for line in out.decode("mbcs", "replace").splitlines():
        if "|" not in line:
            continue
        exe, s = line.strip().split("|", 1)
        key = real_exe(exe) if exe else None
        cnt[key] += 1
        scripts[key][s or "（無 .py）"] += 1
    return [{"interpreter": classify_exe(k) if k else "?", "path": short(k) if k else "?", "kex": kex_by_exe.get(k),
             "count": v, "scripts": dict(scripts[k])} for k, v in cnt.most_common()]


# ---------------- 報告 ----------------
def report(data):
    I, T, V, P = data["interpreters"], data["tasks"], data["venvs"], data["processes"]
    L = ["# 這台電腦的 Python 用途盤點（步驟 2）", "",
         f"- 時間：{data['time']}",
         "- 方法：只讀取；每個直譯器實際連 Cloudflare 公開檢測網址，記錄伺服器回報的金鑰交換；排程腳本只做靜態分析（套件名稱、網址網域）",
         "- 隱私：網址只記網域；IP 遮蔽；不記命令列參數、設定值、環境變數", "",
         "## 1. Python 直譯器（實測）", "",
         "| 來源 | 位置 | 版本 | 內建 OpenSSL | OpenSSL 支援到 | 實測金鑰交換 | set_groups |", "|---|---|---|---|---|---|---|"]
    today = dt.date.today().isoformat()
    for r in I:
        eol = r.get("openssl_eol") or "?"
        eol_txt = f"**{eol}（已過期）**" if eol != "?" and eol < today else eol
        L.append(f"| {r['source']} | {r['path']} | {r.get('version', '?')} | {r.get('openssl', '?')} | {eol_txt} | "
                 f"{r.get('kex') or r.get('error') or '?'} | {'有' if r.get('set_groups') else '無'} |")
    active = [t for t in T if t["state"] != "已停用"]
    by = Counter(t["interpreter"] for t in active)
    pri = Counter(t["priority"] for t in active)
    L += ["", "## 2. 排程工作（用 Python 的）", "",
          f"- 共 {len(T)} 個，其中未停用 {len(active)}、已停用 {len(T) - len(active)}。未停用依直譯器：" + "、".join(f"{k} {v}" for k, v in by.most_common()),
          "- 未停用依查驗優先順序：" + "、".join(f"{k} {pri[k]}" for k in ("P1", "P2", "P3", "—", "?") if pri[k]),
          "- 未停用依敏感度：" + "、".join(f"{k} {v}" for k, v in Counter(t['sensitivity'] for t in active).most_common()),
          f"- 未停用且找不到腳本：{sum(1 for t in active if not t['script_found'])} 個",
          "", "| 優先 | 工作 | 狀態 | 啟動方式 | 直譯器 | Cloudflare 測試站群組 | 敏感度（原因） | 連網套件 | 外部網域 | 腳本 | 專案 |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    order = {"P1": 0, "P2": 1, "P3": 2, "—": 3, "?": 4, "停用": 5}
    for t in sorted(T, key=lambda x: (order.get(x["priority"], 9), x["project"], x["task"])):
        doms = ",".join(t["domains"][:5]) + (f"…共{len(t['domains'])}" if len(t["domains"]) > 5 else "")
        probe = t["interpreter_probe"]
        test_group = probe["kex"] or "?"
        if probe["basis"] == "interpreter_family":
            test_group += "（同類直譯器）"
        L.append(f"| {t['priority']} | {t['task']} | {t['state']} | {t['launch']} | {t['interpreter']} | {test_group} | "
                 f"{t['sensitivity']}（{t['sensitivity_reason']}） | {','.join(t['libs']) or '-'} | {doms or '-'} | "
                 f"{t['script'] if t['script_found'] else '（找不到）'} | {t['project']} |")
    L += ["", "### 排程端點證據", "",
          "| 工作 | 端點 | 證據範圍 | 金鑰交換 | 身分簽章 | 觀測時間 | 證據 |", "|---|---|---|---|---|---|---|"]
    for t in sorted(active, key=lambda x: (x["task_path"], x["task"])):
        task_name = t["task_path"] + t["task"]
        for endpoint in t["endpoints"]:
            observations = endpoint["observations"]
            if not observations:
                L.append(f"| {md_cell(task_name)} | {endpoint['endpoint']} | 待驗證 | — | — | — | — |")
            for row in observations:
                scope = {"production": "正式執行", "probe": "端點探測"}[row["scope"]]
                cells = (task_name, endpoint["endpoint"], scope, row["kex"], row["signature"], row["observed_at"], row["evidence"])
                L.append("| " + " | ".join(map(md_cell, cells)) + " |")
    L += ["", "## 3. 虛擬環境", "", f"- 共 {len(V)} 個；依底層：" +
          "、".join(f"{k} {v}" for k, v in Counter(v['base'] for v in V).most_common()), "",
          "| 專案 | 底層 Python | 版本 |", "|---|---|---|"]
    L += [f"| {v['project']} | {v['base']} | {v['version']} |" for v in V]
    L += ["", "## 4. 執行中的 Python 程序", "", "| 直譯器 | 位置 | 實測鎖 | 程序數 | 腳本（檔名：數量） |", "|---|---|---|---|---|"]
    L += [f"| {p['interpreter']} | {p['path']} | {p['kex'] or '?'} | {p['count']} | " +
          "、".join(f"{k}：{v}" for k, v in p["scripts"].items()) + " |" for p in P]
    L += ["", "## 5. 優先順序規則", "",
          "- 排程優先順序依用途。P1 為交易／帳戶／金鑰，P2 為權杖或個資，P3 為公開資料；已停用另計。",
          "- 端點紀錄保留正式執行與探測的各自證據。靜態盤點可能漏掉端點，所以個別端點通過後仍保留原查驗優先順序。",
          "", "## 6. 限制", "",
          "- 連網套件與網域是靜態分析（往下追 3 層本機 import），動態組出的網址抓不到",
          "- Cloudflare 測試站群組僅表示直譯器的探測結果。正式連線見端點證據；無端點欄位可能是靜態分析未發現。",
          "- 自帶加密元件的套件（例如 Shioaji 的 Solace 連線）不受 Python 的 OpenSSL 影響，換 Python 也不會變 PQC",
          "- 排程用 wscript／bat 間接啟動時，直譯器由命令列判讀；看不出來的標「命令列看不出直譯器」"]
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description="這台電腦的 Python 用途盤點（只讀取）")
    ap.add_argument("--venv-root", action="append", default=[], help="尋找虛擬環境的起點，可重複")
    ap.add_argument("--endpoint-evidence", type=Path,
                    help="匯入端點證據 JSON：task_path、task、endpoint、scope（production/probe）、observed_at（含時區）、kex、evidence，signature 選填")
    a = ap.parse_args()
    try:
        evidence = load_endpoint_evidence(a.endpoint_evidence)
    except (OSError, ValueError) as exc:
        ap.error(str(exc))
    run_id = "pc-python-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    ev = LAB / "evidence" / run_id
    ev.mkdir(parents=True, exist_ok=True)
    I = interpreters()
    kex_by_exe = {os.path.normcase(r["exe"]): r.get("kex") for r in I if r.get("exe")}
    T = tasks()
    for t in T:
        key = t.pop("_exe_key")
        if key and key not in kex_by_exe and os.path.isfile(key):      # 排程用到但還沒測過的直譯器：補測
            r = probe(key)
            r.update({"source": f"{kind_of(key)}（由 排程 找到）", "path": short(key), "exe": key,
                      "openssl_eol": eol_of(r.get("openssl"))})
            I.append(r)
            kex_by_exe[key] = r.get("kex")
        kex = kex_by_exe[key] if key in kex_by_exe else lock_of(t["interpreter"], I)
        basis = "resolved_executable" if key in kex_by_exe else "interpreter_family" if kex else "unknown"
        t["interpreter_probe"] = {"endpoint": urlsplit(TRACE).hostname, "kex": kex, "basis": basis}
        t["endpoints"] = endpoint_records(t, evidence)
        t["priority"] = priority(t)
    data = {"time": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "interpreters": [{k: v for k, v in r.items() if k != "exe"} for r in I],
            "tasks": T, "venvs": venvs([Path(r) for r in a.venv_root]), "processes": processes(kex_by_exe)}
    (ev / "01_interpreters.json").write_text(json.dumps(data["interpreters"], ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    (ev / "02_tasks.json").write_text(json.dumps({k: data[k] for k in ("tasks", "venvs", "processes")}, ensure_ascii=False, indent=2),
                                      encoding="utf-8", newline="\n")
    (ev / "03_report.md").write_text(report(data), encoding="utf-8", newline="\n")
    sums = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}" for f in sorted(ev.iterdir()) if f.is_file() and f.name != "SHA256SUMS"]
    (ev / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    pri = Counter(t["priority"] for t in T)
    print(f"Python 盤點完成：evidence/{run_id}　直譯器 {len(I)}、排程 {len(T)}（" +
          "、".join(f"{k} {pri[k]}" for k in ("P1", "P2", "P3", "—", "?", "停用") if pri[k]) + f"）、虛擬環境 {len(data['venvs'])}")


if __name__ == "__main__":
    main()
