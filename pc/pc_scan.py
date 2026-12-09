#!/usr/bin/env python3
"""
pc_scan.py：這台電腦的 PQC 準備度盤點（只讀取，不修改任何設定）

盤點範圍：
  A. 會連網的軟體：版本，並實測對外連線用哪種金鑰交換
  B. 金鑰與個人憑證：~/.ssh 的 SSH 金鑰（含 PuTTY .ppk）、WSL 各發行版 ~/.ssh 的 SSH 金鑰、
     Git 簽章用的 GPG 金鑰、Windows 使用者個人憑證
     （只記演算法、長度、到期日、是否有密碼保護；不讀內容、不記名稱或註解）
  C. 相關設定：Git 連線元件、SSH 預設金鑰交換、VS Code 使用的 ssh、Chrome／Edge 是否被政策關閉 PQC；
     Windows 版本（登錄檔，不讀電腦名稱）與 Schannel 目前啟用的金鑰交換群組，判斷能不能開 ML-KEM
  D. 程式專案：呼叫 tools/cbom_scan.py 掃描（--project，可重複）
  E. BitLocker：讀入使用者在「系統管理員」視窗產生的 manage-bde -status 輸出（--bitlocker-file）

實測連線對象是 Cloudflare 公開檢測網址，只擷取 kex（金鑰交換）與 tls（協定版本）兩個欄位，
不記錄回應中的 IP 等其他資訊。

執行方式：在 Git Bash 執行 bash pc/run_pc_check.sh（需要 Git Bash 的 PATH 才找得到 openssl、ssh）。
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LAB = HERE.parent
TRACE_HOST = "www.cloudflare.com"
TRACE_URL = f"https://{TRACE_HOST}/cdn-cgi/trace"
PRIORITY_ORDER = ["P0", "P1", "P2", "P3", "OK"]
PRIORITY_TEXT = {
    "P0": "立即處理：已不安全，或基本管理問題",
    "P1": "優先處理：傳送長期敏感資料的連線尚未使用 PQC（HNDL）",
    "P2": "規劃處理：量子脆弱的連線元件、金鑰與憑證",
    "P3": "例行處理：已有部分保護，或量子強度減半",
    "OK": "已抗量子",
}
GPG_ALGO = {"1": "RSA", "16": "ElGamal", "17": "DSA", "18": "ECDH", "19": "ECDSA", "22": "EdDSA"}


def run(cmd, timeout=40, stdin=b"", env=None):
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, env=env)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def kex_fields(text):
    d = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith(("kex=", "tls=")):
            k, v = line.split("=", 1)
            d[k] = v
    return d


def first_line(s):
    return s.strip().splitlines()[0].strip() if s and s.strip() else ""


def git_cfg(name):
    rc, out = run(["git", "config", "--get", name])
    return out.strip() if rc == 0 else ""


# ---------------- A. 會連網的軟體 ----------------
# 找 java.exe 的位置與深度
JAVA_ROOTS = [(os.environ.get("ProgramFiles", r"C:\Program Files"), 6), (os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), 6),
              (os.environ.get("LOCALAPPDATA", ""), 6), (os.environ.get("APPDATA", ""), 5), (str(Path.home()), 4),
              (r"C:\Jts", 6), (os.environ.get("ProgramData", r"C:\ProgramData"), 5), ("D:\\", 5)]
JAVA_SKIP = {"$Recycle.Bin", "node_modules", "hf_cache", "models", ".git", "WindowsApps", "__pycache__"}


def java_runtimes(java_file):
    """找出這台電腦上的 java.exe（PATH、常見安裝位置、應用程式自帶、正在執行），
    用 javac --release 17 把 Trace.java 編譯一次，再讓每個 java 各自連 Cloudflare 檢測網址，只取 kex。"""
    found = {}
    for root, depth in JAVA_ROOTS:
        if not root or not os.path.isdir(root):
            continue
        base = len(Path(root).parts)
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: None):
            if len(Path(dirpath).parts) - base >= depth:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in JAVA_SKIP]
            if any(f.lower() == "java.exe" for f in filenames):
                p = Path(dirpath) / "java.exe"
                found.setdefault(os.path.normcase(str(p)), p)
    path_java = shutil.which("java")
    if path_java:
        found.setdefault(os.path.normcase(str(Path(path_java))), Path(path_java))
    running = set()
    _, out = run(["powershell", "-NoProfile", "-Command",
                  "Get-CimInstance Win32_Process -Filter \"Name='java.exe' or Name='javaw.exe'\" | "
                  "ForEach-Object { $_.ExecutablePath }"])
    for line in out.splitlines():
        line = line.strip()
        if line.lower().endswith(("java.exe", "javaw.exe")):
            p = Path(line).with_name("java.exe")
            running.add(os.path.normcase(str(p)))
            found.setdefault(os.path.normcase(str(p)), p)
    # 編譯一次 Trace.java（輸出到暫存資料夾）
    import tempfile
    classes = Path(tempfile.mkdtemp(prefix="pqc_trace_"))
    javac = shutil.which("javac") or next((str(p.with_name("javac.exe")) for p in found.values()
                                           if p.with_name("javac.exe").exists()), None)
    compiled = bool(javac and java_file.exists() and
                    run([javac, "--release", "17", "-d", str(classes), str(java_file)], timeout=120)[0] == 0)
    rows = []
    for key, p in sorted(found.items()):
        home = p.parent.parent
        rel = home / "release"
        ver = ""
        if rel.exists():
            info = dict(re.findall(r'^(\w+)="?([^"\n]*)"?', rel.read_text(encoding="utf-8", errors="replace"), re.M))
            vendor = info.get("IMPLEMENTOR", "")
            if not vendor:  # jlink 精簡過的執行環境（例如 IB Gateway、install4j）release 檔沒有廠商欄位
                m = re.search(r"java\.vendor = (.+)", run([str(p), "-XshowSettings:properties", "-version"])[1])
                vendor = m.group(1).strip() if m else "廠商不明"
            ver = f"Java {info.get('JAVA_VERSION', '?')}（{vendor}）"
        if not ver:
            ver = first_line(run([str(p), "-version"])[1])
        low = key.lower()
        if "\\jts\\" in low:
            label = "IB Gateway／TWS 自帶"
        elif path_java and key == os.path.normcase(str(Path(path_java))):
            label = "PATH 上的 java"
        elif "install4j" in low or "\\i4j_jres\\" in low:
            label = "install4j 共用"
        else:
            label = f"{home.name}"
        is_run = key in running
        if is_run:
            label += "（正在執行）"
        kex, tested, note = "", False, "位置：" + str(p).replace(str(Path.home()), "~")
        if compiled:
            m = re.search(r"kex=(\S+)", run([str(p), "-cp", str(classes), "Trace"], timeout=90)[1])
            kex, tested = (m.group(1) if m else ""), True
        else:
            note += "；找不到 javac，無法實測"
        rows.append({"label": label, "version": ver, "kex": kex, "running": is_run, "tested": tested, "note": note})
    shutil.rmtree(classes, ignore_errors=True)
    return rows


def clients(java_file):
    rows = []
    openssl = shutil.which("openssl")
    git_bin = Path(openssl).parent if openssl else None
    req = (f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {TRACE_HOST}\r\nConnection: close\r\n\r\n").encode()

    def add(name, version, kex, use, prio_if_classic, tested=True, note=""):
        rows.append({"name": name, "version": version, "kex": kex or "", "tested": tested, "use": use,
                     "prio_if_classic": prio_if_classic, "note": note})

    if openssl:
        _, out = run([openssl, "s_client", "-quiet", "-connect", f"{TRACE_HOST}:443", "-servername", TRACE_HOST],
                     stdin=req)
        add("OpenSSL 指令（Git Bash）", first_line(run([openssl, "version"])[1]), kex_fields(out).get("kex"),
            "手動測試、腳本", "P2")

    wcurl = r"C:\Windows\System32\curl.exe"
    if os.path.exists(wcurl):
        wkex = kex_fields(run([wcurl, "-s", TRACE_URL])[1]).get("kex")
        # 微軟 2026-07-14 已推出 Schannel ML-KEM（出廠關閉），能不能自己開要看 Windows 版本，見 classify_schannel()
        add("Windows 內建 curl（Schannel）", first_line(run([wcurl, "-V"])[1])[:40], wkex,
            "代表使用 Windows 內建加密元件 Schannel 的程式（PowerShell、許多 Windows 程式）", "P2",
            note="" if wkex and "MLKEM" in wkex.upper() else "能不能自己開啟 ML-KEM，看「Windows 系統」那一列（依 Windows 版本判定）")

    if shutil.which("git"):
        backend = git_cfg("http.sslBackend") or "openssl（預設）"
        # 以 git 本身的除錯輸出實測（對象不是 Git 專案所以會回錯誤，但握手已完成；只擷取金鑰交換一欄）。
        # Git 內附的 curl.exe 只有 Schannel、不跟隨 http.sslBackend，所以不能拿它代表 Git。
        env = dict(os.environ, GIT_CURL_VERBOSE="1", GIT_TERMINAL_PROMPT="0", GCM_INTERACTIVE="never")
        m = re.search(r"SSL connection using \S+ / \S+ / (\S+)", run(["git", "ls-remote", TRACE_URL], env=env)[1])
        gkex, how = (m.group(1), "以 git 本身的除錯輸出實測") if m else ("", "")
        gc = git_bin / "curl.exe" if git_bin else None
        if not gkex and backend.startswith("schannel") and gc and gc.exists():
            # Schannel 的除錯輸出不顯示金鑰交換；改用同樣走 Schannel 的 Git 內附 curl 實測
            gkex, how = kex_fields(run([str(gc), "-s", TRACE_URL])[1]).get("kex"), "以 Git 內附、同為 Schannel 的 curl 實測"
        add(f"Git 的 HTTPS 連線（http.sslBackend={backend}）", first_line(run(["git", "--version"])[1]),
            gkex, "推送／拉取程式碼、存取權杖", "P2", note=how)

    try:
        body = urllib.request.urlopen(TRACE_URL, timeout=20).read().decode()
        pkex = kex_fields(body).get("kex")
    except Exception as e:  # noqa: BLE001
        pkex = f"連線失敗：{e}"
    add("Python（你的程式與自動化腳本）", f"Python {sys.version.split()[0]}，內建 {ssl.OPENSSL_VERSION}", pkex,
        "你的程式呼叫外部 API（可能含 API 金鑰、交易或個人資料）", "P1", note="依你的程式實際用途調整優先順序")

    node = shutil.which("node")
    if node:
        js = (f"fetch('{TRACE_URL}').then(r=>r.text()).then(t=>process.stdout.write(t))"
              ".catch(e=>process.stdout.write('error '+e))")
        ver = first_line(run([node, "-p", "process.version+' OpenSSL '+process.versions.openssl"])[1])
        add("Node.js", ver, kex_fields(run([node, "-e", js])[1]).get("kex"), "Node 工具", "P2")

    # Java：不只 PATH 上的那一個，也找應用程式自帶的（例如 IB Gateway），以及正在執行的
    for jr in java_runtimes(java_file):
        add(f"Java：{jr['label']}", jr["version"], jr["kex"],
            "正在執行的 Java 程式" if jr["running"] else "沒有正在執行的程式使用（開發或備用）",
            "P2" if jr["running"] else "P3", tested=jr["tested"], note=jr["note"])

    docker = shutil.which("docker")
    if docker:
        ver = first_line(run([docker, "version", "--format",
                              "Docker {{.Server.Version}}（Go {{.Server.GoVersion}}）"])[1])
        m = re.search(r"go1\.(\d+)", ver)
        inferred = "X25519MLKEM768（推定）" if m and int(m.group(1)) >= 24 else ""
        add("Docker", ver, inferred, "下載映像檔", "P3", tested=False, note="Go 1.24 起預設啟用混合模式；未實測")

    for name, path, pol_keys in [
        ("Chrome", r"C:\Program Files\Google\Chrome\Application\chrome.exe",
         [r"HKLM\SOFTWARE\Policies\Google\Chrome", r"HKCU\SOFTWARE\Policies\Google\Chrome"]),
        ("Edge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
         [r"HKLM\SOFTWARE\Policies\Microsoft\Edge", r"HKCU\SOFTWARE\Policies\Microsoft\Edge"]),
    ]:
        if not os.path.exists(path):
            continue
        ver = first_line(run(["powershell", "-NoProfile", "-Command",
                              f"(Get-Item '{path}').VersionInfo.ProductVersion"])[1])
        disabled = False
        for k in pol_keys:
            out = run(["reg", "query", k, "/v", "PostQuantumKeyAgreementEnabled"])[1]
            if re.search(r"PostQuantumKeyAgreementEnabled\s+REG_DWORD\s+0x0\b", out):
                disabled = True
        major = int(ver.split(".")[0]) if ver[:1].isdigit() else 0
        if disabled:
            kex, note = "X25519（被政策關閉 PQC）", "登錄檔政策 PostQuantumKeyAgreementEnabled=0"
        elif major >= 131:
            kex, note = "X25519MLKEM768（推定）", "131 版起預設啟用"
        else:
            kex, note = "", "版本過舊"
        add(name, ver, kex, "上網、網路銀行、電子郵件", "P1", tested=False, note=note)
    return rows


def ssh_clients():
    rows = []
    candidates = [("Git Bash 的 ssh", shutil.which("ssh")),
                  ("Windows 內建 ssh（VS Code 遠端連線預設）", r"C:\Windows\System32\OpenSSH\ssh.exe")]
    for label, path in candidates:
        if not path or not os.path.exists(path):
            continue
        kexes = run([path, "-Q", "kex"])[1]
        g = run([path, "-G", "github.com"])[1]
        m = re.search(r"^kexalgorithms (\S+)", g, re.M)
        rows.append({"name": label, "version": first_line(run([path, "-V"])[1]),
                     "mlkem": "mlkem768x25519-sha256" in kexes, "sntrup": "sntrup761x25519" in kexes,
                     "default_first": m.group(1).split(",")[0] if m else ""})
    return rows


# ---------------- B. 金鑰與憑證 ----------------
PPK_ALGO = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "ED25519", "ssh-ed448": "ED448",
            "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA"}


def ppk_info(p):
    """PuTTY 私鑰（.ppk）：只讀檔頭與公鑰區，取演算法、長度、是否加密；不讀私鑰區、不記註解。"""
    import base64
    lines = p.read_text("latin-1").splitlines()
    algo = enc = None
    pub = b""
    for i, line in enumerate(lines):
        if line.startswith("PuTTY-User-Key-File-"):
            algo = line.split(": ", 1)[1].strip()
        elif line.startswith("Encryption: "):
            enc = line.split(": ", 1)[1].strip().lower() != "none"
        elif line.startswith("Public-Lines: "):
            n = int(line.split(": ", 1)[1])
            pub = base64.b64decode("".join(lines[i + 1:i + 1 + n]))
            break                                    # 私鑰區在公鑰區之後，不再往下讀
    bits = None
    try:
        def field(b, o):
            ln = int.from_bytes(b[o:o + 4], "big")
            return b[o + 4:o + 4 + ln], o + 4 + ln
        _, o = field(pub, 0)
        if algo == "ssh-rsa":
            _, o = field(pub, o)                     # e
            bits = int.from_bytes(field(pub, o)[0], "big").bit_length()   # n
        elif algo == "ssh-dss":
            bits = int.from_bytes(field(pub, o)[0], "big").bit_length()   # p
        elif algo and algo.startswith("ecdsa-sha2-nistp"):
            bits = int(algo.rsplit("nistp", 1)[1])
        elif algo == "ssh-ed25519":
            bits = 256
        elif algo == "ssh-ed448":
            bits = 456
    except (ValueError, IndexError):
        pass
    return PPK_ALGO.get(algo, algo or "未知"), bits, enc


# 在 WSL 內執行：只輸出「檔名|種類|長度 (演算法)|是否無密碼」，不輸出指紋、註解或內容
WSL_SSH_SH = r'''
d="$HOME/.ssh"; [ -d "$d" ] || exit 0
command -v ssh-keygen >/dev/null 2>&1 || { echo "NOKEYGEN"; exit 0; }
for f in "$d"/*; do
  [ -f "$f" ] || continue
  n=$(basename "$f")
  case "$n" in
    *.pub) [ -f "${f%.pub}" ] && continue; kind=pub ;;
    *) head -c 120 "$f" 2>/dev/null | grep -q "PRIVATE KEY-----" || continue; kind=priv ;;
  esac
  l=$(ssh-keygen -l -f "$f" 2>/dev/null | awk '{print $1, $NF}')
  enc=-
  if [ "$kind" = priv ]; then ssh-keygen -y -P "" -f "$f" >/dev/null 2>&1 && enc=no || enc=yes; fi
  echo "KEY|$n|$kind|$l|$enc"
done
'''


def wsl_distros():
    exe = shutil.which("wsl.exe") or shutil.which("wsl")
    if not exe:
        return None, []
    try:
        out = subprocess.run([exe, "-l", "-q"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return exe, []
    txt = out.decode("utf-16-le", "ignore") if b"\x00" in out else out.decode("utf-8", "ignore")
    names = [x.strip().strip(chr(0xFEFF)) for x in txt.splitlines()]
    return exe, [x for x in names if x and not x.lower().startswith("docker-desktop")]


def ssh_keys():
    items = []
    d = Path.home() / ".ssh"
    keygen = shutil.which("ssh-keygen")
    if d.is_dir():
        for p in sorted(d.iterdir()):
            try:
                if not p.is_file() or p.stat().st_size > 100_000:
                    continue
                head = p.read_bytes()[:120].decode("latin-1")
            except OSError:
                continue
            base = {"file": p.name, "location": "~/.ssh", "label": p.name}
            if p.suffix.lower() == ".ppk" and head.startswith("PuTTY-User-Key-File-"):
                ktype, bits, enc = ppk_info(p)
                items.append({**base, "kind": "私鑰", "format": "PuTTY", "type": ktype, "bits": bits, "encrypted": enc})
                continue
            if not keygen:
                continue
            is_priv = "PRIVATE KEY-----" in head
            is_pub = p.suffix == ".pub"
            if not (is_priv or is_pub) or (is_pub and (d / p.stem).exists()):
                continue
            out = run([keygen, "-l", "-f", str(p)])[1].strip()
            m = re.match(r"(\d+)\s+\S+.*\((\w+)\)\s*$", out)
            bits, ktype = (int(m.group(1)), m.group(2)) if m else (None, "未知")
            enc = None
            if is_priv:
                enc = run([keygen, "-y", "-P", "", "-f", str(p)])[0] != 0  # 無法用空密碼讀出 = 有密碼保護
            items.append({**base, "kind": "私鑰" if is_priv else "公鑰（無對應私鑰）", "format": "OpenSSH",
                          "type": ktype, "bits": bits, "encrypted": enc})
    exe, distros = wsl_distros()
    for dist in distros:
        rc, out = run([exe, "-d", dist, "-e", "sh", "-c", WSL_SSH_SH], timeout=90)
        for line in out.replace("\x00", "").splitlines():
            parts = line.strip().split("|")
            if len(parts) != 5 or parts[0] != "KEY":
                continue
            _, name, kind, lt, enc = parts
            m = re.match(r"(\d+)\s+\((\w+)\)", lt)
            items.append({"file": name, "location": f"WSL {dist}:~/.ssh", "label": f"WSL {dist}：{name}",
                          "kind": "私鑰" if kind == "priv" else "公鑰（無對應私鑰）", "format": "OpenSSH",
                          "type": m.group(2) if m else "未知", "bits": int(m.group(1)) if m else None,
                          "encrypted": {"yes": True, "no": False}.get(enc)})
    return items


def gpg_keys():
    info = {"gpg.format": git_cfg("gpg.format"), "commit.gpgsign": git_cfg("commit.gpgsign"),
            "user.signingkey_set": bool(git_cfg("user.signingkey")), "keys": []}
    gnupg = Path(os.environ.get("GNUPGHOME", Path.home() / ".gnupg"))
    gpg = shutil.which("gpg")
    if gpg and gnupg.is_dir():   # 沒有 .gnupg 就不執行，避免 gpg 自動建立資料夾
        out = run([gpg, "--batch", "--list-secret-keys", "--with-colons"])[1]
        for line in out.splitlines():
            f = line.split(":")
            if f[0] == "sec" and len(f) > 6:
                exp = dt.datetime.fromtimestamp(int(f[6])).strftime("%Y-%m-%d") if f[6].isdigit() else "不會過期"
                info["keys"].append({"algo": GPG_ALGO.get(f[3], f[3]), "bits": int(f[2]) if f[2].isdigit() else None,
                                     "expires": exp})
    return info


def windows_certs():
    ps = r"""
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$list = @(Get-ChildItem Cert:\CurrentUser\My | ForEach-Object {
  $size = $null
  try { $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($_); if ($k) { $size = $k.KeySize } } catch {}
  if (-not $size) { try { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($_); if ($k) { $size = $k.KeySize } } catch {} }
  [pscustomobject]@{ alg = $_.PublicKey.Oid.FriendlyName; size = $size; sig = $_.SignatureAlgorithm.FriendlyName;
                     notAfter = $_.NotAfter.ToString('yyyy-MM-dd'); hasKey = $_.HasPrivateKey; id = $_.Thumbprint.Substring(0,8) }
})
ConvertTo-Json -InputObject $list -Compress
"""
    rc, out = run(["powershell", "-NoProfile", "-Command", ps])
    m = re.search(r"(\[.*\])", out, re.S)
    try:
        return json.loads(m.group(1)) if m else []
    except json.JSONDecodeError:
        return []


# ---------------- C. 設定 ----------------
def settings():
    s = {"git_http_sslBackend": git_cfg("http.sslBackend") or "（未設定，預設 openssl）",
         "git_core_sshCommand": git_cfg("core.sshCommand") or "（未設定，用 Git 內附的 ssh）"}
    vs = Path(os.environ.get("APPDATA", "")) / "Code" / "User" / "settings.json"
    if vs.exists():
        txt = vs.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'"remote\.SSH\.path"\s*:\s*"([^"]*)"', txt)
        s["vscode_remote_ssh_path"] = m.group(1) if m else "（未設定，用 Windows 內建 ssh）"
    else:
        s["vscode_remote_ssh_path"] = "（未安裝 VS Code 或沒有使用者設定）"
    return s


# ---------------- C2. Windows 版本與 Schannel 的 ML-KEM（2026-12-09 新增） ----------------
# 微軟 Schannel 混合 ML-KEM（X25519_MLKEM768）出廠關閉，只有這些版本有（微軟 FAQ，2026-12-08 查）：
# Windows 11 24H2／25H2（KB5089573 起）、26H1（KB5095091）、Windows Server 2025（KB5099536）。
# 都是 build 26100 以後；Windows 10、Windows 11 23H2 以前、Windows Server 2022 以前都沒有。
SCHANNEL_MLKEM_MIN_BUILD = 26100
SERVER_NAMES = {26100: "Windows Server 2025", 20348: "Windows Server 2022", 17763: "Windows Server 2019",
                14393: "Windows Server 2016"}
SCHANNEL_STATUS_TEXT = {"enabled": "已開啟", "can_enable": "版本支援、尚未開啟", "unsupported": "版本不支援",
                        "unknown": "無法判定"}


def windows_info():
    """讀 Windows 版本（登錄檔 HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion）與 Schannel 目前啟用的
    金鑰交換群組（Get-TlsEccCurve，一般權限即可）。只讀版本資訊，不讀電腦名稱、使用者名稱。
    不用 ProductName：Windows 11 的 ProductName 仍寫 Windows 10，改用 build 號碼判斷。"""
    info = {"available": False}
    try:
        import winreg
    except ImportError:
        return info
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            def val(name):
                try:
                    return winreg.QueryValueEx(k, name)[0]
                except OSError:
                    return None
            info.update({"available": True, "build": str(val("CurrentBuildNumber") or ""), "ubr": val("UBR"),
                         "display_version": val("DisplayVersion") or val("ReleaseId") or "",
                         "edition": val("EditionID") or "", "installation_type": val("InstallationType") or ""})
    except OSError:
        return info
    rc, out = run(["powershell", "-NoProfile", "-Command", "(Get-TlsEccCurve) -join ','"])
    info["schannel_curves"] = [c.strip() for c in out.strip().split(",") if c.strip()] if rc == 0 else []
    info["schannel_curves_read"] = rc == 0 and bool(info["schannel_curves"])
    return info


def windows_label(win):
    """例如「Windows 11 26H2（build 26300.9974，用戶端）」「Windows Server 2022（21H2，build 20348.1，伺服器）」。"""
    if not win.get("available"):
        return "無法判定（不是 Windows，或讀不到版本）"
    b = int(win.get("build") or 0)
    if not b:
        return "Windows（讀不到 build 號碼）"
    disp = win.get("display_version") or ""
    ver = f"build {b}" + (f".{win['ubr']}" if win.get("ubr") is not None else "")
    if "server" in str(win.get("installation_type", "")).lower():
        return f"{SERVER_NAMES.get(b, 'Windows Server')}（{disp + '，' if disp else ''}{ver}，伺服器）"
    return f"{'Windows 11' if b >= 22000 else 'Windows 10'} {disp}".strip() + f"（{ver}，用戶端）"


def classify_schannel(win):
    """依 Windows 版本與 Schannel 目前啟用的群組，判斷能不能用 ML-KEM。回傳 (狀態, 說明)；
    狀態：enabled 已開啟／can_enable 版本支援但沒開／unsupported 版本不支援／unknown 無法判定。"""
    if not win.get("available"):
        return "unknown", "讀不到 Windows 版本，需人工確認"
    if any("MLKEM" in c.upper() for c in win.get("schannel_curves", [])):
        return "enabled", "Schannel 會優先用 ML-KEM 混合金鑰交換（對方支援時）"
    b = int(win.get("build") or 0)
    if b >= SCHANNEL_MLKEM_MIN_BUILD:
        how = ("版本支援但出廠關閉，可以自己開：先確認已裝 2026-05-26 以後的累積更新，再用系統管理員 PowerShell 執行 "
               "Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0（還原：Disable-TlsEccCurve -Name X25519_MLKEM768；見 README）")
        return "can_enable", ("" if win.get("schannel_curves_read") else "讀不到 Schannel 目前的設定；") + how
    if b:
        return "unsupported", ("這個 Windows 版本沒有 Schannel ML-KEM，要升到 Windows 11 24H2 以後或 Windows Server 2025；"
                               "自帶加密程式庫的軟體（Chrome、Edge、Python 3.13、Node.js）不受影響")
    return "unknown", "讀不到 build 號碼，需人工確認"


# ---------------- E. BitLocker ----------------
def bitlocker(path):
    if not path:
        return {"provided": False}
    txt = Path(path).read_text(encoding="utf-8", errors="replace")
    methods = re.findall(r"(?:Encryption Method|加密方法)\s*:\s*(.+)", txt)
    return {"provided": True, "methods": [m.strip() for m in methods]}


# ---------------- 排序 ----------------
def build_findings(cl, sshc, keys, gpg, certs, cfg, bl, projects, win=None):
    F = []

    def add(prio, cat, item, now, note):
        F.append({"priority": prio, "category": cat, "item": item, "current": now, "note": note})

    if win is not None:
        st, note = classify_schannel(win)
        add("OK" if st == "enabled" else "P2", "Windows 系統", "Windows 內建加密元件 Schannel 的 ML-KEM",
            f"{windows_label(win)}；{SCHANNEL_STATUS_TEXT[st]}", note)

    for c in cl:
        k = c["kex"]
        if "MLKEM" in k.upper():
            add("OK", "連網軟體", c["name"], k, c["note"] or "已使用 PQC 混合模式")
        elif k and not k.startswith("連線失敗"):
            add(c["prio_if_classic"], "連網軟體", c["name"], k, f"用途：{c['use']}。" + (c["note"] or "需升級或更換連線元件"))
        else:
            add("P2", "連網軟體", c["name"], k or "無法判定", c["note"] or "需人工確認")
    for s in sshc:
        if s["default_first"].startswith("mlkem"):
            add("OK", "SSH", s["name"], s["default_first"], "預設使用 ML-KEM 混合金鑰交換")
        elif s["sntrup"]:
            add("P3", "SSH", s["name"], f"{s['version']}；預設 {s['default_first']}",
                "已有非 NIST 標準的抗量子金鑰交換 sntrup761；升級到 OpenSSH 10 以上改用 ML-KEM")
        else:
            add("P2", "SSH", s["name"], s["version"], "不支援抗量子金鑰交換，需升級")
    for k in keys:
        label = k.get("label", k["file"])
        desc = f"{k['type']} {k['bits'] or ''}".strip() + ("（PuTTY 格式）" if k.get("format") == "PuTTY" else "")
        if k["type"].upper() == "DSA" or (k["type"].upper() == "RSA" and (k["bits"] or 0) < 2048):
            add("P0", "SSH 金鑰", label, desc, "已不安全，立即更換")
        else:
            add("P2", "SSH 金鑰", label, desc,
                "量子脆弱（TNFL）：公鑰是公開的（例如 GitHub 會公開你的 SSH 公鑰），未來可能被反推私鑰；"
                "OpenSSH 尚無 PQC 簽章金鑰，先持續關注")
        if k["encrypted"] is False:
            how = ("用 PuTTYgen 加上密碼，或刪除不用的副本" if k.get("format") == "PuTTY"
                   else "建議用 ssh-keygen -p 加上密碼；排程自動化用的金鑰無法加密碼時，改用權限最小的專用金鑰並定期更換")
            add("P0", "SSH 金鑰", label, "私鑰沒有密碼保護", how)
    for g in gpg["keys"]:
        add("P2", "GPG 金鑰", f"{g['algo']} {g['bits'] or ''}".strip(), f"到期 {g['expires']}",
            "量子脆弱（TNFL）：簽章可能在未來被偽造")
    for c in certs:
        alg = f"{c.get('alg')} {c.get('size') or ''}".strip()
        sig = str(c.get("sig", ""))
        expired = c.get("notAfter", "9999") < dt.date.today().isoformat()
        if re.search(r"sha1|md5", sig, re.I):
            add("P0", "Windows 個人憑證", f"憑證 {c.get('id')}", f"{alg}／{sig}", "簽章演算法已不安全")
        elif expired:
            add("P3", "Windows 個人憑證", f"憑證 {c.get('id')}", f"{alg}，已於 {c.get('notAfter')} 過期",
                "已過期：確認不再使用後可刪除")
        else:
            prio = "P1" if c.get("notAfter", "") >= "2030" else "P2"
            add(prio, "Windows 個人憑證", f"憑證 {c.get('id')}", f"{alg}／{sig}，到期 {c.get('notAfter')}",
                "量子脆弱（TNFL）：由發證機構換發 PQC 憑證，非個人可自行處理" +
                ("；效期跨過 2030 年" if prio == "P1" else ""))
    if bl["provided"]:
        for m in bl["methods"]:
            if "128" in m:
                add("P3", "BitLocker", "硬碟加密", m, "量子強度減半：可改 XTS-AES 256（需解密後重新加密）")
            elif "256" in m:
                add("OK", "BitLocker", "硬碟加密", m, "AES-256，對量子攻擊仍安全")
            else:
                add("P2", "BitLocker", "硬碟加密", m, "未加密或無法判定")
    for p in projects:
        c = p["counts"]
        add("P2" if (c.get("P0", 0) + c.get("P1", 0) + c.get("P2", 0)) else "OK", "程式專案", p["name"],
            "、".join(f"{k} {v}" for k, v in c.items() if v), f"詳見 {p['report']}")
    return F


# ---------------- CBOM（CycloneDX 1.6，簡化版） ----------------
def slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower() or "item"


def build_cbom(data, counts):
    comps = []
    for i, c in enumerate(data["clients"]):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/tls-client-{i}",
                      "name": f"TLS 用戶端：{c['name']}",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
                      "properties": [{"name": "pqclab:softwareVersion", "value": c["version"]},
                                     {"name": "pqclab:keyExchange", "value": c["kex"] or "unknown"},
                                     {"name": "pqclab:tested", "value": str(c["tested"]).lower()}]})
    for i, s in enumerate(data["ssh_clients"]):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/ssh-client-{i}",
                      "name": f"SSH 用戶端：{s['name']}",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh"}},
                      "properties": [{"name": "pqclab:softwareVersion", "value": s["version"]},
                                     {"name": "pqclab:defaultKeyExchange", "value": s["default_first"]},
                                     {"name": "pqclab:supportsMLKEM", "value": str(s["mlkem"]).lower()}]})
    for i, k in enumerate(data["ssh_keys"]):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/ssh-key/{i}",
                      "name": f"SSH 金鑰 {k.get('label', k['file'])}",
                      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                          "type": "private-key" if k["kind"] == "私鑰" else "public-key", "size": k["bits"],
                          "format": k.get("format", "OpenSSH")}},
                      "evidence": {"occurrences": [{"location": f"{k.get('location', '~/.ssh')}/{k['file']}"}]},
                      "properties": [{"name": "pqclab:algorithm", "value": k["type"]},
                                     {"name": "pqclab:passphraseProtected",
                                      "value": "unknown" if k["encrypted"] is None else str(k["encrypted"]).lower()}]})
    for i, g in enumerate(data["gpg"]["keys"]):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/gpg-key/{i}", "name": f"GPG 金鑰 {i}",
                      "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                          "type": "private-key", "size": g["bits"], "format": "OpenPGP"}},
                      "properties": [{"name": "pqclab:algorithm", "value": g["algo"]},
                                     {"name": "pqclab:expires", "value": g["expires"]}]})
    for c in data["windows_certs"]:
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{c.get('id')}",
                      "name": f"Windows 個人憑證 {c.get('id')}",
                      "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                          "certificateFormat": "X.509", "notValidAfter": f"{c.get('notAfter')}T00:00:00Z"}},
                      "evidence": {"occurrences": [{"location": r"Cert:\CurrentUser\My"}]},
                      "properties": [{"name": "pqclab:publicKeyAlgorithm", "value": f"{c.get('alg')} {c.get('size') or ''}".strip()},
                                     {"name": "pqclab:signatureAlgorithm", "value": str(c.get("sig"))},
                                     {"name": "pqclab:hasPrivateKey", "value": str(c.get("hasKey")).lower()}]})
    win = data.get("windows") or {}
    if win.get("available"):
        comps.append({"type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls-schannel-config",
                      "name": "TLS 金鑰交換設定：Windows Schannel",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls"}},
                      "properties": [{"name": "pqclab:os", "value": windows_label(win)},
                                     {"name": "pqclab:enabledGroups", "value": ",".join(win.get("schannel_curves", []))},
                                     {"name": "pqclab:mlkemStatus", "value": classify_schannel(win)[0]}]})
    for m in data["bitlocker"].get("methods", []):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/algorithm/bitlocker-{slug(m)}",
                      "name": f"BitLocker {m}",
                      "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher"}}})
    refs = [{"type": "bom", "url": p["report"].replace("_report-", "_cbom-").replace(".md", ".json"),
             "comment": f"程式專案 {p['name']} 的 CBOM"} for p in data["projects"]]
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "tools": {"components": [{"type": "application", "name": "pqc-lab pc_scan.py", "version": "0.2"}]},
                        "properties": [{"name": "pqclab:scope", "value": "這台電腦：連網軟體、SSH／GPG 金鑰、Windows 個人憑證、設定"},
                                       {"name": "pqclab:counts", "value": json.dumps(counts, ensure_ascii=False)}]},
           "components": comps}
    if refs:
        bom["externalReferences"] = refs
    return bom


# ---------------- 報告 ----------------
def md_report(data, findings, compare):
    counts = {p: sum(1 for f in findings if f["priority"] == p) for p in PRIORITY_ORDER}
    L = ["# 這台電腦的 PQC 盤點報告", "",
         f"- 時間：{data['time']}",
         f"- 作業系統：{windows_label(data.get('windows') or {})}",
         "- 方法：只讀取，不修改任何設定；金鑰與憑證只記演算法、長度、到期日",
         f"- 實測連線對象：{TRACE_URL}（只擷取 kex、tls 兩欄）",
         "- 完整清單（CBOM，CycloneDX 1.6）：`01_cbom.json`；原始盤點資料：`01_inventory.json`", "",
         "## 總覽", "", "| 優先 | 意義 | 項目數 |", "|---|---|---|"]
    L += [f"| {p} | {PRIORITY_TEXT[p]} | {counts[p]} |" for p in PRIORITY_ORDER]
    if compare:
        prev = {c["name"]: c["kex"] for c in compare.get("clients", [])}
        L += ["", "## 與前次盤點比較（連網軟體）", "", "| 軟體 | 前次 | 本次 |", "|---|---|---|"]
        L += [f"| {c['name']} | {prev.get(c['name'], '-')} | {c['kex'] or '-'} |" for c in data["clients"]]
    L += ["", "## 待處理清單（依優先順序）", "", "| 優先 | 類別 | 項目 | 現況 | 說明與建議 |", "|---|---|---|---|---|"]
    for p in PRIORITY_ORDER:
        for f in (x for x in findings if x["priority"] == p):
            L.append(f"| {p} | {f['category']} | {f['item']} | {f['current']} | {f['note']} |")
    L += ["", "## A. 連網軟體實測", "", "| 軟體 | 版本 | 金鑰交換 | 實測 |", "|---|---|---|---|"]
    L += [f"| {c['name']} | {c['version']} | {c['kex'] or '-'} | {'是' if c['tested'] else '否（推定）'} |"
          for c in data["clients"]]
    L += ["", "| SSH | 版本 | 支援 ML-KEM | 支援 sntrup761 | 預設第一順位 |", "|---|---|---|---|---|"]
    L += [f"| {s['name']} | {s['version']} | {'是' if s['mlkem'] else '否'} | {'是' if s['sntrup'] else '否'} | "
          f"{s['default_first']} |" for s in data["ssh_clients"]]
    nwsl = sum(1 for k in data["ssh_keys"] if k.get("location", "").startswith("WSL"))
    nppk = sum(1 for k in data["ssh_keys"] if k.get("format") == "PuTTY")
    L += ["", "## B. 金鑰與憑證", "",
          f"- SSH 金鑰：{len(data['ssh_keys'])} 把（Windows {len(data['ssh_keys']) - nwsl}、WSL {nwsl}；"
          f"其中 PuTTY 格式 {nppk}）",
          f"- GPG 簽章金鑰：{len(data['gpg']['keys'])} 把（Git 簽章設定：gpg.format="
          f"{data['gpg']['gpg.format'] or '未設定'}，commit.gpgsign={data['gpg']['commit.gpgsign'] or '未設定'}）",
          f"- Windows 使用者個人憑證：{len(data['windows_certs'])} 張（插入讀卡機的自然人憑證等晶片卡，只有插卡時才會出現）",
          "", "## C. 設定", ""]
    L += [f"- {k}：{v}" for k, v in data["settings"].items()]
    win = data.get("windows") or {}
    st, note = classify_schannel(win)
    L += ["", "## C2. Windows 版本與 Schannel 的 ML-KEM", "",
          f"- 版本：{windows_label(win)}",
          f"- Schannel 目前啟用的金鑰交換群組（依順序）：{', '.join(win.get('schannel_curves', [])) or '讀不到'}",
          f"- 判定：**{SCHANNEL_STATUS_TEXT[st]}**。{note}",
          "- 有 Schannel ML-KEM 的版本：Windows 11 24H2 以後（24H2／25H2 需 2026-05-26 以後的更新）、Windows Server 2025；"
          "出廠都是關閉的"]
    L += ["", "## D. 程式專案", ""]
    L += [f"- {p['name']}：{p['report']}" for p in data["projects"]] or ["- （本次未指定）"]
    L += ["", "## E. BitLocker", ""]
    L += ([f"- 加密方式：{'、'.join(data['bitlocker']['methods']) or '無法判讀'}"] if data["bitlocker"]["provided"]
          else ["- 本次未提供。請用「系統管理員」開 PowerShell 執行：",
                "  `manage-bde -status C: > $env:USERPROFILE\\Desktop\\bitlocker.txt`",
                "  再以 `--bitlocker-file` 指定該檔重跑。輸出只有加密狀態，不含復原金鑰。"])
    L += ["", "## 排序規則", "",
          "- P0：已不安全的演算法或金鑰（DSA、RSA 小於 2048、SHA-1）、沒有密碼保護的 SSH 私鑰",
          "- P1：傳送長期敏感資料的連線尚未使用 PQC；效期跨過 2030 年的量子脆弱憑證",
          "- P2：其他尚未使用 PQC 的連線元件；量子脆弱的 SSH／GPG 金鑰與憑證；程式專案內的問題",
          "- P3：已有非標準抗量子保護、已過期憑證、AES-128 硬碟加密",
          "", "## 限制", "",
          "- 瀏覽器與 Docker 依版本推定，未逐一實測",
          "- 只檢查 Windows ~/.ssh（含 PuTTY .ppk）、WSL 各發行版的 ~/.ssh（不含 docker-desktop）、GPG 與 Windows "
          "使用者個人憑證；其他位置的金鑰檔（例如下載資料夾的 .pfx、專案資料夾裡的金鑰）未掃描",
          "- 連線是否真的用 PQC，也取決於對方伺服器是否支援",
          "- 是否已裝 2026-05-26 以後的 Windows 累積更新，只依版本推定；Schannel 實際是否用上 ML-KEM，"
          "以「Windows 內建 curl（Schannel）」那一列的實測為準"]
    return "\n".join(L) + "\n", counts


def main():
    ap = argparse.ArgumentParser(description="這台電腦的 PQC 準備度盤點（只讀取）")
    ap.add_argument("--project", action="append", default=[], help="要掃描的程式專案資料夾，可重複")
    ap.add_argument("--bitlocker-file", help="manage-bde -status 的輸出檔")
    ap.add_argument("--compare", help="前次的 01_inventory.json，用來比較")
    a = ap.parse_args()

    run_id = "pc-" + dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    ev = LAB / "evidence" / run_id
    ev.mkdir(parents=True, exist_ok=True)

    projects = []
    for i, p in enumerate(a.project, 1):
        name = Path(p).resolve().name
        cb, rp = ev / f"D{i}_cbom-{name}.json", ev / f"D{i}_report-{name}.md"
        run([sys.executable, "-I", "-X", "utf8", str(LAB / "tools" / "cbom_scan.py"), "--path", p,
             "--cbom", str(cb), "--report", str(rp)], timeout=600)
        counts = {}
        if cb.exists():
            for prop in json.loads(cb.read_text(encoding="utf-8"))["metadata"]["properties"]:
                if prop["name"] == "pqclab:summary":
                    counts = json.loads(prop["value"])["counts"]
        projects.append({"name": name, "report": rp.name, "counts": counts})

    data = {"time": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "clients": clients(HERE / "Trace.java"), "ssh_clients": ssh_clients(), "ssh_keys": ssh_keys(),
            "gpg": gpg_keys(), "windows_certs": windows_certs(), "settings": settings(),
            "windows": windows_info(), "bitlocker": bitlocker(a.bitlocker_file), "projects": projects}
    findings = build_findings(data["clients"], data["ssh_clients"], data["ssh_keys"], data["gpg"],
                              data["windows_certs"], data["settings"], data["bitlocker"], projects, win=data["windows"])
    data["findings"] = findings
    compare = json.loads(Path(a.compare).read_text(encoding="utf-8")) if a.compare else None
    report, counts = md_report(data, findings, compare)

    (ev / "01_inventory.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    (ev / "01_cbom.json").write_text(json.dumps(build_cbom(data, counts), ensure_ascii=False, indent=2),
                                     encoding="utf-8", newline="\n")
    (ev / "02_report.md").write_text(report, encoding="utf-8", newline="\n")
    sums = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}" for f in sorted(ev.iterdir())
            if f.is_file() and f.name != "SHA256SUMS"]
    (ev / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    print(f"盤點完成：evidence/{run_id}　" + "、".join(f"{p} {counts[p]} 項" for p in PRIORITY_ORDER))


if __name__ == "__main__":
    main()
