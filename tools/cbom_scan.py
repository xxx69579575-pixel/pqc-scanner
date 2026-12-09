#!/usr/bin/env python3
"""
cbom_scan.py：PQC 遷移練習用的密碼資產盤點工具

只使用 Python 標準函式庫與本機 OpenSSL（3.5 以上），不需安裝任何第三方套件。

掃描三種來源：
  1. 原始碼與設定檔：以規則比對找出演算法的使用位置
  2. 憑證與私鑰檔：呼叫本機 openssl 解析演算法、金鑰長度、效期（不輸出任何金鑰內容）
  3. TLS 端點：呼叫本機 openssl s_client 實際連線，測試是否支援 PQC 混合模式、是否還接受 TLS 1.1

輸出：
  - CBOM：CycloneDX 1.6 格式（簡化版）的 JSON
  - 報告：依優先順序排列的 Markdown

為了保密，報告只列「檔案:行號」，不列程式碼片段，也不列憑證主體名稱。
限制：規則比對會有誤判與漏判；看不到 HSM、網通設備與第三方服務內部。
"""
import argparse
import datetime as dt
import json
import os
import re
import subprocess
import uuid
from pathlib import Path

TOOL_VERSION = "0.3"
# 0.2（2026-12-03）：加 .tsx／.jsx／.mjs／.cjs 與相依清單檔（package.json、requirements.txt）；
# 加「以函式庫呼叫的簽章」規則（Solana／NaCl 的 Ed25519、Ethereum／Bitcoin 的 secp256k1）。
# 0.3（2026-12-09）：TLS 端點沒指定 --sni 時，改用每個端點自己的主機名稱（原本固定送 localhost，
# 測 SaaS 等共用平台會連不上或測到別的服務）；IP 位址不送名稱；沒寫埠號時用 443。
# 掃資料夾時列出金鑰庫檔（.pfx、.p12、.jks 等），只列位置、不解開。
SOURCE_EXT = {".py", ".java", ".go", ".js", ".ts", ".cs", ".c", ".h", ".cpp", ".rb", ".php",
              ".kt", ".scala", ".rs", ".swift", ".conf", ".cfg", ".ini", ".yaml", ".yml",
              ".properties", ".xml", ".toml", ".sh", ".tsx", ".jsx", ".mjs", ".cjs"}
SOURCE_NAMES = {"package.json", "requirements.txt"}
KEYCERT_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".p8"}
# 金鑰庫：通常有密碼保護，只列位置、不解開（ERP／CRM 的 Java 應用伺服器、IIS 常見）
KEYSTORE_EXT = {".pfx", ".p12", ".jks", ".jceks", ".keystore", ".bks"}
# .runtime／site-packages：應用程式自帶的直譯器與第三方套件，不是專案自己的程式（2026-12-02 掃描實際專案時加入）
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".runtime", "site-packages"}
MAX_BYTES = 2_000_000

PRIORITY_ORDER = ["P0", "P1", "P2", "P3", "OK"]
PRIORITY_TEXT = {
    "P0": "立即處理：傳統電腦就能破解，或基本管理問題（無悔作為）",
    "P1": "優先遷移：對外曝露或效期跨過 2030 年，受 HNDL／TNFL 影響",
    "P2": "規劃遷移：量子脆弱，排入遷移專案",
    "P3": "例行升級：量子強度減半，併入例行升級",
    "OK": "已抗量子",
}
STATUS_TEXT = {"broken": "已不安全", "vulnerable": "量子脆弱", "weakened": "量子弱化",
               "pqc": "已抗量子", "hygiene": "管理風險"}
ACTION = {
    "broken": "立即汰換（SHA-1→SHA-256 以上、3DES／RC4→AES-256、關閉 TLS 1.0／1.1）",
    "vulnerable": "改用 ML-KEM／ML-DSA，過渡期用混合模式",
    "weakened": "改用 AES-256、SHA-384 以上",
    "pqc": "維持，持續關注標準更新",
}

# (規則代號, 正規表示式, 演算法名稱, CycloneDX primitive, 狀態, NIST 量子安全等級)
RULES = [
    ("RSA", r"\bRSA\b|rsa\.generate_private_key|ssh-rsa|RSA_generate_key", "RSA", "pke", "vulnerable", 0),
    ("ECDSA", r"ECDSA|ecdsa", "ECDSA", "signature", "vulnerable", 0),
    ("EC", r"ECDH|SECP256R1|secp256r1|prime256v1|ec\.generate_private_key|\bP-(?:256|384|521)\b",
     "ECDH／橢圓曲線", "key-agree", "vulnerable", 0),
    ("DH", r"DiffieHellman|\bDHE?\b|ffdhe\d+|dhparam", "DH", "key-agree", "vulnerable", 0),
    ("DSA", r"(?<![A-Za-z-])DSA(?![A-Za-z])", "DSA", "signature", "vulnerable", 0),
    ("Ed25519", r"Ed25519|ed25519", "Ed25519", "signature", "vulnerable", 0),
    # 以函式庫呼叫、程式碼裡不會出現 ed25519 字樣的寫法（例如區塊鏈錢包套件）
    ("Ed25519Lib", r"@solana/web3\.js|@solana/kit|@solana/keys|\bsolders\b|\bfrom\s+solana[.\s]|\bimport\s+solana\b"
                   r"|tweetnacl|\bnacl\.sign(?:ing)?\b|PyNaCl|ed25519-hd-key"
                   r"|\bKeypair\.(?:generate|fromSecretKey|fromSeed|from_base58_string|from_bytes)\b",
     "Ed25519（函式庫：Solana／NaCl）", "signature", "vulnerable", 0),
    ("Secp256k1", r"secp256k1|\beth_account\b|\beth_keys\b|from\s+['\"]ethers['\"]|require\(\s*['\"]ethers['\"]\s*\)"
                  r"|['\"]ethers['\"]\s*:|bitcoinjs-lib|\bcoincurve\b|\bbip_utils\b|\bweb3\.eth\.account\b",
     "ECDSA secp256k1（函式庫：Ethereum／Bitcoin）", "signature", "vulnerable", 0),
    ("X25519", r"X25519(?!MLKEM)", "X25519", "key-agree", "vulnerable", 0),
    ("SHA1", r"SHA-?1\b|\bsha1\b|SHA1\(|SHA1with", "SHA-1", "hash", "broken", 0),
    ("MD5", r"\bMD5\b|\bmd5\b", "MD5", "hash", "broken", 0),
    ("3DES", r"DESede|3DES|TripleDES|DES-CBC3", "3DES", "block-cipher", "broken", 0),
    ("RC4", r"\bRC4\b|ARCFOUR", "RC4", "stream-cipher", "broken", 0),
    ("OldTLS", r"TLSv1(?:\.1)?(?![.\d])|TLSv1_[01]\b", "TLS 1.0／1.1", "other", "broken", 0),
    ("AES128", r"AES-?128|AES_128|aes128|bit_length=128", "AES-128", "block-cipher", "weakened", 1),
    ("MLKEM", r"(?<!X25519)ML-?KEM|mlkem|Kyber", "ML-KEM", "kem", "pqc", 3),
    ("MLDSA", r"ML-?DSA|mldsa|Dilithium", "ML-DSA", "signature", "pqc", 3),
    ("SLHDSA", r"SLH-?DSA|SPHINCS", "SLH-DSA", "signature", "pqc", 1),
    ("Hybrid", r"X25519MLKEM768", "X25519MLKEM768（混合）", "kem", "pqc", 3),
]
RULES_C = [(r[0], re.compile(r[1])) for r in RULES]
RULE_BY_ID = {r[0]: r for r in RULES}


def run(cmd, stdin=b"", timeout=20):
    try:
        p = subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (subprocess.TimeoutExpired, OSError) as e:
        return 1, str(e)


def rel(p, root):
    try:
        return Path(p).resolve().relative_to(root).as_posix()
    except ValueError:
        return Path(p).name


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size <= MAX_BYTES:
                    yield p
            except OSError:
                continue


# ---------- 1. 原始碼與設定檔 ----------
def scan_sources(root):
    findings = []
    for p in walk(root):
        ext = p.suffix.lower()
        if ext in KEYCERT_EXT or (ext not in SOURCE_EXT and p.name not in SOURCE_NAMES):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        hits = {}
        for i, line in enumerate(text.splitlines(), 1):
            for rid, rx in RULES_C:
                if rx.search(line):
                    hits.setdefault(rid, []).append(i)
        for rid, lines in hits.items():
            _, _, name, prim, status, lvl = RULE_BY_ID[rid]
            prio = {"broken": "P0", "vulnerable": "P2", "weakened": "P3", "pqc": "OK"}[status]
            findings.append({"kind": "程式碼／設定", "name": name, "primitive": prim, "status": status,
                             "level": lvl, "priority": prio, "location": rel(p, root), "lines": lines,
                             "note": ACTION[status]})
    return findings


# ---------- 2. 憑證與私鑰 ----------
def classify_pubkey(text):
    m = re.search(r"(ML-DSA-\d+|ML-KEM-\d+|SLH-DSA-[\w-]+)", text)
    if m:
        return m.group(1), "pqc", None
    if re.search(r"ED25519|ED448", text, re.I):
        return "Ed25519／Ed448", "vulnerable", None
    b = re.search(r"\((\d+) bit\)", text)
    bits = int(b.group(1)) if b else None
    curve = re.search(r"NIST CURVE:\s*(\S+)", text) or re.search(r"ASN1 OID:\s*(\S+)", text)
    if curve:
        return f"EC {curve.group(1)}", "vulnerable", bits
    if re.search(r"[Mm]odulus", text):
        return f"RSA-{bits}", "vulnerable", bits
    return "未知", "vulnerable", bits


def parse_not_after(s):
    try:
        return dt.datetime.strptime(" ".join(s.split()), "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None


def parse_cert(openssl, path=None, pem=None):
    out, rc = "", 1
    if pem is not None:
        rc, out = run([openssl, "x509", "-noout", "-text", "-fingerprint", "-sha256"], stdin=pem.encode())
    else:
        for fmt in ("PEM", "DER"):
            rc, out = run([openssl, "x509", "-in", str(path), "-inform", fmt, "-noout", "-text",
                           "-fingerprint", "-sha256"])
            if rc == 0:
                break
    if rc != 0:
        return None
    spki = out.split("Subject Public Key Info:")[-1].split("X509v3")[0]
    key_alg, key_status, bits = classify_pubkey(spki)
    sig = re.search(r"Signature Algorithm:\s*(\S+)", out)
    sig_alg = sig.group(1) if sig else "未知"
    if re.search(r"sha1|md5", sig_alg, re.I):
        sig_status = "broken"
    elif re.search(r"ML-DSA|SLH-DSA", sig_alg):
        sig_status = "pqc"
    else:
        sig_status = "vulnerable"
    na = re.search(r"Not After\s*:\s*(.+)", out)
    not_after = parse_not_after(na.group(1)) if na else None
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", out)
    return {"key_alg": key_alg, "key_status": key_status, "bits": bits, "sig_alg": sig_alg,
            "sig_status": sig_status, "not_after": not_after,
            "fingerprint": fp.group(1).replace(":", "")[:16] if fp else ""}


def cert_finding(c, location, kind="憑證"):
    notes = []
    if c["sig_status"] == "broken":
        prio, status = "P0", "broken"
        notes.append(f"簽章演算法 {c['sig_alg']} 已不安全")
    elif c["key_status"] == "pqc" and c["sig_status"] == "pqc":
        prio, status = "OK", "pqc"
    else:
        status = "vulnerable"
        long_lived = c["not_after"] is not None and c["not_after"].year >= 2030
        prio = "P1" if long_lived else "P2"
        if long_lived:
            notes.append("效期跨過 2030 年（TNFL 風險）")
    exp = c["not_after"].strftime("%Y-%m-%d") if c["not_after"] else "未知"
    notes.append(f"到期 {exp}")
    notes.append(ACTION[status])
    return {"kind": kind, "name": f"{c['key_alg']}／簽章 {c['sig_alg']}", "status": status,
            "priority": prio, "location": location, "lines": [], "note": "；".join(notes), "cert": c}


def parse_key(openssl, path):
    txt = path.read_bytes()[:MAX_BYTES].decode("latin-1")
    encrypted = "ENCRYPTED" in txt
    alg, status, bits = "未知（已加密，無法解析）", "vulnerable", None
    if not encrypted:
        rc, out = run([openssl, "pkey", "-in", str(path), "-passin", "pass:", "-noout", "-text_pub"])
        if rc == 0:
            alg, status, bits = classify_pubkey(out)
    return {"alg": alg, "status": status, "bits": bits, "encrypted": encrypted}


def scan_keys_certs(root, openssl):
    findings = []
    for p in walk(root):
        if p.suffix.lower() not in KEYCERT_EXT:
            continue
        head = p.read_bytes()[:MAX_BYTES].decode("latin-1")
        loc = rel(p, root)
        if "PRIVATE KEY-----" in head:
            k = parse_key(openssl, p)
            note = "私鑰以未加密檔案存放：建議移入 HSM／KMS 或加密保存" if not k["encrypted"] else "私鑰已加密"
            findings.append({"kind": "私鑰", "name": k["alg"], "status": "hygiene" if not k["encrypted"] else k["status"],
                             "priority": "P0" if not k["encrypted"] else "P2", "location": loc, "lines": [],
                             "note": note + f"；演算法狀態：{STATUS_TEXT[k['status']]}", "key": k})
        if "BEGIN CERTIFICATE" in head or p.suffix.lower() in (".der", ".cer", ".crt"):
            c = parse_cert(openssl, path=p)
            if c:
                findings.append(cert_finding(c, loc))
    return findings


def scan_keystores(root):
    """列出金鑰庫檔的位置。不讀內容、不嘗試密碼。"""
    findings = []
    for p in walk(root):
        ext = p.suffix.lower()
        if ext in KEYSTORE_EXT:
            findings.append({"kind": "金鑰庫檔", "name": f"{ext[1:].upper()} 金鑰庫（未解析）", "status": "hygiene",
                             "priority": "P2", "location": rel(p, root), "lines": [], "keystore": ext[1:],
                             "note": "通常有密碼保護，工具不解開。請人工確認裡面憑證與私鑰的演算法、到期日，"
                                     "以及檔案權限、密碼保管方式"})
    return findings


# ---------- 3. TLS 端點 ----------
def parse_target(t):
    """「主機:埠」→（連線位址, 主機名稱, 是否為 IP）。沒寫埠號時用 443；IPv6 要寫成 [2001:db8::1]:443。"""
    t = t.strip()
    if t.startswith("["):
        host, _, rest = t[1:].partition("]")
        port = rest[1:] if rest.startswith(":") and rest[1:].isdigit() else "443"
        return f"[{host}]:{port}", host, True
    host, sep, port = t.rpartition(":")
    if not sep or not port.isdigit():
        host, port = t, "443"
    is_ip = bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))
    return f"{host}:{port}", host, is_ip


def sni_for(target, sni):
    """要送出的網站名稱（SNI）：有指定 --sni 就用它；否則用端點的主機名稱；IP 位址不送（RFC 6066 不允許）。"""
    _, host, is_ip = parse_target(target)
    return sni or (None if is_ip else host)


def s_client(openssl, target, sni, extra):
    cmd = ([openssl, "s_client", "-connect", target] + (["-servername", sni] if sni else ["-noservername"])
           + ["-showcerts"] + extra)
    _, out = run(cmd, stdin=b"", timeout=15)
    m = re.search(r"^New, ([^,]+), Cipher is (\S+)", out, re.M)
    if not m or m.group(1) == "(NONE)":
        return None
    g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if g:
        group = g.group(1)
    else:  # 例如「Peer Temp Key: ECDH, prime256v1, 256 bits」→「ECDH prime256v1」（原本只取到 ECDH）
        tk = re.search(r"(?:Peer|Server) Temp Key:\s*([^\n]+)", out)
        group = re.sub(r",\s*\d+ bits\s*$", "", tk.group(1).strip()).replace(", ", " ") if tk else ""
    b = re.search(r"has read (\d+) bytes and written (\d+) bytes", out)
    pem = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", out, re.S)
    return {"protocol": m.group(1), "cipher": m.group(2), "group": group,
            "read": int(b.group(1)) if b else None, "written": int(b.group(2)) if b else None,
            "pem": pem.group(0) if pem else None}


def scan_tls(openssl, targets, sni):
    endpoints, findings = [], []
    for raw in targets:
        t = parse_target(raw)[0]
        name = sni_for(raw, sni)
        d = s_client(openssl, t, name, [])
        if d is None:
            findings.append({"kind": "TLS 端點", "name": t, "status": "hygiene", "priority": "P1",
                             "location": t, "lines": [],
                             "note": "無法連線：請確認網址、埠號、網路與授權範圍。郵件 587、多數資料庫這類"
                                     "要先用明文協商再加密的連線（STARTTLS），本工具不支援"})
            continue
        hybrid = s_client(openssl, t, name, ["-groups", "X25519MLKEM768"]) is not None
        legacy = s_client(openssl, t, name, ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"]) is not None
        ep = {"target": t, "sni": name or "（IP 位址，不送）", "protocol": d["protocol"], "cipher": d["cipher"],
              "default_group": d["group"],
              "hybrid_supported": hybrid, "tls11_accepted": legacy, "read": d["read"], "written": d["written"]}
        endpoints.append(ep)
        if legacy:
            findings.append({"kind": "TLS 端點", "name": "接受 TLS 1.1", "status": "broken", "priority": "P0",
                             "location": t, "lines": [], "note": "關閉 TLS 1.0／1.1（無悔作為）"})
        if hybrid:
            findings.append({"kind": "TLS 端點", "name": "金鑰交換支援 X25519MLKEM768", "status": "pqc",
                             "priority": "OK", "location": t, "lines": [], "note": "已啟用 PQC 混合模式"})
        else:
            findings.append({"kind": "TLS 端點", "name": f"金鑰交換只用 {d['group'] or '傳統群組'}",
                             "status": "vulnerable", "priority": "P1", "location": t, "lines": [],
                             "note": "對外通路受 HNDL 影響：啟用 X25519MLKEM768 混合模式"})
        if d["pem"]:
            c = parse_cert(openssl, pem=d["pem"])
            if c:
                f = cert_finding(c, t, kind="TLS 端點憑證")
                if f["status"] == "vulnerable":
                    f["priority"] = "P2"
                    f["note"] = "伺服器憑證仍為傳統簽章；瀏覽器支援 ML-DSA 憑證後再遷移（TNFL）"
                findings.append(f)
    return endpoints, findings


# ---------- CBOM 與報告 ----------
def slug(s):
    return re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower() or "item"


def build_cbom(findings, endpoints, scope, counts):
    comps, algs = [], {}
    for f in findings:
        if f["kind"] == "程式碼／設定":
            a = algs.setdefault(f["name"], {"f": f, "occ": []})
            a["occ"] += [{"location": f["location"], "line": ln} for ln in f["lines"]]
    for name, a in algs.items():
        f = a["f"]
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/algorithm/{slug(name)}", "name": name,
                      "cryptoProperties": {"assetType": "algorithm",
                                           "algorithmProperties": {"primitive": f["primitive"],
                                                                   "nistQuantumSecurityLevel": f["level"]}},
                      "evidence": {"occurrences": a["occ"]},
                      "properties": [{"name": "pqclab:status", "value": f["status"]}]})
    for i, f in enumerate(x for x in findings if "cert" in x):
        c = f["cert"]
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/certificate/{i}-{c['fingerprint']}",
                      "name": f"certificate {c['fingerprint']}",
                      "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                          "certificateFormat": "X.509",
                          "notValidAfter": c["not_after"].strftime("%Y-%m-%dT%H:%M:%SZ") if c["not_after"] else None}},
                      "evidence": {"occurrences": [{"location": f["location"]}]},
                      "properties": [{"name": "pqclab:publicKeyAlgorithm", "value": c["key_alg"]},
                                     {"name": "pqclab:signatureAlgorithm", "value": c["sig_alg"]},
                                     {"name": "pqclab:status", "value": f["status"]}]})
    for i, f in enumerate(x for x in findings if "key" in x):
        k = f["key"]
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/private-key/{i}", "name": f"private key {i}",
                      "cryptoProperties": {"assetType": "related-crypto-material",
                                           "relatedCryptoMaterialProperties": {"type": "private-key", "size": k["bits"],
                                                                               "format": "PEM"}},
                      "evidence": {"occurrences": [{"location": f["location"]}]},
                      "properties": [{"name": "pqclab:algorithm", "value": k["alg"]},
                                     {"name": "pqclab:encrypted", "value": str(k["encrypted"]).lower()}]})
    for i, f in enumerate(x for x in findings if "keystore" in x):
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/keystore/{i}", "name": f"keystore {i}",
                      "cryptoProperties": {"assetType": "related-crypto-material",
                                           "relatedCryptoMaterialProperties": {"type": "unknown", "format": f["keystore"]}},
                      "evidence": {"occurrences": [{"location": f["location"]}]},
                      "properties": [{"name": "pqclab:status", "value": "not-parsed"}]})
    for e in endpoints:
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/protocol/tls-{slug(e['target'])}",
                      "name": f"TLS {e['target']}",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                          "type": "tls", "version": e["protocol"].replace("TLSv", ""),
                          "cipherSuites": [{"name": e["cipher"]}]}},
                      "properties": [{"name": "pqclab:sni", "value": e.get("sni", "")},
                                     {"name": "pqclab:negotiatedGroup", "value": e["default_group"]},
                                     {"name": "pqclab:hybridSupported", "value": str(e["hybrid_supported"]).lower()},
                                     {"name": "pqclab:tls11Accepted", "value": str(e["tls11_accepted"]).lower()}]})
    summary = {"counts": counts, "endpoints": endpoints}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {"timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "tools": {"components": [{"type": "application", "name": "pqc-lab cbom_scan.py",
                                                   "version": TOOL_VERSION}]},
                         "properties": [{"name": "pqclab:scope", "value": scope},
                                        {"name": "pqclab:summary", "value": json.dumps(summary, ensure_ascii=False)}]},
            "components": comps}


def load_summary(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    for p in data.get("metadata", {}).get("properties", []):
        if p["name"] == "pqclab:summary":
            return json.loads(p["value"])
    return {"counts": {}, "endpoints": []}


def yes_no(v):
    return "是" if v else "否"


def render_report(findings, endpoints, counts, scope, cbom_name, compare=None):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    L = [f"# 密碼資產盤點報告", "",
         f"- 掃描時間：{now}",
         f"- 掃描範圍：{scope}",
         f"- 工具：pqc-lab cbom_scan.py {TOOL_VERSION}（Python 標準函式庫＋本機 OpenSSL）",
         f"- 完整清單（CBOM，CycloneDX 1.6）：`{cbom_name}`", "",
         "## 總覽", "", "| 優先 | 意義 | 項目數 |", "|---|---|---|"]
    for p in PRIORITY_ORDER:
        L.append(f"| {p} | {PRIORITY_TEXT[p]} | {counts.get(p, 0)} |")
    if compare:
        L += ["", "## 與前次盤點比較", "", "| 優先 | 前次 | 本次 |", "|---|---|---|"]
        for p in PRIORITY_ORDER:
            L.append(f"| {p} | {compare['counts'].get(p, 0)} | {counts.get(p, 0)} |")
        L += ["", "| 端點 | 前次協商群組 | 本次協商群組 | 前次接受 TLS 1.1 | 本次接受 TLS 1.1 |", "|---|---|---|---|---|"]
        before = {e["target"]: e for e in compare.get("endpoints", [])}
        for e in endpoints:
            b = before.get(e["target"], {})
            L.append(f"| {e['target']} | {b.get('default_group', '-')} | {e['default_group']} | "
                     f"{yes_no(b.get('tls11_accepted'))} | {yes_no(e['tls11_accepted'])} |")
    L += ["", "## 待處理清單（依優先順序）", "",
          "| 優先 | 類型 | 資產 | 位置 | 狀態 | 說明與建議 |", "|---|---|---|---|---|---|"]
    for p in PRIORITY_ORDER:
        for f in sorted((x for x in findings if x["priority"] == p), key=lambda x: (x["kind"], x["location"])):
            loc = f["location"] + (":" + ",".join(map(str, f["lines"])) if f["lines"] else "")
            L.append(f"| {p} | {f['kind']} | {f['name']} | `{loc}` | {STATUS_TEXT[f['status']]} | {f['note']} |")
    if endpoints:
        L += ["", "## TLS 端點測試", "",
              "| 端點 | 送出的網站名稱（SNI） | 通訊協定 | 預設協商群組 | 支援 PQC 混合 | 接受 TLS 1.1 | 握手讀取／寫入 (bytes) |",
              "|---|---|---|---|---|---|---|"]
        for e in endpoints:
            L.append(f"| {e['target']} | {e.get('sni', '-')} | {e['protocol']} | {e['default_group']} | "
                     f"{yes_no(e['hybrid_supported'])} | {yes_no(e['tls11_accepted'])} | {e['read']}／{e['written']} |")
    L += ["", "## 排序規則", "",
          "- P0：SHA-1、MD5、3DES、RC4、TLS 1.0／1.1、SHA-1 簽章憑證、未加密的私鑰檔",
          "- P1：對外 TLS 端點未啟用混合模式（HNDL）；RSA／ECC 憑證效期跨過 2030 年（TNFL）",
          "- P2：程式碼中的 RSA、ECDSA、ECDH、DH、DSA、Ed25519、X25519（含以函式庫呼叫的 Solana／NaCl Ed25519、"
          "Ethereum／Bitcoin secp256k1）；其他 RSA／ECC 憑證；金鑰庫檔（未解析，需人工確認）",
          "- P3：AES-128 等量子強度減半的演算法",
          "", "## 限制", "",
          "- 規則比對會有誤判與漏判，結果需人工確認",
          "- 看不到 HSM、KMS、網通設備與第三方服務內部，需搭配廠商報表與問卷",
          "- TLS 端點只測直接加密的連線（HTTPS、IMAPS 等）；要先用明文協商再加密的（STARTTLS：郵件 587、多數資料庫）不支援",
          "- 金鑰庫檔（.pfx、.p12、.jks 等）只列位置，不解開；封閉的商用程式（只有執行檔）掃不到裡面的演算法",
          "- 為了保密，本報告不列程式碼片段與憑證主體名稱"]
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser(description="PQC 密碼資產盤點：程式專案、憑證與金鑰檔、TLS 端點")
    ap.add_argument("--path", required=True, help="要掃描的資料夾")
    ap.add_argument("--tls", action="append", default=[], help="要測試的 TLS 端點「主機:埠」（沒寫埠號用 443），可重複")
    ap.add_argument("--sni", default=None,
                    help="所有端點都送這個網站名稱；不指定時用每個端點自己的主機名稱（IP 位址則不送）")
    ap.add_argument("--openssl", default=os.environ.get("OPENSSL", "openssl"))
    ap.add_argument("--cbom", required=True, help="CBOM 輸出路徑（JSON）")
    ap.add_argument("--report", required=True, help="報告輸出路徑（Markdown）")
    ap.add_argument("--compare", help="前次 CBOM，用來產生前後比較")
    a = ap.parse_args()

    root = Path(a.path).resolve()
    findings = scan_sources(root) + scan_keys_certs(root, a.openssl) + scan_keystores(root)
    endpoints, tls_findings = scan_tls(a.openssl, a.tls, a.sni)
    findings += tls_findings
    counts = {p: sum(1 for f in findings if f["priority"] == p) for p in PRIORITY_ORDER}
    scope = (f"{root.name}/（程式碼、設定、憑證、私鑰、金鑰庫檔）"
             + (f"＋TLS 端點 {', '.join(e['target'] for e in endpoints) or ', '.join(a.tls)}" if a.tls else ""))

    cbom = build_cbom(findings, endpoints, scope, counts)
    Path(a.cbom).write_text(json.dumps(cbom, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n")
    compare = load_summary(a.compare) if a.compare else None
    Path(a.report).write_text(render_report(findings, endpoints, counts, scope, Path(a.cbom).name, compare),
                              encoding="utf-8", newline="\n")
    print("盤點完成：" + "、".join(f"{p} {counts[p]} 項" for p in PRIORITY_ORDER))


if __name__ == "__main__":
    main()
