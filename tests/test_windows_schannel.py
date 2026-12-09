"""pc_scan.py「Windows 版本與 Schannel ML-KEM」判定的測試。
預設只用假資料（不連網、不讀系統）；加 --this-pc 會再唯讀這台電腦的版本與 Schannel 清單（不印電腦名稱、使用者名稱）。
用法：python -I -X utf8 tests/test_windows_schannel.py [--this-pc]
"""
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "pc"))
import pc_scan as P  # noqa: E402

DEF = ["curve25519", "NistP256", "NistP384"]
MLKEM = ["X25519_MLKEM768"] + DEF


def W(build, disp="", typ="Client", curves=None, read=True):
    return {"available": True, "build": str(build), "ubr": 1, "display_version": disp, "edition": "x",
            "installation_type": typ, "schannel_curves": DEF if curves is None else curves, "schannel_curves_read": read}


ok = bad = 0


def check(name, cond, detail=""):
    global ok, bad
    ok, bad = (ok + 1, bad) if cond else (ok, bad + 1)
    print(f"  {'通過' if cond else '失敗'}｜{name}" + (f"｜{detail}" if detail and not cond else ""))


print("【1】假資料：版本名稱與判定")
CASES = [
    ("本機這種：Windows 11 26H2 已開啟", W(26300, "26H2", curves=MLKEM), "enabled", "Windows 11 26H2（build 26300.1，用戶端）"),
    ("Windows 11 24H2 未開", W(26100, "24H2"), "can_enable", "Windows 11 24H2（build 26100.1，用戶端）"),
    ("Windows 11 25H2 未開", W(26200, "25H2"), "can_enable", "Windows 11 25H2（build 26200.1，用戶端）"),
    ("Windows 11 23H2", W(22631, "23H2"), "unsupported", "Windows 11 23H2（build 22631.1，用戶端）"),
    ("Windows 10 22H2", W(19045, "22H2"), "unsupported", "Windows 10 22H2（build 19045.1，用戶端）"),
    ("Windows Server 2025 未開", W(26100, "24H2", "Server"), "can_enable", "Windows Server 2025（24H2，build 26100.1，伺服器）"),
    ("Windows Server 2025 已開", W(26100, "24H2", "Server", curves=MLKEM), "enabled", "Windows Server 2025（24H2，build 26100.1，伺服器）"),
    ("Windows Server 2022（雲端 Windows 主機這種）", W(20348, "21H2", "Server"), "unsupported", "Windows Server 2022（21H2，build 20348.1，伺服器）"),
    ("Windows Server 2019 Server Core", W(17763, "", "Server Core"), "unsupported", "Windows Server 2019（build 17763.1，伺服器）"),
    ("24H2 但讀不到 Schannel 清單", W(26100, "24H2", curves=[], read=False), "can_enable", "Windows 11 24H2（build 26100.1，用戶端）"),
    ("讀不到版本（不是 Windows）", {"available": False}, "unknown", "無法判定（不是 Windows，或讀不到版本）"),
    ("沒有 build 號碼", W("", ""), "unknown", "Windows（讀不到 build 號碼）"),
]
for name, w, want_st, want_label in CASES:
    st, note = P.classify_schannel(w)
    label = P.windows_label(w)
    check(f"{name} → {P.SCHANNEL_STATUS_TEXT[want_st]}", st == want_st, f"得到 {st}")
    check(f"{name} → 名稱「{want_label}」", label == want_label, f"得到「{label}」")

print("【2】假資料：說明文字")
check("版本支援但沒開 → 說明寫出開啟指令", "Enable-TlsEccCurve -Name X25519_MLKEM768" in P.classify_schannel(W(26100, "24H2"))[1])
check("版本不支援 → 說明寫要升到 Server 2025", "Windows Server 2025" in P.classify_schannel(W(20348, "21H2", "Server"))[1])
check("讀不到清單 → 說明開頭寫讀不到", P.classify_schannel(W(26100, "24H2", curves=[], read=False))[1].startswith("讀不到 Schannel"))
src = (LAB / "pc" / "pc_scan.py").read_text(encoding="utf-8")
check("舊的過時說明「要等微軟更新 Schannel，無法自行修改」已拿掉", "要等微軟更新 Schannel，無法自行修改" not in src)

print("【3】假資料：待處理清單、報告、CBOM")
GPG = {"keys": [], "gpg.format": "", "commit.gpgsign": ""}


def findings(win):
    return P.build_findings([], [], [], GPG, [], {}, {"provided": False}, [], win=win)


def row(F):
    r = [f for f in F if f["category"] == "Windows 系統"]
    return r[0] if len(r) == 1 else None


r = row(findings(W(26300, "26H2", curves=MLKEM)))
check("已開啟 → 待處理清單一列、優先 OK", r is not None and r["priority"] == "OK", str(r))
r = row(findings(W(20348, "21H2", "Server")))
check("Server 2022 → 優先 P2、現況含「版本不支援」", r is not None and r["priority"] == "P2" and "版本不支援" in r["current"], str(r))
check("沒傳 Windows 資料（舊呼叫方式）→ 不加這一列",
      row(P.build_findings([], [], [], GPG, [], {}, {"provided": False}, [])) is None)

base = {"time": "2026-12-09 20:30", "clients": [], "ssh_clients": [], "ssh_keys": [], "gpg": GPG,
        "windows_certs": [], "settings": {}, "bitlocker": {"provided": False}, "projects": []}
d = dict(base, windows=W(26300, "26H2", curves=MLKEM))
rep, _ = P.md_report(d, findings(d["windows"]), None)
check("報告開頭有「作業系統：Windows 11 26H2」", "- 作業系統：Windows 11 26H2（build 26300.1，用戶端）" in rep)
check("報告有 C2 段與判定「已開啟」", "## C2. Windows 版本與 Schannel 的 ML-KEM" in rep and "**已開啟**" in rep)
rep_old, _ = P.md_report(base, [], None)
check("舊的盤點資料（沒有 windows 欄）也能產生報告", "作業系統：無法判定" in rep_old)
bom = P.build_cbom(d, {})
comp = [c for c in bom["components"] if c["bom-ref"] == "crypto/protocol/tls-schannel-config"]
props = {p["name"]: p["value"] for p in comp[0]["properties"]} if comp else {}
check("CBOM 有 Schannel 設定一筆，狀態 enabled", props.get("pqclab:mlkemStatus") == "enabled", str(props))
check("CBOM 工具版本 0.2", bom["metadata"]["tools"]["components"][0]["version"] == "0.2")
check("讀不到版本時 CBOM 不加這一筆",
      not [c for c in P.build_cbom(dict(base, windows={"available": False}), {})["components"]
           if c["bom-ref"] == "crypto/protocol/tls-schannel-config"])

print(f"假資料測試：通過 {ok}／失敗 {bad}")
if "--this-pc" not in sys.argv:
    sys.exit(1 if bad else 0)

print("【4】這台電腦（唯讀：登錄檔版本＋Get-TlsEccCurve）")
w = P.windows_info()
st, note = P.classify_schannel(w)
print(f"  版本：{P.windows_label(w)}")
print(f"  版本代號欄 DisplayVersion：{w.get('display_version')}｜安裝類型：{w.get('installation_type')}｜版本別：{w.get('edition')}")
print(f"  Schannel 啟用群組：{', '.join(w.get('schannel_curves', [])) or '讀不到'}")
print(f"  判定：{P.SCHANNEL_STATUS_TEXT[st]}｜{note}")
r = row(findings(w))
print(f"  待處理清單這一列：{r['priority']}｜{r['current']}")
sys.exit(1 if bad else 0)
