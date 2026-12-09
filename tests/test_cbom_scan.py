"""cbom_scan.py 0.3 的離線測試：TLS 端點送出的網站名稱（SNI）、網址拆解、金鑰庫檔偵測。
不連網：把 openssl 呼叫換成假的，只檢查送出的參數與報告、CBOM 的內容。
用法：python -I -X utf8 tests/test_cbom_scan.py
"""
import sys
import tempfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))
import cbom_scan as C  # noqa: E402

ok = bad = 0


def check(name, cond, detail=""):
    global ok, bad
    ok, bad = (ok + 1, bad) if cond else (ok, bad + 1)
    print(f"  {'通過' if cond else '失敗'}｜{name}" + (f"｜{detail}" if detail and not cond else ""))


print("【1】網址拆解")
for raw, want in [("github.com:443", ("github.com:443", "github.com", False)),
                  ("www.salesforce.com", ("www.salesforce.com:443", "www.salesforce.com", False)),
                  ("erp.example.com:8443", ("erp.example.com:8443", "erp.example.com", False)),
                  ("192.0.2.10:443", ("192.0.2.10:443", "192.0.2.10", True)),
                  ("[2001:db8::1]:8443", ("[2001:db8::1]:8443", "2001:db8::1", True)),
                  ("[2001:db8::1]", ("[2001:db8::1]:443", "2001:db8::1", True))]:
    got = C.parse_target(raw)
    check(f"{raw} → 連線 {want[0]}、主機 {want[1]}、IP={want[2]}", got == want, str(got))

print("【2】要送出的網站名稱（SNI）")
check("網域：用自己的主機名稱", C.sni_for("www.salesforce.com:443", None) == "www.salesforce.com")
check("IP 位址：不送", C.sni_for("192.0.2.10:443", None) is None)
check("有指定 --sni：一律用指定的", C.sni_for("192.0.2.10:443", "erp.example.com") == "erp.example.com")

print("【3】scan_tls 實際送給 openssl 的參數（假的 openssl，不連網）")
CMDS = []
OK_OUT = ("New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n"
          "SSL handshake has read 3000 bytes and written 1600 bytes\n")


def fake_run(cmd, stdin=b"", timeout=15):
    CMDS.append(cmd)
    if "-tls1_1" in cmd:
        return 1, "no protocols available"
    if "fail.example.com:443" in cmd:
        return 1, ""
    return 0, OK_OUT


C.run = fake_run
eps, fs = C.scan_tls("openssl", ["www.salesforce.com", "192.0.2.10:8443"], None)


def args_for(target):
    return [c for c in CMDS if c[3] == target]


sf, ip = args_for("www.salesforce.com:443"), args_for("192.0.2.10:8443")
check("網域端點：沒寫埠號補成 :443", len(sf) == 3, str(len(sf)))
check("網域端點：三次連線都送 -servername www.salesforce.com",
      all(c[c.index("-servername") + 1] == "www.salesforce.com" for c in sf if "-servername" in c) and all("-servername" in c for c in sf))
check("IP 端點：三次連線都用 -noservername、不送名稱",
      all("-noservername" in c and "-servername" not in c for c in ip) and len(ip) == 3)
check("沒有任何連線送 localhost", not any("localhost" in c for c in CMDS))
check("端點資料記下送出的名稱", [e["sni"] for e in eps] == ["www.salesforce.com", "（IP 位址，不送）"], str([e.get("sni") for e in eps]))
check("支援 ML-KEM → OK、不接受 TLS 1.1",
      all(e["hybrid_supported"] and not e["tls11_accepted"] for e in eps)
      and sum(1 for f in fs if f["priority"] == "OK") == 2)

CMDS.clear()
C.scan_tls("openssl", ["www.salesforce.com", "192.0.2.10"], "erp.example.com")
check("有指定 --sni：所有連線都送 erp.example.com",
      all(c[c.index("-servername") + 1] == "erp.example.com" for c in CMDS) and all("-servername" in c for c in CMDS))

eps2, fs2 = C.scan_tls("openssl", ["fail.example.com"], None)
check("連不上 → P1，說明提到 STARTTLS 不支援",
      not eps2 and len(fs2) == 1 and fs2[0]["priority"] == "P1" and "STARTTLS" in fs2[0]["note"])

rep = C.render_report(fs, eps, {}, "測試", "x.json")
check("報告的 TLS 表有「送出的網站名稱（SNI）」欄", "送出的網站名稱（SNI）" in rep and "| www.salesforce.com:443 | www.salesforce.com |" in rep)
bom = C.build_cbom(fs, eps, "測試", {})
snis = [p["value"] for c in bom["components"] if c["bom-ref"].startswith("crypto/protocol/tls-")
        for p in c["properties"] if p["name"] == "pqclab:sni"]
check("CBOM 的 TLS 端點記下 SNI", snis == ["www.salesforce.com", "（IP 位址，不送）"], str(snis))
check("工具版本 0.3", C.TOOL_VERSION == "0.3")
for out, want in [("New, TLSv1.3, Cipher is X\nPeer Temp Key: ECDH, prime256v1, 256 bits\n", "ECDH prime256v1"),
                  ("New, TLSv1.2, Cipher is X\nServer Temp Key: X25519, 253 bits\n", "X25519"),
                  (OK_OUT, "X25519MLKEM768")]:
    C.run = lambda cmd, stdin=b"", timeout=15, o=out: (0, o)
    got = C.s_client("openssl", "a.example.com:443", "a.example.com", [])["group"]
    check(f"協商群組顯示完整：{want}", got == want, got)
C.run = fake_run

print("【4】金鑰庫檔偵測（假檔案，內容是亂數，不是真的金鑰庫）")
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "conf").mkdir()
    names = ["web" + ".pfx", "client" + ".P12", "conf/app" + ".jks", "conf/server" + ".keystore", "readme.txt"]
    for n in names:
        (root / n).write_bytes(b"\x00not-a-real-keystore\x01")
    ks = C.scan_keystores(root)
    locs = sorted(f["location"] for f in ks)
    check("4 個金鑰庫檔都列出（含大寫副檔名），readme.txt 不列",
          locs == sorted(["web.pfx", "client.P12", "conf/app.jks", "conf/server.keystore"]), str(locs))
    check("都是 P2、類型「金鑰庫檔」、說明寫不解開",
          all(f["priority"] == "P2" and f["kind"] == "金鑰庫檔" and "不解開" in f["note"] for f in ks))
    bom = C.build_cbom(ks, [], "測試", {})
    check("CBOM 有 4 筆金鑰庫", sum(1 for c in bom["components"] if c["bom-ref"].startswith("crypto/keystore/")) == 4)
    check("不會被當成憑證或私鑰去解析", C.scan_keys_certs(root, "openssl") == [])

print(f"測試：通過 {ok}／失敗 {bad}")
sys.exit(1 if bad else 0)
