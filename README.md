# pqc-scanner：PQC（後量子密碼）加密資產盤點工具

要把系統換成抗量子加密，第一步是知道「哪裡用了哪一種加密」。這組工具會掃描程式專案、整台 Windows 電腦的連網軟體與金鑰，以及 Python 自動化排程，產生國際格式的加密資產清單（CBOM，CycloneDX 1.6）和中文報告，並依風險排出處理順序（P0～P3）。

它會**實際連線量測**軟體真正協商出來的金鑰交換（例如 `X25519` 或抗量子混合式 `X25519MLKEM768`），不只看版本猜測。

- 只用 Python 標準函式庫，不需要安裝第三方套件，方便審查
- 只讀取，不修改任何系統設定
- 執行整台電腦盤點前，會先比對工具本身的雜湊（`MANIFEST.sha256`），不符就停止

## 三支掃描器

| 掃描器 | 掃什麼 | 產出 |
|---|---|---|
| `pc/pc_scan.py` | 整台電腦：連網軟體（OpenSSL、Windows 內建 curl、Git、Python、Node.js、Java、Docker、Chrome、Edge、ssh）實測金鑰交換；SSH／GPG 金鑰、Windows 個人憑證；Git、SSH、瀏覽器政策等設定；**Windows 版本與 Schannel 能不能用 ML-KEM**；BitLocker（讀你提供的輸出） | `evidence/pc-<時間>/`：`02_report.md`（中文報告）、`01_cbom.json`（CBOM）、`01_inventory.json`（原始資料）、`SHA256SUMS` |
| `tools/cbom_scan.py` | 程式專案：28 種原始碼與設定檔、`package.json`、`requirements.txt` 比對 19 條演算法規則；憑證與私鑰檔（用 openssl 解析）；金鑰庫檔（`.pfx`、`.p12`、`.jks` 等，只列位置、不解開）；指定的 TLS 端點，例如網站、SaaS、ERP／CRM 的網址（是否支援 X25519MLKEM768、是否還接受 TLS 1.1、伺服器憑證） | 你指定的 CBOM（JSON）與報告（Markdown） |
| `pc/py_inventory.py` | Python：所有直譯器（官方、uv、PATH、WSL）與虛擬環境；Windows 排程裡每一支用 Python 的工作（用哪個 Python、連網套件、外部網域、敏感度）；正在執行的 Python 程序 | `evidence/pc-python-<時間>/`：`03_report.md`、`01_interpreters.json`、`02_tasks.json`、`SHA256SUMS` |

## 需求

- Windows 10／11 或 Windows Server（`pc_scan.py`、`py_inventory.py` 會讀 Windows 設定與排程；`cbom_scan.py` 在其他系統也能用）
- Python 3.10 以上（實測 3.12）
- Git for Windows：用 **Git Bash** 執行，它提供 `bash`、`openssl`、`ssh`
- OpenSSL 3.5 以上：量測混合式 ML-KEM 需要（Git for Windows 新版內附）
- 選用：JDK（有 `javac` 才能實測各個 Java 執行環境）、Node.js、WSL

## 使用方式

### 整體流程

```mermaid
flowchart TD
    A["下載 pqc-scanner<br/>git clone 或 Download ZIP"] --> B["開啟 Git Bash<br/>cd /d/pqc-scanner"]
    B --> C{"要掃什麼？"}
    C -->|整台電腦| D["bash pc/run_pc_check.sh"]
    C -->|單一程式專案| P["tools/cbom_scan.py"]
    C -->|Python 排程| Q["pc/py_inventory.py"]
    D --> E{"工具雜湊和<br/>MANIFEST.sha256 相同？"}
    E -->|否| F["停止<br/>檢查檔案是否被改、<br/>換行是否變成 CRLF"]
    E -->|是| G["pc/pc_scan.py 盤點<br/>連網軟體實測<br/>金鑰與憑證、設定<br/>Windows 與 Schannel"]
    G -.->|有指定程式專案時一起掃| P
    G --> H["evidence/pc-時間/<br/>02_report.md"]
    P --> H2["你指定的<br/>報告與 CBOM"]
    Q --> H3["evidence/pc-python-時間/<br/>03_report.md"]
    H --> I["人工判讀<br/>排除誤判"]
    H2 --> I
    H3 --> I
    I --> J["依 P0 → P1 → P2 → P3<br/>順序處理"]
    J --> K["升級或改設定後重跑<br/>加 --compare 看前後差異"]
    K -.-> C
```

### 第一次使用：在 Git Bash 裡進到本專案資料夾

所有指令都要在 **Git Bash** 這個終端機裡執行。Git Bash 是安裝 Git for Windows 時一起裝的。不能用 PowerShell 或「命令提示字元」：`run_pc_check.sh` 是 bash 腳本，而且要用到 Git Bash 附的 `openssl`、`ssh`。

1. **下載**（只要做一次）。在 Git Bash 執行下面兩行，或在 GitHub 頁面按「Code → Download ZIP」下載後解壓縮（解壓縮出來的資料夾叫 `pqc-scanner-main`，下面的路徑要跟著改）：
   ```bash
   cd /d/                      # 想放在哪個磁碟或資料夾就先切過去
   git clone https://github.com/xxx69579575-pixel/pqc-scanner.git
   ```
2. **開啟 Git Bash**，兩種方法任選一種：
   - 開始功能表搜尋「Git Bash」。
   - 在檔案總管打開 `pqc-scanner` 資料夾，在空白處按右鍵 →「顯示更多選項」（Windows 11）→「Open Git Bash here」。這樣開好就已經在資料夾裡，可以跳過第 3 步。
3. **切換到本專案資料夾**。Git Bash 的路徑寫法和 Windows 不同：`D:\pqc-scanner` 要寫成 `/d/pqc-scanner`，用斜線 `/`，磁碟代號小寫、前面加 `/`：
   ```bash
   cd /d/pqc-scanner
   ```
4. **確認位置**：提示字元那一行會顯示 `/d/pqc-scanner`（用 git clone 下載的，後面還會有 `(main)`）。輸入 `ls` 應該看得到 `pc`、`tools`、`README.md`。
5. **執行**（見下一段）。整台電腦盤點時，畫面可能幾分鐘沒有動靜，這是正常的，不要關掉。跑完最後一行會出現：
   ```
   盤點完成：evidence/pc-<日期>-<時間>　P0 … 項、P1 … 項、P2 … 項、P3 … 項、OK … 項
   ```
6. **看結果**：用檔案總管打開 `evidence\pc-<日期>-<時間>\`，`02_report.md` 是中文報告，用記事本或 VS Code 都能開。這個資料夾不會被 git 上傳，但內容是機密（見「注意事項」）。

常見問題：

- 出現「腳本與 MANIFEST.sha256 不符，停止執行」：工具檔案被改過，或換行被轉成 CRLF。用 `git status` 看哪個檔案被改；如果是自己改的，照「注意事項」第 4 點重新產生雜湊。
- 出現 `No such file or directory`：通常是沒有進到本專案資料夾，回到第 3 步。
- 出現 `python: command not found`：沒有安裝 Python，或安裝時沒有勾選「Add python.exe to PATH」。

### 各種用法

以下指令都在 Git Bash、本專案資料夾內執行。

```bash
# 1. 整台電腦（約 5 分鐘：找 Java 要走訪資料夾，每個軟體都要實際連線一次）
bash pc/run_pc_check.sh

# 一起掃程式專案（可重複 --project）
bash pc/run_pc_check.sh --project D:/my-project --project D:/another-project

# 和前一次比較（軟體更新後重跑，看哪些變成抗量子）
bash pc/run_pc_check.sh --compare evidence/pc-<前次時間>/01_inventory.json

# 加上 BitLocker：先用「系統管理員」PowerShell 產生狀態檔（只有加密狀態，不含復原金鑰）
#   manage-bde -status C: > $env:USERPROFILE\Desktop\bitlocker.txt
bash pc/run_pc_check.sh --bitlocker-file "C:/Users/<你>/Desktop/bitlocker.txt"

# 2. 只掃一個程式專案，並測試一個 TLS 端點（可重複 --tls；--compare 帶入前次 CBOM）
python -I -X utf8 tools/cbom_scan.py --path D:/my-project --tls example.com:443 \
  --cbom out/cbom.json --report out/report.md

# 只測幾個網址（例如公司用的 SaaS）：--path 給一個空資料夾即可；沒寫埠號時用 443
mkdir -p out/empty
python -I -X utf8 tools/cbom_scan.py --path out/empty --tls erp.example.com --tls crm.example.com:8443 \
  --cbom out/saas.json --report out/saas.md

# 3. Python 直譯器與排程（--venv-root 指定去哪裡找虛擬環境，可重複）
python -I -X utf8 pc/py_inventory.py --venv-root D:/ --venv-root C:/Users/<你>
```

### 匯入端點證據（選用）

`py_inventory.py --endpoint-evidence <檔案>` 可以匯入你另外量測的結果，報告會區分「握手探測」和「正式執行時的實測」。檔案是 JSON 陣列，每筆欄位：

```json
[{"task_path": "\\", "task": "MyTask", "endpoint": "api.telegram.org", "scope": "production",
  "observed_at": "2026-12-05T23:55:00+08:00", "kex": "X25519MLKEM768", "evidence": "量測方式或紀錄檔名稱"}]
```

`scope` 只能是 `production` 或 `probe`；`observed_at` 要含時區；`endpoint` 要寫網域（不能是 IP）；`signature` 選填。同一個排程與網域有多筆時，取最新的一筆。

### 跑測試

```bash
python -I -X utf8 tests/test_windows_schannel.py            # 只用假資料，不連網、不讀系統
python -I -X utf8 tests/test_windows_schannel.py --this-pc  # 另外唯讀這台電腦的版本與 Schannel 設定
python -I -X utf8 tests/test_cbom_scan.py                   # TLS 網站名稱（SNI）、網址拆解、金鑰庫檔偵測（不連網）
```

## 怎麼看結果

| 等級 | 意思 | 典型例子 | 建議做法 |
|---|---|---|---|
| P0 | 立即處理：現在就不安全，或基本管理問題 | SHA-1、MD5、3DES、RC4、TLS 1.0／1.1；沒有密碼保護的私鑰 | 立即汰換 |
| P1 | 優先遷移：傳送長期敏感資料的連線還沒用 PQC（先存後解的風險） | 對外連線還是 X25519；效期跨過 2030 年的 RSA／ECC 憑證 | 先啟用 X25519MLKEM768 混合模式 |
| P2 | 規劃遷移：擋不住量子電腦 | RSA、ECDSA、ECDH、DH、Ed25519、X25519 | 改用 ML-KEM／ML-DSA，過渡期用混合模式 |
| P3 | 例行升級：已有部分保護，或量子會讓強度減半 | AES-128；非 NIST 標準的 sntrup761 | 併入例行升級 |
| OK | 已抗量子 | ML-KEM、ML-DSA、SLH-DSA、X25519MLKEM768、mlkem768x25519 | 維持，持續關注標準 |

每一筆都會標明是**實測**還是**依版本推定**（瀏覽器、Docker 只能推定）。

## Windows 版本與 Schannel ML-KEM

PowerShell、Windows 內建 curl、.NET 程式、遠端桌面等，都用 Windows 內建的加密元件 Schannel。微軟已推出 Schannel 的混合 ML-KEM（`X25519_MLKEM768`），但**出廠是關閉的**，而且只有部分版本有：

| Windows 版本 | Schannel ML-KEM |
|---|---|
| Windows 11 24H2、25H2（需 2026-05-26 以後的累積更新 KB5089573） | 有，預設關閉 |
| Windows 11 26H1（KB5095091）以後 | 有，預設關閉 |
| Windows Server 2025（KB5099536） | 有，預設關閉 |
| Windows 11 23H2 以前、Windows 10、Windows Server 2022 以前 | 沒有 |

`pc_scan.py` 會判斷成四種：**已開啟**、**版本支援、尚未開啟**、**版本不支援**、**無法判定**，並在報告的「C2」一段寫出下一步。

自己開啟（需要系統管理員 PowerShell；**請先備份、先在非正式環境測試**，開啟後會影響所有使用 Schannel 的程式）：

```powershell
Get-TlsEccCurve                                    # 先記下原本的清單
reg export "HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002" schannel-backup.reg
Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0
Get-TlsEccCurve                                    # 確認 X25519_MLKEM768 排第一
# 還原
Disable-TlsEccCurve -Name X25519_MLKEM768
```

只有對方也支援、而且是 TLS 1.3 時才會用上 ML-KEM；對方不支援時會自動退回 X25519。Chrome、Edge、Python 3.13、Node.js 這類自帶加密程式庫的軟體，不受 Windows 版本影響。

## ERP、CRM、SaaS 怎麼掃

這組工具能掃到哪裡，要看系統放在哪裡、你拿得到什麼：

| 情況 | 能掃什麼 | 用哪支 | 掃不到（要另外處理） |
|---|---|---|---|
| SaaS 雲端服務（雲端 ERP／CRM、Microsoft 365 等） | 從外面測它的網址與 API：是否支援 X25519MLKEM768、是否還接受 TLS 1.1、伺服器憑證的演算法與到期日 | `cbom_scan.py --tls` | 廠商內部：資料庫加密、金鑰管理、備份、服務之間的連線。請廠商提供 PQC 遷移規劃 |
| 公司自建的 ERP／CRM（地端伺服器） | ① 網頁與 API 端點（同上）② 有原始碼或看得到安裝資料夾時，掃程式碼與設定檔裡的 RSA、SHA-1、MD5、3DES 等，以及憑證、私鑰、金鑰庫檔 | `cbom_scan.py --tls`、`--path` | 封閉的商用程式（只有 .exe／.dll／.jar）；資料庫本身的加密設定；金鑰庫裡面的內容；要先用明文協商再加密的連線（STARTTLS） |
| 員工電腦（連 ERP／CRM 的那一端） | 瀏覽器、Windows 內建加密（Schannel）、各軟體是否用 ML-KEM | `pc_scan.py` | 只支援 Windows |

連線要真的用上抗量子加密，**伺服器和用戶端兩邊都要支援**，所以兩邊都要掃。

做法：

1. 列出公司在用的系統網址（登入頁、API 網址），各寫一個 `--tls`，一次測完，例如：
   ```bash
   python -I -X utf8 tools/cbom_scan.py --path out/empty \
     --tls erp.example.com --tls crm.example.com --tls api.example.com:8443 \
     --cbom out/saas.json --report out/saas.md
   ```
   工具會自動送出每個網址自己的網站名稱（SNI）；報告的「TLS 端點測試」表會列出送出的名稱。只有測 IP 位址、但要以某個網域的身分連線時，才需要加 `--sni 網域`（所有端點都會用這個名稱）。
2. 地端系統若有原始碼、客製模組或安裝資料夾，用 `--path` 掃（可加 `--compare` 和前次比較）。
3. 員工電腦跑 `bash pc/run_pc_check.sh`。
4. 掃不到的部分，請廠商回覆 PQC 遷移時程與做法（例如何時支援 X25519MLKEM768、憑證何時換成抗量子簽章）。

**只掃自己的系統，或已取得系統擁有者同意的系統。** TLS 測試只做加密握手、不送資料、每個網址約連 3 次，負擔很小，但對別人的系統做任何測試前，仍應先取得同意。

## 注意事項

1. **結果是機密資料**：報告會列出弱點、金鑰位置、憑證編號、排程名稱，等於一張攻擊地圖。
   - 結果都寫在 `evidence/`，已列在 `.gitignore`，**不要提交到 git、不要公開分享**。
   - 要給別人或 AI 工具看之前，先去掉帳號、主機名稱、路徑等識別資訊。
2. **會對外連線**：
   - `pc_scan.py`、`py_inventory.py` 會讓各個軟體連 Cloudflare 的公開檢測網址 `https://www.cloudflare.com/cdn-cgi/trace`，只取回 `kex`（金鑰交換）和 `tls`（協定版本）兩個欄位，不記錄 IP。
   - `cbom_scan.py` 只連你用 `--tls` 指定的端點。只測自己的系統，或已取得擁有者同意的系統。
3. **會讀哪些東西**：
   - SSH 金鑰（`~/.ssh`、WSL 各發行版的 `~/.ssh`）、GPG 金鑰、Windows 個人憑證：只記演算法、長度、到期日、有沒有密碼，**不讀金鑰內容**。
   - 找 Java 時會走訪 Program Files、使用者資料夾、ProgramData、`D:\` 等位置（有深度限制）。
   - Windows 版本只讀登錄檔的版本欄位，**不讀電腦名稱、使用者名稱**。
   - 排程與程序只取執行檔與腳本檔名；網址只記網域，不記路徑和查詢字串（避免帶出通知網址裡的權杖）。
4. **工具雜湊檢查**：`run_pc_check.sh` 執行前會比對 `MANIFEST.sha256`。自己修改並審查過程式後，要重新產生：
   ```bash
   sha256sum pc/pc_scan.py pc/py_inventory.py pc/run_pc_check.sh pc/Trace.java tools/cbom_scan.py | sed 's/  / */' > MANIFEST.sha256
   ```
5. **行尾要保持 LF**：`.gitattributes` 已設定。若被轉成 CRLF，雜湊比對會失敗，`bash` 也可能執行錯誤。
6. **需要人工判讀**：`cbom_scan.py` 用規則比對，會誤判（註解、範本、第三方原始碼），也可能漏判。工具負責不漏，人負責判斷。
7. **需要系統管理員的項目**：BitLocker 狀態要自己用管理員權限產生輸出檔；開啟 Schannel ML-KEM 也要管理員。掃描器本身用一般權限執行即可。
8. **連線是否真的用上 PQC，也取決於對方伺服器**。這組工具能量測、能探測，但無法替對方升級。

## 限制

- 只掃本機；遠端主機要把工具放到那台執行。
- TLS 端點只測直接加密的連線（HTTPS、IMAPS 等）；要先用明文協商再加密的（STARTTLS：郵件 587、多數資料庫連線）不支援。
- 金鑰庫檔（`.pfx`、`.p12`、`.jks` 等）只列出位置，不解開；封閉的商用程式掃不到裡面用的演算法。
- 看不到硬體安全模組（HSM）、網通設備、第三方服務的內部。
- 瀏覽器與 Docker 依版本推定，未逐一實測。
- Windows 是否已裝特定累積更新，只依 build 號碼推定；Schannel 實際有沒有用上 ML-KEM，以「Windows 內建 curl（Schannel）」那一列的實測為準。
- 只檢查 `~/.ssh`、WSL 的 `~/.ssh`、GPG 與 Windows 使用者個人憑證；其他位置的金鑰檔（例如下載資料夾的 `.pfx`）不在範圍內，可用 `cbom_scan.py --path` 另外掃。
