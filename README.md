# Operation Enigma — Ransomware, Honeypot & Recovery Sandbox

An **educational Cryptography & Cyber Defense laboratory** built with **Java 21**, **Spring Boot 3.4.4**, **SQLite**, and a **100% offline Cyber Defense SOC Web Dashboard**.

Operation Enigma demonstrates, inside a strictly isolated and guarded sandbox folder:
1. **Hybrid Cryptographic Ransomware Mechanics** (`AES-256-GCM` file encryption + `RSA-2048 OAEP` ephemeral session-key wrapping + `SHA-256` integrity verification).
2. **Real-Time Honeypot Canary Defense** using Java NIO `WatchService` and **Shannon Entropy** anomaly detection ($H \ge 7.50$ bits/byte) to trip a kill-switch in milliseconds before victim files are encrypted.
3. **Verifiable Cryptographic Recovery** unwrapping the session key via RSA-2048 private key (PEM) and verifying every restored file bit-for-bit against its pre-incident `SHA-256` baseline.

> **Educational Safety Notice:** This project is strictly an academic sandbox. Every file operation is enforced by `SandboxGuard` and requires an active `.cryptosandbox` sentinel inside a validated, non-system directory containing at most 50 regular files.

---

## System Architecture

```text
+-----------------------------------------------------------------------------+
|  Offline Dark SOC Web Dashboard (http://localhost:8080/)                    |
|  index.html · dashboard.css · charts.js (HiDPI Canvas) · app.js (SSE/REST)  |
+-----------------------------+---------------------------+-------------------+
                              | REST (/api/sandbox/*)     | SSE (/api/sandbox/events)
+-----------------------------v---------------------------v-------------------+
|  SandboxApiController + ApiExceptionHandler (Spring Web MVC)                |
+-------+-------------------------+----------------------------+--------------+
        |                         |                            |
+-------v--------+       +--------v---------+         +--------v--------------+
| Workspace      |       | Attack &         |         | Honeypot Defense      |
| - SandboxGuard |       | Recovery Engine  |         | - WatchService        |
| - CanaryManager|       | - AttackSimulator|         | - EntropyAnalyzer     |
| - Demo Seeder  |       | - RecoveryService|         | - KillSwitch          |
+-------+--------+       +--------+---------+         | - SseEventHub         |
        |                         |                   +--------+--------------+
        +------------+------------+----------------------------+
                     |
           +---------v---------+             +--------------------------------+
           | CryptoService     |             | SqliteDatabase                 |
           | - AES-256-GCM     |             | - file_baselines (SHA-256, H0) |
           | - RSA-2048 OAEP   |             | - rsa_keys (demo key escrow)   |
           | - SHA-256         |             | - simulation_runs              |
           +-------------------+             | - honeypot_alerts              |
                                             +--------------------------------+
```

---

## Cryptographic Design

### 1. Hybrid Encryption (`AES-256-GCM` + `RSA-2048 OAEP`)
Each simulation run generates a fresh ephemeral **256-bit AES session key** and an **RSA-2048** keypair (`PKCS#8` private key / `X.509` public key in PEM format):
- **Symmetric File Encryption:** `AES/GCM/NoPadding` with a fresh 96-bit (`12`-byte) `SecureRandom` IV per file and a `128`-bit authentication tag.
- **Asymmetric Key Wrapping:** `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` (`SHA-256` digest + `MGF1(SHA-256)`) wraps the 32-byte AES key into Base64 stored in `simulation_runs` and `README_RANSOM_NOTE.txt`.
- **Zeroization:** In-memory AES key buffers and plaintext byte arrays are explicitly overwritten with zeroes (`Arrays.fill(..., (byte) 0)`) in `finally` blocks.

### 2. Binary `CSIM` File Envelope Format
Encrypted files are rewritten in-place using a deterministic binary envelope:

| Offset | Length | Field | Value / Description |
| :--- | :--- | :--- | :--- |
| `0` | `4` bytes | Magic Header | ASCII `CSIM` (`0x43 0x53 0x49 0x4D`) |
| `4` | `1` byte | Format Version | `0x01` |
| `5` | `12` bytes | GCM Nonce / IV | Unique `SecureRandom` 96-bit IV |
| `17` | `N + 16` bytes | Ciphertext + Tag | AES-256-GCM ciphertext followed by 128-bit GMAC tag |

### 3. Shannon Entropy & Byte Distribution Analysis
To distinguish normal plaintext edits from ransomware encryption, `EntropyAnalyzer` computes the byte-level **Shannon Entropy** over all $256$ possible byte values ($0\text{x}00$–$0\text{xFF}$):

$$H(X) = -\sum_{i=0}^{255} p(x_i)\,\log_2 p(x_i) \quad \text{where} \quad p(x_i) = \frac{\text{count}(x_i)}{N}$$

- **Structured Plaintext** (`.txt`, `.json`, `.csv`, `.java`, `.html`, `.md`, `.log`, `.svg`, `.bmp`): Bytes concentrate heavily in the Printable ASCII range (`0x20–0x7E`) or structured palettes, yielding **$H \approx 4.2\text{–}5.3\text{ bits/byte}$**.
- **AES-256-GCM Ciphertext:** Output bytes are computationally indistinguishable from a uniform random distribution across all 256 byte values, yielding **$H \approx 7.95\text{–}7.99\text{ bits/byte}$** (approaching the theoretical maximum of $8.00$).
- **Honeypot Decision Rule:**
  - **CRITICAL (`KillSwitch` tripped):** Triggered when a canary file's entropy reaches **$H \ge 7.50\text{ bits/byte}$**, when a `CSIM` header appears with an entropy jump $\Delta H \ge 2.00$, or when a canary is deleted.
  - **WARNING (no false positive):** Triggered when a canary is modified with normal plaintext ($H < 7.50$); logged as `NORMAL_EDIT_DETECTED` without interrupting operations.

### 4. Integrity Verification (`SHA-256`)
Before any attack, `SandboxWorkspaceService` hashes every file in the vault with `SHA-256` and stores the digest in SQLite (`file_baselines`). After RSA recovery, `RecoveryService` recomputes each file's `SHA-256` digest and confirms `expectedSha256 == actualSha256`.

---

## Safety Guardrails (`SandboxGuard`)

Before initializing or modifying any file, `SandboxGuard` enforces:
- **Sentinel Requirement:** Active operations require a `.cryptosandbox` sentinel file inside the sandbox directory.
- **Forbidden System & User Paths:** Rejects drive roots, project root, user home directory, `Windows`, `System32`, `Program Files`, `Program Files (x86)`, `ProgramData`, `AppData`, `Desktop`, `Documents`, `Downloads`, `OneDrive`, `.git`, and any directory containing `pom.xml`.
- **Traversal & Symlink Protection:** Rejects `..` path traversal segments and symbolic links, and canonicalizes paths before inspection.
- **Blast-Radius Cap:** Rejects any directory containing more than **50** regular files.

---

## Running & Testing (Windows)

### Prerequisites
- **Java 21** (JDK 21+)
- No external Node/CDN downloads required at runtime — the entire SOC dashboard runs **100% offline**.

### Start the Application
```powershell
.\mvnw.cmd spring-boot:run
```
Then open **[http://localhost:8080/](http://localhost:8080/)** in a modern browser (Edge, Chrome, or Firefox).

On startup, the application automatically initializes `./sandbox_vault`, seeds **9 realistic demo files + 3 alphabetically prioritized canary traps** (`!00_admin_keys.txt`, `00_buget.xlsx`, `_parole_banca.txt`), stores their `SHA-256` and entropy baselines in `./data/crypto_sandbox.db`, and arms the Java NIO `WatchService` monitor.

### Run the Automated Test Suite
```powershell
.\mvnw.cmd test
```
Runs all unit, crypto, honeypot, persistence, REST API, and static dashboard asset tests (fully isolated inside JUnit `@TempDir` directories).

---

## 4-Step Live Classroom Presentation Walkthrough

1. **Step 1 — Guardrails & False-Positive Resilience**
   - Click **Change Folder** → click **Test System Block (`C:\Windows\System32`)** to show `SandboxGuard` immediately rejecting protected OS directories (`HTTP 400`).
   - Close the modal and click **Test Normal Canary Edit**. Observe that appending normal plaintext to `!00_admin_keys.txt` keeps entropy low ($H \approx 4.6 < 7.50$), raising a **`WARNING`** in the Live SOC Console **without** tripping the kill-switch.

2. **Step 2 — Unprotected Baseline Attack (Honeypot OFF)**
   - Click **Reset Demo Sandbox**, toggle **Active Honeypot Defense** to **OFF**, and click **Launch Attack Simulation**.
   - Watch all **9/9** target files get encrypted in real time in the File Matrix and watch every bar in **Before vs. After Entropy** jump past the dashed red **`7.50 bits/byte`** threshold line to $\approx 7.98$.
   - Click any encrypted row (e.g., `contract_clienti_2026.txt`) to open **Byte Histogram (`0x00–0xFF`)** and show how `AES-256-GCM` flattened the ASCII spike into a uniform distribution across all 256 byte values.

3. **Step 3 — Active Honeypot Defense (Honeypot ON)**
   - Click **Reset Demo Sandbox**, toggle **Active Honeypot Defense** back to **ON** (planting the 3 canary traps alphabetically ahead of victim files), and click **Launch Attack Simulation**.
   - As soon as the simulator encrypts `!00_admin_keys.txt`, `WatchService` detects $H \ge 7.50$ and trips the `KillSwitch` in milliseconds — saving the remaining victim files (`SAVED BY HONEYPOT`) and logging the reaction time in the **Honeypot Reaction** KPI card and **Audit History**.

4. **Step 4 — Hybrid RSA-2048 OAEP Recovery & SHA-256 Proof**
   - Click **Ransom Note** to inspect `README_RANSOM_NOTE.txt` (showing `RUN_ID`, `KEY_ID`, and `WRAPPED_AES_KEY_BASE64`), then click **Open RSA Recovery Tool →**.
   - Click **Load Private Key from Demo Escrow** (optionally demonstrating **Download `.pem`** / **Upload `.pem` File**), then click **Decrypt & Verify SHA-256**.
   - Confirm **100% `ALL INTACT ✓`** in the per-file `SHA-256` verification table, see the File Matrix return to `RECOVERED ✓`, and click a recovered file to confirm its Byte Histogram snapped back into the Printable ASCII band (`0x20–0x7E`).
