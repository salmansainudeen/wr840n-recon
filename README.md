# TP-Link TL-WR840N (v6) — Recon & Login-Crypto Study

A beginner security-research writeup documenting **passive reconnaissance** and
**client-side login-crypto reverse engineering** of a TP-Link TL-WR840N router,
performed on a **self-owned, isolated lab device**. No exploitation was performed.

> ⚠️ **Scope / ethics.** Everything here was done against hardware I own, on an
> isolated network, for learning. Do not run any of this against devices or
> networks you do not own or lack written authorization to test. Published for
> educational purposes.

## Target

| Field | Value |
|---|---|
| Model | TL-WR840N |
| Hardware revision | v6 (`00000007`) |
| Firmware | `0.9.1 4.18 v0002.0 Build 231121 Rel.2977n` (built 2023-11-21) |
| Mgmt IP (lab) | 192.168.0.104 |

## Method & findings

All findings came from **reading** pages/JS and a handful of **benign HTTP
requests** (no payloads, no auth attempts).

| # | Finding | How obtained |
|---|---------|--------------|
| 1 | Model/rev/firmware identified | Admin page + version-comparison script |
| 2 | Most 2018-era CVEs likely patched on fw 4.18; two need manual verification | `wr840n_cve_check.py` |
| 3 | No `Server:` response header (stripped banner) | Header read |
| 4 | Server enforces a `Referer` check on static assets (403 without it) | Asset fetch |
| 5 | Login UI is JavaScript-rendered (`document.title = modelName`) | Login page source |
| 6 | Login uses **hybrid RSA-512 + AES-128-CBC**; credential proof is **unsalted MD5(user+pass)** | Reading `tpEncrypt.js` / `encrypt.js` |
| 7 | RSA public key (`ee`,`nn`) + rotating `seq` served **pre-auth** at `/cgi/getParm` | One benign POST |
| 8 | **Observation:** 512-bit RSA is cryptographically obsolete (noted, not attacked) | Key length from `nn` |

### CVEs reviewed (version-based, not confirmed by exploitation)

- **CVE-2018-11714** — auth bypass / config download (EDB-44781). Affected fw
  `≤ 0.9.1 4.16`; this unit runs 4.18 → **likely patched**.
- **CVE-2019-15060** — traceroute OS command injection → **verify manually**.
- **CVE-2018-15172** — buffer overflow via long `Authorization` header → **verify manually**.
- **CVE-2021-46122**, **CVE-2022-26639..26642** — target the **v6.20** revision →
  **not applicable** to this v6 unit.

## The login crypto (reconstructed)

1. Client fetches server RSA public key (`ee`,`nn`) and `seq` from `/cgi/getParm` (pre-auth).
2. `hash = MD5(username + password)` (unsalted).
3. Client generates a random AES-128 key + IV (16 decimal digits each).
4. Request body is **AES-128-CBC / PKCS7** encrypted → base64 (`data`).
5. A signature string `key=..&iv=..&h=<md5>&s=<seq+len>` is **RSA-512 / PKCS#1 v1.5**
   encrypted in 53-byte blocks, hex output, each block zero-padded to 128 hex chars (`sign`).
6. `data` + `sign` are what the firmware expects.

### The full login request (traced from `lib.js` + `login.html`)

`login.html`'s `doLogin()` fetches `/cgi/getParm`, configures the encryptor
(`setSeq` / `setRSAKey` / `setHash(user,pass)` / `genAESKey`), then queues a
`/cgi/login` action carrying `{username, password}`. `lib.js`'s `exe()`
serializes queued actions into TP-Link's request format and, when encryption is
on, POSTs to **`/cgi_gdpr`** (not `/cgi/login` directly).

**Inner body (AES plaintext)** — TP-Link's `[oid#stack#pStack]index,attrCount` format:

```
[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2
username=admin
password=admin
```

**Wire request** — the inner body is AES-encrypted into `data`, the RSA blob
into `sign`:

```
POST /cgi_gdpr HTTP/1.1
Host: 192.168.0.104
Referer: http://192.168.0.104/
Content-Type: text/plain

sign=<256 hex chars>
data=<base64 AES ciphertext>
```

`AESEncrypt(body, 1)` is used when the inner body contains `/cgi/login` (login
flag), otherwise `AESEncrypt(body, 0)`. After the request, `recordEncryptor()`
persists the AES key/seq/hash/RSA key to `localStorage`.

## Tools in this repo

### `wr840n_cve_check.py`
Passive, version-based CVE presence checker. Parses the firmware/hardware strings,
compares against a small CVE database, and prints verdicts
(`LIKELY PATCHED` / `VERIFY MANUALLY` / `NOT APPLICABLE` / `POTENTIALLY VULNERABLE`).
Optional `--fingerprint <ip>` does a single benign `GET`.

```bash
python3 wr840n_cve_check.py
python3 wr840n_cve_check.py --fingerprint 192.168.0.104
```

Sample output ([`sample_output/cve_check.txt`](sample_output/cve_check.txt)):

```text
[*] Hardware revision : v6
[*] Firmware version  : 4.18  (build 231121)
----------------------------------------------------------------------
CVE-2018-11714         LIKELY PATCHED (your firmware is newer)
                       └─ Auth bypass / config download via broken session handling (EDB-44781)
CVE-2019-15060         VERIFY MANUALLY (affected range unclear)
                       └─ OS command injection in traceroute function
CVE-2018-15172         VERIFY MANUALLY (affected range unclear)
                       └─ Buffer overflow via long Authorization HTTP header
CVE-2021-46122         NOT APPLICABLE  (different hardware revision)
CVE-2022-26639..26642  NOT APPLICABLE  (different hardware revision)
```

### `tp_login_crypto.py`
A faithful Python port of the router's client-side login crypto
(`tpEncrypt.js` + `encrypt.js`). It reproduces the browser's `data`/`sign`
generation and **prints** them — it does **not** submit a login. Requires the
`cryptography` package.

```bash
python3 tp_login_crypto.py 192.168.0.1   # pass the router IP (default 192.168.0.104)
```

A real live run against the lab unit (reads the live `getParm` key, generates
`data`/`sign`, submits nothing) is captured in
[`sample_output/login_crypto_live.txt`](sample_output/login_crypto_live.txt).

The live run fetches the RSA key from the router, so **`crypto_demo.py`** shows
the same crypto **offline** with a throwaway sample 512-bit key — proving the
port produces the right blobs (base64 AES `data`, 256-hex-char RSA `sign`) with
no device:

```bash
python3 crypto_demo.py
```

Sample output ([`sample_output/crypto_demo.txt`](sample_output/crypto_demo.txt)):

```text
[*] SAMPLE RSA key (generated locally, NOT the router's)
[*] ee  = 10001
[*] nn  = bf49ff370fc7d566e5140f386e628aea... (512 bits)
[*] seq = 123456789
----------------------------------------------------------------------
[*] AES key string : key=7283326995295411&iv=3077548210169392
[*] cred hash (MD5): f6fdffe48c908deb0f4c3bd36c032e72
[*] data (AES b64) : 6OBaOWrNM1zqmcRlt/IbUQ==
[*] sign (RSA hex) : 76b8d7a8eaf9ce84d7e59cc92535c3e3aac8df4bb7a2d370f6d417452fe3d8ab... (256 hex chars)
```

*(Note: `cryptography` won't **generate** keys below 1024 bits, but it will
**encrypt** with a loaded 512-bit key — which is how the firmware's obsolete
RSA-512 is used.)*

### `auth_bypass_test.py`
A **non-destructive** probe for the CVE-2018-11714-style *Referer*-based auth
bypass. It issues the same unauthenticated, read-only `ACT_GET` for device info
**twice** — once **with** a forged `Referer` header and once **without** — and
compares the two responses. If protected device info returns with no session,
the bypass is present; if both reads are rejected, the firmware is patched. It
only *reads* (`ACT_GET=1`): no credentials are submitted and nothing is written.

```bash
python3 auth_bypass_test.py              # defaults to 192.168.0.104
python3 auth_bypass_test.py 192.168.0.104
```

This operationalizes the manual check for **CVE-2018-11714** noted above — run it
against the self-owned lab unit to confirm whether the Referer bypass is present
or patched. The verdict line is one of:

```text
[!!] Device info returned WITHOUT login -> auth bypass PRESENT
[OK] Protected read was rejected -> auth bypass NOT present (patched)
```

> **Result — confirmed PRESENT on the lab unit (firmware `Build 220816 Rel.62641n`).**
> Without a `Referer` header the read is `403 Forbidden`; with a forged
> `Referer: http://192.168.0.1/` the same unauthenticated `ACT_GET` returns
> `200 OK` with device info:
>
> ```text
> [0,0,0,0,0,0]0
> modelName=TL-WR840N
> description=TP-Link Wireless N Router WR840N
> softwareVersion=0.9.1 4.18 v0002.0 Build 220816 Rel.62641n
> hardwareVersion=TL-WR840N v6 00000007
> [error]0
> ```
>
> The `Referer` header is the **only** gate and is trivially forgeable, so it is
> not real access control. Only low-sensitivity device info was read (the probe
> stays read-only on purpose). Full output:
> [`sample_output/auth_bypass.txt`](sample_output/auth_bypass.txt).
>
> **This contradicts the version-based guess.** `wr840n_cve_check.py` rated
> CVE-2018-11714 *LIKELY PATCHED* from the firmware string, but hands-on testing
> shows the Referer bypass is live on this build — a concrete instance of the
> lesson below: a CVE verdict from a version number is a hypothesis, not a result.

## Lessons

- Public CVEs are a **hypothesis**, not a guarantee — version ranges decide applicability.
- Detection (version comparison) is a first-class technique, separate from exploitation.
- Embedded web UIs often ship readable client-side crypto that can be ported 1:1 —
  a durable skill that outlives any single CVE.

---
*Educational security research against self-owned hardware.*
