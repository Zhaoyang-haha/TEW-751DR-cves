# TEW-751DR-cves — Security Advisories

Security vulnerabilities discovered in the **TRENDnet TEW-751DR** wireless router (hardware version v1,
firmware **v1.03B03** — the latest publicly available firmware for this model, released February 2016).

All issues were verified dynamically in an isolated re-hosted emulation environment (full firmware
filesystem, real `httpd`/UPnP daemons) on 2026-10-16. All proof-of-concepts are non-destructive.

> **Status:** CVE: Not assigned (identifiers requested). Vendor notified 2026-10-16. Repository published for coordinated disclosure.

## Affected product

| | |
|---|---|
| Vendor | TRENDnet |
| Product | TEW-751DR (N300 Wireless Router), hardware version v1 |
| Firmware | v1.03B03 (latest; the product is end-of-life, EOL since 2011) |
| Research environment | Authorized firmware rehosting (QEMU system emulation of the vendor image) |

## Advisory index

| ID | Advisory | CWE | CVSS 3.1 |
|---|---|---|---|
| [TEW751DR-002F3](TEW751DR-002F3/) | Default empty administrative password allows unauthenticated admin login and full configuration read-out | `CWE-258` / `CWE-1392` | 8.8 |
| [TEW751DR-002F5](TEW751DR-002F5/) | `hedwig.cgi` missing authentication and `fatlady.php` path traversal (local file inclusion) | `CWE-306` / `CWE-22` / `CWE-98` | 5.4 |
| [TEW751DR-002F2](TEW751DR-002F2/) | Login CAPTCHA never verified server-side, unlimited authentication attempts | `CWE-307` | 4.3 |

## How the three advisories relate

- **TEW751DR-002F3** — the factory-default admin password is empty; `session.cgi` validates passwords with
  a plain `strcmp()`, so an empty `PASSWD` matches and yields an administrator session
  (`AUTHORIZED_GROUP=0`). Full configuration — including cleartext passwords and WPA2 keys — is then
  readable via `getcfg.php`.
- **TEW751DR-002F5** — the configuration validation endpoint `hedwig.cgi` performs no session
  authentication at all, and its validator dispatcher `fatlady.php` concatenates an attacker-controlled
  service field into a file path without sanitization (path traversal → local file inclusion). Chained
  with 002F3, an unauthenticated attacker completes the stage → validate → commit workflow and
  persistently overwrites the admin password.
- **TEW751DR-002F2** — the login CAPTCHA parameter is accepted but never referenced anywhere in the
  `authentication()` function; there is no failure counting, lockout, or rate limiting. The control is
  void and unlimited online password guessing is possible.

Each advisory documents a distinct defect with a distinct sink; the shared entry point (`session.cgi` /
`cgibin`) does not make them the same vulnerability.

## Relationship to prior work

| Existing CVE | Scope | Why it is not covered here |
|---|---|---|
| CVE-2018-7034 | `getcfg.php` — `AUTHORIZED_GROUP=1` header forgery (auth bypass) | Different root cause: here the attacker logs in legitimately through the broken default (002F3). Not reproduced on v1.03B03 during this research. |
| CVE-2026-108804 | `pigwidgeon.cgi` `service` argument command injection (web management backend) | Different component and root cause; the commit side of the validate/commit pair, not claimed here |
| CVE-2022-33007 | `genacgi_main` stack overflow (TEW-751DR, TEW-752DRU) | Memory corruption in the UPnP CGI, unrelated to the web login path |
| CVE-2022-38556 | static default credential in `S80telnetd.sh` (TEW733GR) | Different component (telnetd shell script, not the web login) |

None of the three advisories here concerns UPnP, firmware update, or the `pigwidgeon.cgi` commit path.

## Disclosure timeline

- 2026-10-16 — research completed, all issues dynamically verified
- 2026-10-16 — vendor notified (security@trendnet.com, support@trendnet.com)
- CVE identifiers requested through VulDB — pending

## Repository notes

- Every advisory directory contains the raw device responses captured during verification
  (`evidence/`) and, where applicable, a non-destructive reproduction script (`poc/`).
- `TEW751DR-002F5/poc/poc_chain.sh` is **lab-only**: it changes the admin password and therefore includes a
  restore step. Do not run it against a device you do not own.
- A fourth finding on the same device (UPnP GENA `gena.cgi` `service` parameter injection) is held in the
  internal research archive and is **not** published here.

## Researcher

**Zimo-666** — independent security researcher.

All testing was performed in an isolated, authorized environment. The proof-of-concept code is
non-destructive and intended for authorized testing against devices you own or are explicitly permitted to
test.
