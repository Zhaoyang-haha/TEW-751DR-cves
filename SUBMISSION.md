# VulDB Submission Sheet — TRENDnet TEW-751DR v1.03B03

Three entries. Submit **one at a time** (fill, click Add, start a new form).
Description is plain text — the form disables markup, so paste the block verbatim without the fence.

**Suggested order:** 002F3 → 002F5 → 002F2 (highest-impact first, weakest evidence last).

---

## Shared fields (identical for all three)

| Field | Value |
|---|---|
| Vendor | `TRENDnet` |
| Product | `TEW-751DR` |
| Version or Commit | `1.03B03` |
| Request a CVE | ☑ checked |
| Vendor contacted beforehand | ☑ checked — vendor notified 2026-10-16 (security@trendnet.com, support@trendnet.com) |

> Version note: v1.03B03 is the latest and final firmware. If a newer build exists, use `through 1.03B03`.

---

## Entry 1 — TEW751DR-002F5

| Field | Value |
|---|---|
| Vulnerability Class | `Missing Authentication (CWE-306)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-751DR-cves/tree/main/TEW751DR-002F5 |

**Description (paste as plain text):**

```
A missing authentication vulnerability (CWE-306) combined with a path traversal leading to local file inclusion (CWE-22, CWE-98) was discovered in TRENDnet TEW-751DR firmware v1.03B03, the latest publicly available firmware for this model. The configuration validation endpoint hedwig.cgi performs no session authentication at all: hedwigcgi_main in the cgibin binary (offset 0x0040c860) only requires REQUEST_METHOD=POST and then trusts the client-chosen Cookie: uid without validating any session, while its paired commit endpoint pigwidgeon.cgi enforces sess_ispoweruser(). An unauthenticated attacker can stage arbitrary xmldb data under /runtime/session/[uid]/postxml/. Additionally, the validator dispatcher /htdocs/webinc/fatlady.php concatenates the attacker-controlled module service field into a file path ("/htdocs/phplib/fatlady/".$service.".php") without any sanitization; dot-dot sequences are resolved by isfile() and dophp(), so any existing .php file on the filesystem is loaded and its top-level code executed by the root ephp interpreter (local file inclusion). Reproduction: POST /hedwig.cgi with Content-Type: text/xml, an arbitrary self-chosen Cookie: uid, and a postxml body whose module service is /../../phplib/fatlady/DEVICE.TIME together with an invalid timezone value; the response message Invalid timezone setting. proves the traversed validator file was loaded and executed, while a depth-insensitive traversal service value returns No implementation for /../../../... echoing the unsanitized concatenation (control group with plain DEVICE.TIME behaves identically to the traversal case). The demonstrated standalone impact is limited to a file-existence oracle, unauthenticated staging writes in the volatile /runtime tree, and root-context loading of existing PHP files; the xmldb loader was verified to confine staged writes to /runtime/session/[uid]/postxml/ and silent-discard escapes toward real configuration nodes. Chained with the separately reported factory-default empty admin password, an unauthenticated attacker completes the full stage-validate-commit workflow and persistently overwrites the admin password for complete device takeover (end-to-end verified in an isolated re-hosted environment, device restored afterwards). Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N (5.4) for the standalone issues; the chained takeover corresponds to 8.8-class impact and is scored in the empty-password submission. Discovered by Zimo-666 via static firmware analysis and dynamic re-hosted emulation testing.
```

---

## Entry 2 — TEW751DR-002F3

| Field | Value |
|---|---|
| Vulnerability Class | `Default Empty Password (CWE-258)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-751DR-cves/tree/main/TEW751DR-002F3 |

**Description (paste as plain text):**

```
An insecure default configuration vulnerability (CWE-258 Empty Password in Configuration, CWE-1392 Use of Default Credentials) was discovered in TRENDnet TEW-751DR firmware v1.03B03, the latest publicly available firmware for this model. The factory-default configuration stores an empty password for the admin account (xmldb node /device/account/entry:1/password is the empty string; /var/passwd contains "admin" "" "0"). The authentication routine authentication() in the cgibin binary (offset 0x00409b70) validates login_plaintext requests with a plain strcmp() of the client-supplied password against the stored password, so an empty client-supplied password matches the empty stored password. The web interface never forces a password change at first login or later. Reproduction: POST /session.cgi with an arbitrary Cookie: uid and body REPORT_METHOD=xml&ACTION=login_plaintext&USER=admin&PASSWD=&CAPTCHA= returns RESULT=SUCCESS with AUTHORIZED_GROUP=0 (administrator) on a factory-default device. An unauthenticated attacker on the LAN (or on the WAN if remote management is enabled) obtains full administrative access to any device still running the default configuration, can read the entire configuration via getcfg.php (cleartext admin password, WPA2 key, PPPoE credentials) and, by chaining the separately reported missing-authentication hedwig.cgi staging endpoint, can persistently overwrite the admin password for complete device takeover (end-to-end verified in an isolated re-hosted environment). This issue is distinct from CVE-2018-7034 (AUTHORIZED_GROUP header forgery in getcfg.php): here the attacker logs in legitimately through the broken default. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8). Discovered by Zimo-666 via static firmware analysis and dynamic re-hosted emulation testing.
```

---

## Entry 3 — TEW751DR-002F2

| Field | Value |
|---|---|
| Vulnerability Class | `Improper Restriction of Excessive Authentication Attempts (CWE-307)` |
| Advisory / Exploit / Proof-of-Concept | https://github.com/Zhaoyang-haha/TEW-751DR-cves/tree/main/TEW751DR-002F2 |

**Description (paste as plain text):**

```
An improper restriction of excessive authentication attempts vulnerability (CWE-307) was discovered in TRENDnet TEW-751DR firmware v1.03B03, the latest publicly available firmware for this model. The web login endpoint session.cgi (ACTION=login_plaintext and ACTION=login_digest) accepts a CAPTCHA parameter, but full decompilation of the authentication routine authentication() in the cgibin binary (offset 0x00409b70) confirms that the CAPTCHA argument is never referenced anywhere in the function body: server-side CAPTCHA verification is entirely absent even when the CAPTCHA feature is enabled (xmldb node /device/session/captcha=1). No failure counting, account lockout, or rate limiting exists in the login path either. Reproduction: with the CAPTCHA feature enabled, POST /session.cgi with body REPORT_METHOD=xml&ACTION=login_plaintext&USER=admin&PASSWD=[correct password]&CAPTCHA=ZZZZZ (deliberately wrong CAPTCHA) returns RESULT=SUCCESS with AUTHORIZED_GROUP=0 (administrator). An unauthenticated attacker on the LAN can perform unlimited online brute-force attacks against the administrative password; the login_digest variant additionally compares an unsalted MD5 hash without any nonce, so captured digests are replayable (pass-the-hash). This issue is distinct from CVE-2018-7034 (AUTHORIZED_GROUP header forgery): the defect here is a completely unused security parameter in the authentication routine. Proposed CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N (4.3). Discovered by Zimo-666 via static firmware analysis and dynamic re-hosted emulation testing.
```

---

> **Note.** All three advisories share the same web-management binary (`cgibin`) and the same login
> endpoint (`session.cgi` in 002F3/002F2), but each documents a separate defect with its own sink:
> an empty password compared by a plain `strcmp()` (002F3); an unauthenticated validation endpoint plus
> a path-traversal LFI in `fatlady.php` (002F5); and a CAPTCHA argument that is never referenced
> (002F2). Fixing one does not fix the others.
