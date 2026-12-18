# TRENDnet TEW-751DR hedwig.cgi missing authentication and fatlady.php path traversal (local file inclusion)

> **Status:** CVE: Not assigned (identifier requested). Vendor notification: pending. Repository published for coordinated disclosure.


## Summary

TRENDnet TEW-751DR firmware v1.03B03 exposes the configuration validation
endpoint `hedwig.cgi` with **no session authentication at all** — its paired
commit endpoint `pigwidgeon.cgi` enforces `sess_ispoweruser()`, but
`hedwig.cgi` does not. An unauthenticated attacker can stage arbitrary
configuration (xmldb) data into the device's volatile staging area.
Additionally, the validator dispatcher `fatlady.php` concatenates an
attacker-controlled field into a file path without sanitization, allowing
**path traversal / local file inclusion**: any existing `.php` file on the
filesystem is loaded and its top-level code executed by the root `ephp`
interpreter. Chained with the factory-default empty admin password (sibling
entry), an unauthenticated attacker persistently overwrites the admin password
— full device takeover, verified end-to-end.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-751DR (N300 Wireless Router), hardware version v1
- Firmware: v1.03B03 (the latest publicly available firmware for this model,
  released February 2016; the product is end-of-life).

## Vulnerability Details

- Type: Missing Authentication (CWE-306) + Path Traversal / Local File
  Inclusion (CWE-22 / CWE-98)

### Root Cause 1 — `hedwigcgi_main` performs no authentication (`cgibin`, offset `0x0040c860`)

Full decompilation confirms the function only requires
`REQUEST_METHOD=POST`, then takes the client-chosen `uid` cookie via
`sess_get_uid()` **without validating any session**, and feeds the request
body straight into the xmldb staging area and the validator:

```c
sess_get_uid(sobj);                                  // uid string only, no validity check
snprintf(path, "/runtime/session/%s/postxml", uid);
xmldbc_del(0, 0, path);                              // clear old staging
fprintf(fp, "<%s>\n<runtime>\n<session>\n<%s>\n", image_sign, uid);
fprintf(fp, "%s\n", strstr(POST_BODY, "<postxml>")); // attacker content, verbatim
fprintf(fp, "</%s>\n</session>\n</runtime>\n</%s>\n", uid, image_sign);
xmldbc_read(0, 2, "/var/tmp/temp.xml");              // load into xmldb
snprintf(script, "/htdocs/webinc/fatlady.php\nprefix=/runtime/session/%s", uid);
xmldbc_ephp(0, 0, script, stdout);                   // run fatlady validator as root
```

Contrast with `pigwidgeoncgi_main` (offset `0x0040ced0`), which calls
`sess_ispoweruser()` at entry and answers "no power" otherwise. The validate
side of the validate/commit pair is unprotected.

### Root Cause 2 — path traversal in `/htdocs/webinc/fatlady.php`

```php
foreach ($prefix."/postxml/module") {
    $service = query("service");                          // attacker-controlled
    $target  = "/htdocs/phplib/fatlady/".$service.".php"; // no sanitization
    if (isfile($target)==1) dophp("load", $target);       // root ephp load
    ...
}
```

`$service` is concatenated raw into the file path; `..` sequences are
resolved by `isfile()`/`dophp()`, so any existing `.php` file on the
filesystem is loaded and its top-level code executed with root privileges.

### Write-boundary analysis (negative result, disclosed for accuracy)

Systematic control experiments (in-container `xmldbc` instrumentation plus
HTTP end-to-end) established that the xmldb loader merges children in existing
DOM order and enforces schema constraints:

- `/runtime` is the last child of the root node and hedwig's wrapper always
  writes `<runtime>` first, so escapes toward root-level siblings such as
  `/device` are **silently discarded** (two escape payload variants tested,
  no effect);
- `..` in element-name position is stored as a **literal node name**, not
  path-normalized;
- new nodes can only be created under existing parents
  (`/runtime/session/<uid>/postxml/**` is writable; schema-foreign paths such
  as `/runtime/services` are not);
- `xmldbc_del` is hard-wired to a `/postxml` suffix, so uid traversal cannot
  delete configuration nodes.

**Conclusion: no direct write from hedwig into real configuration areas
(`/device`, etc.) exists.** We explicitly do not claim one.

## Proof of Concept (non-destructive)

### P1 — unauthenticated processing

No session, self-chosen cookie `uid=pocatk`, body carrying an *invalid*
timezone (`999`) to probe validator reachability:

```bash
curl -s -X POST http://192.168.10.1/hedwig.cgi \
  -H 'Content-Type: text/xml' \
  -H 'Cookie: uid=pocatk' \
  --data-binary '<?xml version="1.0"?><postxml><module><service>DEVICE.TIME</service><device><time><timezone>999</timezone></time></device></module></postxml>'
```

Observed (2026-10-16):

```xml
<hedwig><result>FAILED</result>
<node>/runtime/session/pocatk/postxml/module:1/device/time/timezone</node>
<message>Invalid timezone setting.</message></hedwig>
```

`FAILED` is the validator's normal business error — proving unauthenticated
attacker data travelled all the way through parsing → xmldb staging →
validation.

### P2 — path traversal oracle (three-way control, same invalid timezone)

| `service` value | Observed message | Meaning |
|---|---|---|
| `DEVICE.TIME` | `Invalid timezone setting.` | control: validator executed |
| `/../../phplib/fatlady/DEVICE.TIME` | `Invalid timezone setting.` | `..` resolved; the same validator file was loaded and executed via traversal |
| `/../../../phplib/fatlady/DEVICE.TIME` | `No implementation for /../../../phplib/fatlady/DEVICE.TIME` | lands on a non-existent path; error echoes the raw concatenation, proving zero filtering |

### P3 — weaponized chain (LAB-ONLY, includes restore step)

On a factory-default device (empty admin password), the full unauthenticated
takeover was verified end-to-end on 2026-10-16:

1. `POST /session.cgi` with empty password → admin session (`uid=k2admin`);
2. `POST /hedwig.cgi` (unauthenticated staging would also work with any uid)
   staging a `DEVICE.ACCOUNT` module with `password=K2PWNED666` → validator
   returns `OK`, staged `valid=1`;
3. `POST /pigwidgeon.cgi` with `ACTIONS=SETCFG,ACTIVATE` and the admin session
   → commit → `/device/account/entry:1/password` reads `K2PWNED666` and
   `/var/passwd` becomes `"admin" "K2PWNED666" "0"`;
4. Login with the new password succeeds (`SUCCESS`, group 0); the old empty
   password is rejected (`INVALIDPASSWD`) — persistent takeover confirmed;
5. **Restore:** `xmldbc -s /device/account/entry:1/password ""` (or set a
   password of your choice via the web UI) and clear `/var/session/c*`.
   Do not run P3 against any device you do not own.

## Impact

- Attacker profile: unauthenticated, adjacent network (LAN).
- Standalone (demonstrated): unauthenticated staging writes into the volatile
  `/runtime/session/<uid>/postxml/**` tree; file-existence oracle via the
  traversal error messages; root-context loading/execution of the top-level
  code of arbitrary *existing* `.php` files on the filesystem (LFI). Per the
  write-boundary analysis above, direct modification of real configuration
  nodes through this endpoint was tested and ruled out.
- Chained (demonstrated end-to-end): with the factory-default empty admin
  password (sibling entry [`TEW751DR-002F3`](../TEW751DR-002F3/)), the
  attacker completes the legitimate stage → validate → commit workflow and
  **persistently overwrites the admin password**, achieving full device
  takeover (8.8-class impact, scored in the sibling entry).
- The same hedwig/fatlady framework has a research history on sibling D-Link
  OEM models (DIR series); no public record for TEW-751DR was found.
  CVE-2026-108804 (pigwidgeon.cgi `service` command injection, published by
  another researcher on 2026-10-12) concerns the *commit* side of the same
  pair; it is a different component/root cause and is not claimed here.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` — **5.4 (Medium)**

Unauthenticated low-complexity adjacent-network attack; demonstrated limited
confidentiality (file-existence oracle) and integrity (unauthenticated staging
writes, root-context LFI of existing files) impact, no availability impact.
The chained takeover's higher impact is inherent to the empty-password entry
and deliberately not double-scored here.

## Discovery

Discovered by Zimo-666 on 2026-10-16 via static firmware analysis
(Ghidra decompilation of `cgibin`, source review of `fatlady.php`) and dynamic
testing in a re-hosted emulation environment (unauthenticated processing,
three-way traversal oracle, write-boundary control experiments, end-to-end
chained takeover with restore).
Vendor notification: pending (security@trendnet.com, support@trendnet.com).

---

## Repository files

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/oracle_a.txt`, `oracle_b.txt`, `oracle_c.txt` | Three-way traversal oracle: plain `DEVICE.TIME` vs `/../../phplib/fatlady/DEVICE.TIME` vs a traversal that lands on a non-existent path |
| `evidence/p1_login_empty.txt` | Chain step 1 — empty-password login response |
| `evidence/p2_hedwig_body.xml`, `p2_hedwig_resp.txt` | Unauthenticated hedwig.cgi staging request body and validator response |
| `evidence/p2_pigwidgeon_resp.txt` | Commit endpoint response (`OK`) |
| `evidence/p2_password_after.txt`, `p2_varpasswd_after.txt` | Stored password and `/var/passwd` after the commit |
| `evidence/p3_login_newpass.txt`, `p3_login_empty_fail.txt` | Login with the new password succeeds; the old empty password is rejected |
| `poc/poc_chain.sh` | End-to-end chained PoC (lab-only — includes the restore step) |
| `poc/poc_xml_boundary.sh` | Write-boundary control experiment script |

All evidence files are raw device responses captured on 2026-10-16 in the re-hosted emulation environment.
The PoCs are non-destructive; `poc_chain.sh` is lab-only and includes a restore command (see the advisory).
