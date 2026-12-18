# TRENDnet TEW-751DR login CAPTCHA never verified server-side, unlimited authentication attempts

> **Status:** CVE: Not assigned (identifier requested). Vendor notification: pending. Repository published for coordinated disclosure.


## Summary

TRENDnet TEW-751DR firmware v1.03B03 accepts a `CAPTCHA` parameter on its web
login endpoint `session.cgi`, but the authentication routine **never reads
it** — server-side CAPTCHA verification is entirely absent even when the
CAPTCHA feature is enabled. No failure counting, lockout, or rate limiting
exists either. An unauthenticated attacker can therefore run unlimited online
brute-force attacks against the administrative password; the CAPTCHA is pure
decoration.

## Affected Product

- Vendor: TRENDnet
- Product: TEW-751DR (N300 Wireless Router), hardware version v1
- Firmware: v1.03B03 (the latest publicly available firmware for this model,
  released February 2016; the product is end-of-life).

## Vulnerability Details

- Type: Improper Restriction of Excessive Authentication Attempts (CWE-307);
  security mechanism not enforced (secondary: CWE-693 Protection Mechanism
  Failure)

- Root Cause — `authentication()` (`cgibin`, offset `0x00409b70`) has the
  signature `authentication(user, passwd, captcha, digest_flag)`, but full
  decompilation confirms the third parameter (`captcha`) is **never referenced
  anywhere in the function body**:

  ```c
  // sessioncgi_main: all three parameters are parsed from the request
  uVar6 = FUN_0040a2b0("USER");
  uVar7 = FUN_0040a2b0("PASSWD");
  uVar8 = FUN_0040a2b0("CAPTCHA");          // parsed...
  uVar5 = authentication(uVar6, uVar7, uVar8, 0);  // ...passed...
  // ...and never used inside authentication().
  ```

  The function only compares `param_2` (password) with the stored password via
  `strcmp()` (`login_plaintext`) or `memcmp(hex_decode(param_2),
  MD5(stored_password))` (`login_digest` — unsalted, nonce-less, therefore
  replayable / pass-the-hash). No CAPTCHA comparison, no failure counter, no
  lockout, no rate limit anywhere in the login path. The session subsystem's
  only resource control is a 128-slot table with a 180-second timeout (see the related advisory on session-table exhaustion).

## Proof of Concept (non-destructive)

Prerequisite for the control: the CAPTCHA feature enabled
(`/device/session/captcha=1`; this only toggles a *displayed* challenge and
changes nothing server-side).

Send a login with the **correct** password but a **deliberately wrong**
CAPTCHA:

```bash
curl -s -X POST http://192.168.10.1/session.cgi \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -H 'Cookie: uid=poccap' \
  --data 'REPORT_METHOD=xml&ACTION=login_plaintext&USER=admin&PASSWD=<correct password>&CAPTCHA=ZZZZZ'
```

Observed response (verified 2026-10-16, CAPTCHA feature enabled):

```xml
<report>
	<RESULT>SUCCESS</RESULT>
	<REASON></REASON>
	<AUTHORIZED_GROUP>0</AUTHORIZED_GROUP>
</report>
```

A wrong CAPTCHA still yields `SUCCESS` and the administrator group (0).
Expected behavior on a correctly implemented device: login rejection with a
CAPTCHA error. Brute-force feasibility follows directly: requests can be
scripted in a loop with no throttling (only bounded by the session-table
exhaustion described in the related advisory, which does not stop the attacker).

## Impact

- Attacker profile: unauthenticated, adjacent network (LAN); Internet-wide if
  remote management is enabled.
- Consequences: the anti-brute-force control is void — unlimited online
  password guessing against the single admin account. Combined with weak or
  default passwords (see the advisory on the factory-default empty
  password, [`TEW751DR-002F3`](../TEW751DR-002F3/)), this leads to full administrative compromise. The digest-login
  variant additionally permits replay of captured unsalted MD5 digests.
- Scoring note: the direct, demonstrated effect is the bypass of an
  authentication-hardening control enabling credential guessing (limited
  confidentiality impact); the full compromise depends on password strength
  and is therefore not baked into the score.
- Distinct from CVE-2018-7034 (AUTHORIZED_GROUP header forgery): the defect
  here is an entirely unused security parameter in the authentication
  routine.

## CVSS 3.1

`CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` — **4.3 (Medium)**

Unauthenticated low-complexity adjacent-network attack; demonstrated limited
confidentiality impact (credential-guessing enabler), no direct integrity or
availability impact.

## Discovery

Discovered by Zimo-666 on 2026-10-16 via static firmware analysis
(Ghidra decompilation of `cgibin`) and dynamic testing in a re-hosted
emulation environment (login with wrong CAPTCHA while the CAPTCHA feature was
enabled).
Vendor notification: pending (security@trendnet.com, support@trendnet.com).

---

## Repository files

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `evidence/p4_captcha_bypass.txt` | Login response with a deliberately wrong CAPTCHA — `SUCCESS` + `AUTHORIZED_GROUP=0` |

The evidence file is the raw device response captured on 2026-10-16 in the re-hosted emulation environment.
