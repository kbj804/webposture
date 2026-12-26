English | [한국어](case-study.ko.md)

# Case study: checking and fixing a site behind a CDN

This document records how the author of webposture checked and fixed one site that the author runs. The site was scanned five times from December 22 to 25, 2026. It started with 6 failed checks and, while the number of checks grew, came down to 2. The domain is not named. Every scan was run against a domain whose ownership is verified (see [How ownership verification works](https://github.com/kbj804/webposture#how-ownership-verification-works)).

## The scans

| When | Version (checks) | Failed checks |
| --- | --- | --- |
| December 22, before the fixes | 0.1.0 (18) | 6 |
| December 22, after the first round | 0.3.0 (20) | 1 |
| December 24, after checks were added | 0.5.1 (34) | 4 |
| December 24, after the CAA record | 0.5.1 (34) | 3 |
| December 25, after DNSSEC | 0.5.1 (34) | 2 |

Each version has a different number of checks, so the numbers of failed checks cannot be compared directly across versions. The 34 checks of 0.5.1 include the exposure checks (`--exposure`).

## The first scan

webposture is an open source tool that checks the web security settings and the post-quantum readiness of a domain whose ownership is verified. Before the tool was published, one site that the author runs was scanned first. The site is served through a CDN.

Post-quantum readiness was 90, grade A, but 6 of the 18 checks failed.

| Check | Severity | Observed |
| --- | --- | --- |
| Protocol versions | High | TLS 1.0 and 1.1 accepted |
| HSTS | Medium | No Strict-Transport-Security header |
| Content security policy | Medium | No Content-Security-Policy header |
| Clickjacking protection | Medium | Neither X-Frame-Options nor CSP frame-ancestors |
| MIME sniffing protection | Low | No X-Content-Type-Options header |
| Referrer policy | Low | No Referrer-Policy header |

The result fell into two groups. The first is what the CDN already handled. The server supported the hybrid key exchange group X25519MLKEM768 and selected it when it was offered together with classical groups. The certificate was valid for 90 days. These values were measured on the connection that the CDN makes with visitors.

The second is what the operator has to set. The minimum TLS version of the CDN was at its default, TLS 1.0, and the responses carried no security headers. All 6 failed checks belonged here. In this case the CDN provided current key exchange by default, but turning off old protocol versions and adding response headers were left to the operator.

## The first round: three CDN settings

The report sorted the failed checks by severity and listed three to fix first. It also identified that the responses came through a CDN and noted that part of the TLS and header settings may be decided in the CDN's settings and not on the origin server. The fixes were made in three places in the CDN's settings.

1. The minimum TLS version was raised to 1.2.
2. HSTS was turned on with a max-age of six months (15552000 seconds), together with the X-Content-Type-Options header.
3. One response header rule was created to add X-Frame-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy and a report-only content security policy.

Changing the settings took about 10 minutes. The scan before the fixes was run with webposture 0.1.0 (18 checks) and the scan after them with 0.3.0 (20 checks), with these results.

| Item | Before | After |
| --- | --- | --- |
| Failed checks | 6 (of 18) | 1 (of 20) |
| Post-quantum readiness | 90 (grade A) | 100 (grade A) |
| TLS 1.0, 1.1 | Accepted | Refused (TLS 1.2 and 1.3 only) |

The one remaining failure was the content security policy. A report-only policy was applied first, so the verdict stayed at fail, and the policy will be switched to an enforcing one after the blocked resources are reviewed. The report after the fixes also noted that the CDN still accepts a deprecated draft key exchange group (X25519Kyber768Draft00). This note does not affect the verdicts or the score.

## After checks were added

Checks were then added to the tool, and the same site showed new failed checks. webposture 0.5.1 runs 34 checks, including DNS and the certificate chain, and 4 of them failed in the scan of December 24. Besides the content security policy, the new ones were a missing CAA record, DNSSEC not in use, and the key of the intermediate certificate in the chain.

## The second round: a CAA record and DNSSEC

Two more fixes were made.

1. A CAA record was added in the CDN's DNS to limit which authorities may issue certificates.
2. DNSSEC signing was turned on at the CDN and the DS record was registered with the domain registrar. The registrar takes DS records through a support request, so it took about an hour from the request to the reply that the record was registered.

In the lookups of December 25 the DS record was answered by the name servers of the parent zone, and two validating resolvers returned the domain's records with the authenticated data (AD) flag. The DNSSEC signing check and the signing algorithm check changed to pass.

## What remains

Two failed checks remain. The content security policy is still report-only. The certificate chain check fails because the intermediate certificate uses an ECDSA P-256 key, and according to the tool's guidance the major browsers plan to stop trusting such chains from March 15, 2027. The certificate is issued and managed by the CDN, so the site will be scanned again after the CDN reissues it.

## What the scans showed

The scans showed four things.

- A high post-quantum readiness score does not mean the basic settings are in place.
- A site behind a CDN needs its CDN defaults checked at least once.
- When the result says what to fix and where, the fixes can take little time.
- When checks are added, the same site shows new findings, so one scan is not the end.

## Limits

- webposture checks only what is visible from outside: responses, the TLS handshake, DNS records and whether known paths are exposed. It cannot see pages behind a login or settings inside the server.
- One address was scanned, the main address of the domain. Other hostnames of the same domain were not scanned.
- The result before the fixes comes from 0.1.0 and the result after the first round from 0.3.0. The settings were changed first, so there is no result from 0.3.0 before the fixes.
- The post-quantum readiness score of the 0.5.1 scans is not given in this document. The 90 and 100 above are the values of December 22.
- The date on which browsers stop trusting such chains comes from the tool's guidance. The original announcement was not checked again for this document.
- The report is self-assessment material and does not replace a certification audit.

## Checking a domain the same way

A domain that you run can be checked the same way. Add a TXT record to DNS to verify ownership, then run the scan. What to do with the result is described in [Use cases](https://github.com/kbj804/webposture/blob/main/docs/use-cases.md).

```bash
uvx webposture verify start example.com
uvx webposture verify check example.com
uvx webposture scan example.com
```
