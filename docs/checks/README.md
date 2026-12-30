English | [한국어](README.ko.md)

# Check guide

This guide explains the 39 checks of webposture so that readers without specialist security knowledge can follow them. For each check it sets out what the setting is, why it is needed, what can happen if it is left as it is, and what to confirm before fixing it. It is material for writing up scan results as a report and for explaining to decision-makers why a fix is needed.

Server configuration examples for the fixes are not part of this guide. They are provided by the scan report and by the `webposture explain <check ID>` command.

## Documents

| Document | Checks | Subject |
| --- | --- | --- |
| [TLS](tls.md) | TLS-01 to TLS-09 | Encryption of the traffic between browser and server, and the certificate |
| [Headers](headers.md) | HDR-01 to HDR-08 | Security response headers that instruct the browser |
| [Cookies](cookies.md) | CKY-01 to CKY-03 | Protective attributes of the cookies that carry the signed-in state |
| [Post-quantum](pqc.md) | PQC-01, PQC-02 | Key exchange prepared for quantum computers |
| [DNS](dns.md) | DNS-01 to DNS-04 | Naming the certification authorities that may issue certificates (CAA), signing DNS answers (DNSSEC) and restricting zone transfers. DNS-01 to DNS-03 are looked up in the public DNS and send no request to the server. DNS-04 runs only when asked for and sends a request to the name servers of the domain |
| [Exposure](exposure.md) | EXP-01 to EXP-08 | Files and pages that should not be visible from outside, error pages that show details of the server, and WebDAV and the TRACE method. Run only when asked for |
| [Active](active.md) | SI, XS, FD, SF, CI | Input-handling flaws judged by sending a benign marker: SQL injection, cross-site scripting, file download, server-side request forgery and code injection. Run only when asked for, against a verified host |

## How each check is explained

Every check is explained in the same order. The order follows the layout the KISA "Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" gives each of its items (purpose, threat, criterion, remediation, impact of remediation).

| Part | Content |
| --- | --- |
| One-line description | What the check looks at, in one sentence |
| Criteria table | Severity, pass criterion, and the matching KISA guide items and ISMS-P controls. The values are those of the check criteria file (`checks.yaml`), and a test checks that they agree |
| Concept | What the setting is and how it works |
| Why it matters | What can happen without the setting |
| Example | A hypothetical situation to aid understanding |
| What is checked | What webposture checks and what it cannot check |
| Fix and impact | An outline of the fix and the effect it can have on the existing service |
| Wording for a report | Sentences that can be carried into a report when the check fails |

## Using the guide in a report

1. At the start of the report, explain the terms you need, chosen from the [basic terms](#basic-terms) below.
2. For each check that failed, carry over the "wording for a report" and add the observed values stated in the scan report (the actual header value or the accepted TLS versions, for example). The wording is a general explanation, so adjust it to the observed values in the scan report.
3. Decide the order of the fixes from the severity in the scan report together with "fix and impact". For the checks whose fix is marked as needing a test first (HSTS, Content Security Policy, cross-origin opener policy, cookie SameSite), include a trial period in the plan.
4. The verdicts in a scan report are preliminary verdicts from an automated check. The KISA guide states that the final judgment of good or vulnerable is made by the person who performs the analysis and assessment.

## Verdicts and severity

| Verdict | Meaning |
| --- | --- |
| Pass | The pass criterion is met |
| Fail | The pass criterion is not met |
| Could not check | No basis for a judgment was obtained, because the server did not answer, for example. It is not treated as a failure |
| Not applicable | There is nothing to check, for example when the first page sets no cookie, or when the domain is not signed with DNSSEC and so has no signing algorithm to look at |
| Not run | The check was not run. The exposure checks (EXP-01 to EXP-08) and the zone transfer check (DNS-04) run only when asked for (`--exposure`), and the active checks (SI, XS, FD, SF, CI) run only with `--active`; the report of a scan that did not ask for them lists them as not run. It does not mean pass |

Severity (high, medium, low) is a value set by webposture. It can differ from the importance the KISA guide gives its items. The mapping between checks and KISA and ISMS-P items is webposture's interpretation, and an item marked "related" means that the check does not test that item's criterion directly but looks at a setting that reduces the same risk.

## Basic terms

| Term | Explanation |
| --- | --- |
| HTTP, HTTPS | The ways a browser and a web server communicate. HTTP does not encrypt the content, and HTTPS does |
| TLS | The protocol that provides the encryption in HTTPS. Its earlier name was SSL, and both names are in use |
| Certificate | An electronic identity document in which a certificate authority vouches that a server is the real server for a domain |
| Key exchange | The step in which, on each connection, the browser and the server agree on the encryption key for that connection |
| Cipher suite | The set of cryptographic algorithms used for one TLS connection |
| Response header | Extra information the server passes to the browser along with a page. Security headers instruct the browser how to treat the page |
| Cookie, session | A cookie is a small piece of data a site stores in the browser. A cookie that keeps a user signed in is called a session cookie |
| Origin | The scheme, domain and port of an address taken together. Browsers restrict access between sites of different origins |
| Redirect | The server sending the browser on to another address |
| Interception, sniffing | A third party reading traffic as it crosses a network |
| XSS | Cross-site scripting. An attack in which a malicious script is injected into a page so that it runs in another user's browser |
| CSRF | Cross-site request forgery. An attack in which a request is sent with the authority of a signed-in user without the user knowing |
| Post-quantum cryptography (PQC) | Cryptographic methods designed to be hard to break even with a quantum computer |
| CDN | A service that sits in front of a site and receives visitors' connections on its behalf. With a CDN, the TLS connection with the visitor is handled by the CDN |
| DNS, resolver | DNS is the system that turns a domain name into the address of a server. A resolver is a server that asks the DNS on a user's behalf and brings back the answer |
| Certification authority (CA) | An organisation that confirms control of a domain and issues certificates |

## All checks

| ID | Check | Severity | One-line description |
| --- | --- | --- | --- |
| [TLS-01](tls.md#tls-01-https-redirect) | HTTPS redirect | High | Moves unencrypted HTTP connections to HTTPS automatically |
| [TLS-02](tls.md#tls-02-protocol-versions) | Protocol versions | High | Refuses old encryption protocol versions and uses only the current ones |
| [TLS-03](tls.md#tls-03-weak-cipher-suites) | Weak cipher suites | High | Does not accept combinations of algorithms known to be weak |
| [TLS-04](tls.md#tls-04-forward-secrecy) | Forward secrecy | Medium | Keeps past traffic unreadable even if the server's private key leaks |
| [TLS-05](tls.md#tls-05-certificate-validity) | Certificate validity | High | The certificate has not expired, is trusted and matches the address |
| [TLS-06](tls.md#tls-06-certificate-key) | Certificate key | Medium | The certificate key is of a strong enough type and length |
| [TLS-07](tls.md#tls-07-hsts) | HSTS | Medium | Instructs browsers to connect to the site over HTTPS only |
| [TLS-08](tls.md#tls-08-ca-keys-in-the-certificate-chain) | CA keys in the certificate chain | High | The keys of the issuing certificate authority are not among those browsers will stop trusting |
| [TLS-09](tls.md#tls-09-tls-enabled) | TLS enabled | High | The site can be reached over TLS at all |
| [HDR-01](headers.md#hdr-01-content-security-policy) | Content Security Policy | Medium | Restricts where scripts on a page may come from |
| [HDR-02](headers.md#hdr-02-mime-sniffing-protection) | MIME sniffing protection | Low | Stops browsers from guessing the type of a file |
| [HDR-03](headers.md#hdr-03-clickjacking-protection) | Clickjacking protection | Medium | Stops other sites from putting this site's pages inside their own |
| [HDR-04](headers.md#hdr-04-referrer-policy) | Referrer policy | Low | Limits how much of an address is passed on to external sites |
| [HDR-05](headers.md#hdr-05-server-banner) | Server banner | Low | Does not state the version of the server product in response headers |
| [HDR-06](headers.md#hdr-06-cors) | CORS | Medium | Does not let scripts of other sites read data too widely |
| [HDR-07](headers.md#hdr-07-permissions-policy) | Permissions policy | Low | Limits the use of browser features such as camera, microphone and location |
| [HDR-08](headers.md#hdr-08-cross-origin-opener-policy) | Cross-origin opener policy | Low | Has the browser separate this site's windows from those of other sites |
| [CKY-01](cookies.md#cky-01-cookie-secure) | Cookie Secure | Medium | Makes cookies travel over encrypted connections only |
| [CKY-02](cookies.md#cky-02-cookie-httponly) | Cookie HttpOnly | Medium | Stops scripts on a page from reading session cookies |
| [CKY-03](cookies.md#cky-03-cookie-samesite) | Cookie SameSite | Low | Limits sending cookies with requests that start from other sites |
| [PQC-01](pqc.md#pqc-01-hybrid-key-exchange) | Hybrid key exchange | High | Supports a key exchange method prepared for quantum computers |
| [PQC-02](pqc.md#pqc-02-hybrid-preferred) | Hybrid preferred | Medium | Chooses the post-quantum method first for actual connections |
| [DNS-01](dns.md#dns-01-caa-records) | CAA records | Low | Names in the DNS the certification authorities that may issue certificates for the domain |
| [DNS-02](dns.md#dns-02-dnssec-signing) | DNSSEC signing | Low | Signs the domain so that DNS answers can be verified as not forged |
| [DNS-03](dns.md#dns-03-dnssec-algorithms) | DNSSEC algorithms | Low | Uses no algorithm that is ruled out for DNSSEC signing |
| [DNS-04](dns.md#dns-04-dns-zone-transfer-restriction) | DNS zone transfer restriction | Medium | Does not hand the whole set of records registered for the domain to a request from outside |
| [EXP-01](exposure.md#exp-01-directory-listing) | Directory listing | Medium | Does not show the list of files in a directory to the outside |
| [EXP-02](exposure.md#exp-02-repository-and-environment-files) | Repository and environment files | High | Keeps source code repositories and environment files from being downloaded from outside |
| [EXP-03](exposure.md#exp-03-default-and-status-pages) | Default and status pages | Medium | Does not show the status pages and examples of the server software to the outside |
| [EXP-04](exposure.md#exp-04-administrator-pages) | Administrator pages | Medium | No administrator login page answers from outside at an address that is easy to guess |
| [EXP-05](exposure.md#exp-05-default-error-page) | Default error page | Low | Answers a page that does not exist with an error page of its own, not the one built into the server software |
| [EXP-06](exposure.md#exp-06-information-in-error-pages) | Information in error pages | Medium | Shows no server version, file path or stack trace on the error page |
| [EXP-07](exposure.md#exp-07-webdav-enabled) | WebDAV enabled | Medium | Does not announce WebDAV, which lets files on the server be changed over HTTP |
| [EXP-08](exposure.md#exp-08-unneeded-http-methods) | Unneeded HTTP methods | Low | Does not send a TRACE request back |
| [SI](active.md#si-sql-injection) | SQL injection | High | A single quote does not make the database return an error |
| [XS](active.md#xs-cross-site-scripting) | Cross-site scripting | High | A value sent does not come back in the page unencoded |
| [FD](active.md#fd-file-download) | File download | High | A file outside the web root cannot be downloaded with a traversal sequence |
| [SF](active.md#sf-server-side-request-forgery-ssrf) | Server-side request forgery (SSRF) | High | User input does not make the server send a request to another address |
| [CI](active.md#ci-code-injection) | Code injection | High | An expression sent does not come back computed by the server |

## Basis and limits

- The explanations of concepts and risks were written after reading the standards documents (RFCs), NIST documents, MDN Web Docs, OWASP material and browser vendors' notices listed under "References" in each document.
- No item of the KISA guide corresponds to DNS-01 to DNS-03. Their criteria rest on internet standards (RFC 8659, RFC 9904, RFC 9905). DNS-04 maps to the items U-50 (Unix server) and W-25 (Windows server) of the guide's server chapters.
- For the checks that map to the KISA guide, the matching guide item (purpose, threat, criterion, remediation, impact of remediation) was read and reflected. The text gives the gist and is not the guide's own wording, so check the original before quoting it in material you submit. The names of guide items in English are webposture's renderings, not official translations.
- The explanations are simplified to aid understanding. The examples are hypothetical situations, not real incidents.
- What browsers support and do by default was checked in December 2026 and can change afterwards.
- Of the Korean schedule for the transition to post-quantum cryptography, the target years and the financial-sector plan of December 2026 were confirmed from press reports; the original government documents were not confirmed.
- This guide explains the checks. It does not replace the judgment of a vulnerability analysis and assessment or of a certification audit.
