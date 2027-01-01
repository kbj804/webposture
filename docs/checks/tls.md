English | [한국어](tls.ko.md)

# Check guide: TLS

The nine checks TLS-01 to TLS-09 look at whether the traffic between a visitor's browser and the server is properly encrypted, and whether browsers will go on trusting the server's certificate. When the target is behind a CDN, the CDN's TLS settings are measured, not the origin server's. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## TLS-01 HTTPS redirect

A setting that automatically moves a visitor who arrives over unencrypted HTTP to encrypted HTTPS.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | HTTP requests are redirected to HTTPS. | WEB-21, SN | 2.7.1 |

**Concept.** A web address opens in one of two ways, `http://` or `https://`. HTTP does not encrypt what is exchanged, and HTTPS does. The difference is like that between a postcard and a sealed letter. A visitor who types only the domain into the address bar, or follows an old link, may connect over HTTP. With an HTTPS redirect the server sends such a visitor on to HTTPS at the same address; this is called a redirect.

**Why it matters.** What travels over HTTP can be read or altered by a third party on the same network. As the threat for its HTTP redirection item (WEB-21), the KISA guide states that HTTP traffic is sent in plaintext, so an administrator's account details can be exposed if it is intercepted.

**Example.** An employee signs in to an administration page over HTTP on the public wireless network of a café. An attacker on the same network can read the user name and password as they are sent.

**What is checked.** One HTTP request is sent for the first page (`/`) to see whether it is redirected to an HTTPS address. When port 80 is closed, so that the site is not served over HTTP at all, the check passes. Other paths and other host names are not checked.

**Fix and impact.** Redirect every request that arrives on port 80 to HTTPS at the same address. For a site where HTTPS already works there is normally no impact. Check first, however, whether any old device or integrated system connects over HTTP only. A redirect alone does not protect the first HTTP request a visitor sends, so apply it together with HSTS (TLS-07).

**Wording for a report.**

> The site does not move unencrypted HTTP connections to HTTPS, so what a user sends over HTTP can be intercepted or altered. Redirecting HTTP to HTTPS automatically encrypts every connection, and is the state that the HTTP redirection item of the KISA guide (WEB-21) judges as good.

## TLS-02 Protocol versions

Checks that the server refuses the old encryption protocol versions (TLS 1.0 and 1.1) and uses only the current ones (TLS 1.2 and 1.3).

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | Only TLS 1.2 and later are accepted, and TLS 1.3 is supported. | WEB-20 (related), SN (related) | 2.7.1 |

**Concept.** TLS is the protocol that provides the encryption in HTTPS. It has been revised each time weaknesses were found, from SSL 2.0 and 3.0 through TLS 1.0, 1.1 and 1.2 to TLS 1.3, which was published in 2018. A server can accept several versions at once, and a program that supports only an old version is connected with that version.

**Why it matters.** TLS 1.0 and 1.1 were formally deprecated in 2021 by the IETF, the body that sets Internet standards (RFC 8996). A server that accepts them takes connections from old programs using weak methods, and those connections are exposed to known attack techniques. TLS 1.3 removed the unsafe methods from the protocol, and post-quantum key exchange (PQC-01) is available in TLS 1.3 only.

**Example.** A device that has not been updated for years connects with TLS 1.0 and its user enters personal data. That connection is not adequately protected by today's standards. If the server does not accept TLS 1.0, such a connection is never established.

**What is checked.** A connection is attempted with each of TLS 1.0, 1.1, 1.2 and 1.3 to see which versions the server accepts. SSL 3.0 and earlier are not checked separately.

**Fix and impact.** Disable TLS 1.0 and 1.1 and accept only TLS 1.2 and 1.3. Browsers in current use support TLS 1.2 or later. From 2020 the major browsers began to disable TLS 1.0 and 1.1 by default or to warn about them (Firefox 78 and Edge 84 disabled them by default, and Chrome 84 showed a warning page). Very old devices and integrated systems that do not support TLS 1.2 will no longer connect, so check the access log before the change to see whether such connections actually occur.

**Wording for a report.**

> The server's encryption protocol should be limited to TLS 1.2 or later, with TLS 1.3 supported. TLS 1.0 and 1.1 were formally deprecated by the Internet standards body (IETF) in 2021 (RFC 8996), and a server that accepts them takes connections that are exposed to known attack techniques.

## TLS-03 Weak cipher suites

Checks that the server does not accept combinations of cryptographic algorithms that are known to be broken or weak.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | RC4, 3DES, NULL and EXPORT suites are not accepted. | WEB-20 (related), SN (related) | 2.7.1 |

**Concept.** A cipher suite is the set of algorithms used for one TLS connection: how the key is agreed on, how the content is encrypted and how it is verified to be unaltered. When connecting, the browser and the server pick one suite that both support. RC4, DES and 3DES are old encryption methods, NULL suites do not encrypt at all, and EXPORT suites were made deliberately weak to meet the export rules of the 1990s.

**Why it matters.** When a weak suite is enabled, the content of a connection made with it can be decrypted. RC4 was prohibited in TLS in 2015 (RFC 7465), 3DES is the target of the Sweet32 attack published in 2016, and EXPORT suites were exploited by the FREAK and Logjam attacks published in 2015.

**Example.** It is like fitting a door with both a new lock and a worn-out one and letting each visitor choose which to use. The traffic of a visitor who chooses the worn-out lock, or is steered into choosing it, is not protected.

**What is checked.** A connection that offers only weak suites is attempted to see whether the server accepts it. The suites the server accepts are not enumerated one by one. The suites of TLS 1.3 are all safe methods and are not part of this check.

**Fix and impact.** Disable the weak suites and keep only the suites recommended today (AEAD suites). Browsers in current use are not affected. If there are very old devices or integrated systems, check the access log before the change.

**Wording for a report.**

> The server accepts combinations of cryptographic algorithms that are known to be unsafe (the RC4, 3DES, NULL and EXPORT families), so the content of a connection made with them can be decrypted. These combinations should be removed from the server configuration; connections from browsers in current use are not affected.

## TLS-04 Forward secrecy

The property that traffic exchanged in the past cannot be decrypted even if the server's private key leaks later.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | RSA key exchange suites are not accepted. | WEB-20 (related), SN (related) | 2.7.1 |

**Concept.** There are broadly two ways to agree on the key of a TLS connection. In one, a single-use key is created for each connection and then discarded (ECDHE). In the other, the key of every connection is delivered under the one private key the server keeps (RSA key exchange). In the first, the single-use key is discarded after the connection and cannot be recovered from the server's private key, so it has forward secrecy. The second is like opening every room of a building with one master key.

**Why it matters.** With RSA key exchange, an attacker can store encrypted traffic and, on obtaining the server's private key later, decrypt everything stored. A private key can leak through a server compromise, a leaked backup or discarded equipment. TLS 1.3 removed this method from the protocol (RFC 8446).

**Example.** Suppose an attacker has collected a site's encrypted traffic for three years and the server's private key then leaks. If the server used RSA key exchange, all three years of traffic can be decrypted. If it used single-use keys, the past traffic stays unreadable even with the private key.

**What is checked.** A connection that offers only RSA key exchange suites is attempted to see whether the server accepts it.

**Fix and impact.** Disable RSA key exchange suites and keep only ECDHE key exchange suites. Browsers in current use are not affected. If there are very old devices or integrated systems, check the access log before the change.

**Wording for a report.**

> The server accepts a method in which the encryption key of every connection is delivered under the server's one private key (RSA key exchange). With this method a leaked private key allows traffic collected in the past to be decrypted, so the server should accept only the method that uses a single-use key for each connection (ECDHE).

## TLS-05 Certificate validity

Checks that the certificate the server presents has not expired, was issued by a trusted authority and is for the address that was requested.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | The certificate is within its validity period, and the chain and host name match. | WEB-20 (related), SN (related) | 2.7.2 |

**Concept.** A certificate is an electronic identity document in which a certificate authority vouches that the server is the real server for a domain. It states the domain name and a validity period, and the sequence of signatures from the issuer up to a root authority is called the chain. A browser checks all three on every connection.

**Why it matters.** If any of the three is wrong, the browser shows a warning page in place of the site. Most visitors stop there, so the result is the same as an outage. Visitors who grow used to clicking through warnings will also click through the warning for an impostor site.

**Example.** A renewal is missed and the certificate expires. From that moment every visitor sees a warning that the connection is not secure. The server and the application are working normally, but visitors cannot use the site.

**What is checked.** An ordinary TLS connection is made to check the validity period, the chain and the host name against the Mozilla root list. Revocation is not checked. The report also states the expiry date and the number of days left.

**Fix and impact.** Renew an expired certificate, and check that the host name is in the certificate and that the intermediate certificates are sent with it. The CA/Browser Forum, the body of certificate authorities and browser vendors, has decided to shorten the maximum validity of certificates in steps: 200 days from 15 March 2026, 100 days from 15 March 2027 and 47 days from 15 March 2029. Renewing by hand is hard to sustain at that pace, so automatic renewal is advisable.

**Wording for a report.**

> The server's certificate is in a state that browsers do not trust (expired, issuer not verifiable, or not matching the domain), so visitors see a warning page and are in effect unable to connect. The certificate should be renewed or replaced, and automatic renewal should be put in place to prevent a recurrence.

## TLS-06 Certificate key

Checks that the key in the certificate is of a type and length that is strong enough by today's standards.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | The certificate key is RSA 2048 bits or more, or ECDSA P-256 or stronger. | None | 2.7.2 |

**Concept.** A certificate contains the server's public key, and the server keeps the matching private key. The server uses the private key to prove that it owns the certificate. A key has a type (RSA or ECDSA) and a length, and when the length is too short the private key can be computed from the public key.

**Why it matters.** An attacker who has worked out the private key can impersonate the server. The industry rules that certificate authorities follow (the CA/Browser Forum Baseline Requirements) require an RSA key of at least 2048 bits or a key on the elliptic curves P-256, P-384 or P-521. A key below that threshold is considered to leave too little margin against today's computing power.

**Example.** A certificate issued long ago with a 1024-bit RSA key and kept in internal use ever since is such a case.

**What is checked.** The type and length of the key in the certificate received over the TLS connection. Ed25519 and Ed448 keys pass, and DSA keys fail. RSA and ECDSA can both be broken once a large quantum computer exists, but the move of certificates to post-quantum algorithms is outside this check. The post-quantum checks (PQC-01 and PQC-02) cover key exchange.

**Fix and impact.** Generate a new key and have the certificate reissued. The key length of an existing certificate cannot be changed. Reissuing normally has no effect on the service.

The type and length of a new key are often decided by the defaults of the tool that obtains the certificate, and those defaults and recommendations were raised in December 2026. From version 5.11.0 (8 December 2026) Certbot generates ECDSA keys on P-384 (`secp384r1`) by default, and its change log gives as the reason an advisory of the US National Security Agency (NSA) that no longer recommends P-256. According to the change log, for most users new certificates and renewals move to P-384 keys automatically. A certificate that was issued with `--reuse-key` keeps its existing key on renewal, so moving it to P-384 takes a renewal with `--new-key` and the curve given explicitly. Where a P-256 key has to be kept, `--elliptic-curve secp256r1` selects it. On 3 December 2026 Let's Encrypt recommended that ACME clients request 384-bit keys by default for ECDSA certificates and 3072-bit keys for RSA certificates, and stated in the same post that it supports ECDSA keys of both 256 and 384 bits. What changed is the default of the tools and the recommendation of the certificate authority; the pass criterion and the score of this check are unchanged. A server certificate with an RSA 2048-bit key or a P-256 key still passes. On a server with automatic renewal the key can change at the first renewal after the tool is updated, so clients that pin the public key of the server certificate have to be checked before that renewal. P-384 and RSA 3072 bits are not post-quantum algorithms either.

On 30 December 2026 five US agencies (the Office of the Director of National Intelligence, the Office of the National Cyber Director, the National Security Agency, the Cybersecurity and Infrastructure Security Agency and NIST) published a follow-up joint statement on post-quantum cryptography. It names four kinds of public-key cryptography whose replacement it asks to be treated with more urgency. Three of them, DSA, deprecated Diffie-Hellman groups and pairing-based elliptic-curve cryptography, it calls the most vulnerable and says should be mitigated immediately. The fourth is cryptography on prime-field elliptic curves other than P-384 and P-521, for which it gives ECDH on P-256, ECDSA on P-256 and Ed25519 as examples, and which it says should be transitioned quickly. The statement advocates an accelerated migration to NIST's post-quantum standards, sets no deadline, and mentions neither RSA nor TLS. For the prime-field curves it refers to a Cybersecurity Advisory of the NSA and to guidance of NIST and CISA. The NSA advisory was not read for this document, so it is not confirmed here that it is the advisory Certbot's change log cites. The statement is a recommendation by government agencies, not a rule for certificate authorities or browsers, and it does not change this check: a server certificate with a P-256 key or an Ed25519 key still passes. An operator who follows the statement chooses P-384 when a new ECDSA key is generated, which is what the changed defaults described above already do.

**Wording for a report.**

> The server's certificate uses a key that falls short of the current industry rules (RSA 2048 bits or more, or ECDSA P-256 or stronger). A weak key makes it possible for a third party to impersonate the server, so the certificate should be reissued with a new key that meets the rules.

## TLS-07 HSTS

A setting that tells the browser to connect to this site over HTTPS only from now on.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | The max-age of Strict-Transport-Security is six months or more. | SN (related) | 2.10.3 |

**Concept.** HSTS (HTTP Strict Transport Security) is an instruction the server sends in the `Strict-Transport-Security` response header (RFC 6797). A browser that has received it remembers the site for the period given in `max-age` and, before sending any HTTP request to that site, changes the request to HTTPS itself. During that period it also refuses a connection whose certificate has a problem.

**Why it matters.** The HTTPS redirect (TLS-01) takes effect only after the visitor's first request has gone out over HTTP. An attacker who intercepts that first request can relay the traffic without ever passing the visitor on to HTTPS. A browser that remembers HSTS sends even the first request over HTTPS, so there is nothing to intercept.

**Example.** On the wireless network of an airport an attacker intercepts a visitor's HTTP request and shows a fake page. If the visitor's browser received the HSTS instruction on an earlier visit, the request goes out over HTTPS from the start and there is no HTTP request to intercept.

**What is checked.** Whether the HTTPS response for the first page has the header with a `max-age` of six months (180 days) or more. HSTS works only after the browser has received the header once, so it does not protect the very first visit. The HSTS preload list, which is built into browsers, covers that gap, and the report says whether the header meets what the list requires (a `max-age` of one year or more, `includeSubDomains` and `preload`). Whether the domain is actually on the list is not checked.

**Fix and impact.** Add the header to HTTPS responses. This fix needs to be tested before it is applied. Browsers remember the instruction for the `max-age` period, so once applied it is hard to undo within that period. `includeSubDomains` applies it to every subdomain, so a subdomain that does not support HTTPS becomes unreachable. One approach is to apply a short `max-age` first, confirm that nothing breaks and then lengthen it.

**Wording for a report.**

> The site does not apply the setting that instructs browsers to connect over HTTPS only (HSTS), or applies it for less than six months. Without it, a visitor's first HTTP request can be intercepted and steered to an unencrypted connection. The setting should be applied; because it is hard to undo for a period once applied, HTTPS support on the subdomains should be confirmed first.

## TLS-08 CA keys in the certificate chain

Checks whether a certificate of the certificate authority (CA) that issued the server certificate has a key of the kind that the major browsers have announced they will stop trusting.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | No CA certificate in the certificate chain has an ECDSA P-256 key. | None | 2.7.1 |

**Concept.** A server certificate is signed by an intermediate certificate of the certificate authority, and the intermediate certificate is signed in turn by a root certificate. This sequence is the chain, and each certificate in it has a key that it signs with. ECDSA P-256 is a signature scheme on the elliptic curve P-256 (secp256r1) and has been widely used for the intermediate certificates of certificate authorities. This check looks at the keys of the certificate authority, which is not the same thing as the key of the server certificate itself (TLS-06).

**Why it matters.** In December 2026 the Chrome Root Program announced that from 00:00 UTC on 15 March 2027 it will not trust a certificate whose chain to a root in the Chrome Root Store contains a CA certificate (root, subordinate CA or cross-certificate) with an ECDSA P-256 key. This applies whenever the certificate was issued and whenever it expires, enforcement is expected in Chrome 164 and later, and after that date visitors to such a site see a full-page warning. Mozilla announced that Firefox will stop trusting root and intermediate certificates with P-256 keys from the same date. Chrome gives the growing urgency of the move to post-quantum cryptography as the reason. By the count of the Chrome Root Program, about 25% of the unexpired TLS certificates trusted by Chrome had been issued by such CAs at the time of the announcement.

Microsoft has announced two dates, and the one for Windows is earlier. The Microsoft Edge team announced on 4 December 2026 that by 15 March 2027 Edge plans to stop trusting any site certificate that chains to a CA with an ECDSA P-256 key. On the same day the Microsoft Trusted Root Program announced that it will remove trust in ECDSA P-256 root certificates, on Windows on 23 February 2027 and in Microsoft Edge on 15 March 2027; for other Microsoft products it says that plans are being evaluated. The announcement of the root program names root certificates and does not mention intermediate certificates. For a chain whose root certificate has a P-256 key, software that validates certificates with the trust list of Windows is therefore affected about three weeks before the browsers, unless there is another path to a root that stays trusted. The announcement does not list which software that is.

Android has announced that it will follow. A post on the Android Developers Blog of 29 December 2026 states that Android plans to distrust public root and intermediate CA certificates with ECDSA P-256 keys shortly after Chrome's transition in March 2027, and that the changes it describes reach supported devices running Android 12 and higher automatically. The post gives no exact date. It states that ECDSA P-256 leaf certificates remain accepted and encourages migrating them to P-384 as well. Apps that use Android's default TLS configuration are therefore affected along with the browsers.

**Example.** A site that renews 90-day certificates automatically receives a certificate from an intermediate certificate with a P-256 key in late December 2026. That certificate is still within its validity period on 15 March 2027, but from that day visitors using Chrome and Firefox see a warning page. Nothing has changed in the server configuration or the certificate, so the cause is hard for the operator to find.

**What is checked.** On a TLS connection whose certificate verified, the key types of the CA certificates (intermediate and root) on the verified path from the server certificate to a root in the trust list. The key of the server certificate is outside the announced action and is not looked at. The trust list is the Mozilla root list, which can differ from the Chrome Root Store and from the trust list of Windows, and the path a browser or Windows builds can differ from the path this check saw. When certificate verification fails (TLS-05 fails) there is no path to look at, and the verdict is "could not check". Before 15 March 2027, when browsers still connect without a problem, the verdict is nevertheless a fail if such a key is present. When the target is behind a CDN, the chain of the certificate the CDN presents is measured.

**Fix and impact.** This cannot be fixed in the server configuration. The chain is decided by the certificate authority that issues the certificate, so ask the certificate authority, or the hosting or CDN provider, when issuance moves to another chain, and replace the certificate with one issued from the new chain before that date. When the root certificate of the chain has a P-256 key, the date to work to is 23 February 2027, the date Microsoft announced for Windows, and the fail summary of this check states it. The Chrome Root Program recommends P-384, or RSA of at least 3072 bits, for new CA keys. Certificate authorities are announcing their plans as well. Google Trust Services, for example, has announced that it will revoke all its intermediate certificates with P-256 keys by 15 March 2027 and deploy new intermediate certificates with keys of P-384 or higher. A site with automatic renewal gets the new chain on a renewal after the certificate authority has made the change, so check this item again after renewing. Replacing the certificate normally has no effect on the service. A client that pins a particular intermediate certificate, however, can fail to connect after the replacement. For the new chain the Android post recommends P-384 ECDSA or RSA, and where P-384 is chosen and older devices that do not support it have to be served (it names Android 7.0), serving an RSA chain as well. It also asks app developers to remove or update hardcoded pins, especially those with P-256 in their chain, before March 2027.

**Wording for a report.**

> The server's certificate was issued through a certificate authority certificate that uses an ECDSA P-256 key. Chrome and Firefox have announced that from 15 March 2027 they will not trust certificates with such a chain, and after that date visitors will see a warning page. The certificate should be replaced before then with one issued from another chain, in consultation with the certificate authority or the hosting provider.

When the root certificate of the chain also has such a key, add to this wording that Microsoft has announced it will remove trust in such root certificates on Windows on 23 February 2027, and that the replacement should be completed before that date.

## TLS-09 TLS enabled

Whether the site can be reached over TLS at all.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | A TLS connection can be made on port 443. | WEB-20, SN (related) | 2.7.1 |

**Concept.** TLS encrypts the traffic between a browser and a server. A web server offers it on port 443, and an address that starts with `https://` goes there. A server that has no certificate set up, or does not listen on port 443, can only be reached over plain HTTP on port 80.

**Why it matters.** Without TLS, everything a visitor sends and receives travels as plain text, and anyone on the path can read or change it. The KISA guide's item on enabling SSL/TLS (WEB-20) rates a server as good when the SSL/TLS setting is enabled and as vulnerable when it is disabled, and gives as the threat that plain-text traffic can be stolen by simple eavesdropping and changed on the way. The other TLS checks ask how well TLS is set up. This check asks only whether it is there, which is what the item asks.

**Example.** A site that was opened for a short event is served over HTTP only, and its sign-up form sends names and telephone numbers as plain text.

**What is checked.** Whether a TLS connection was made on port 443 during the scan: an HTTPS answer, an answer to a TLS handshake or a handshake that reached the certificate each count. No connection is made for this check alone. The verdict is a fail only when port 443 refuses the connection while port 80 answers over HTTP, a redirect included: a host name that sends visitors on to another host over HTTP still takes their first request without encryption. When port 443 does not answer for another reason, such as a timeout, a firewall in between cannot be told apart from a server without TLS, and the verdict is "could not check". Ports other than 443 and the web server configuration are not looked at. A pass says nothing about the protocol versions or the certificate, which TLS-02 to TLS-08 judge, and when the target is behind a CDN, it is the CDN's TLS that answers.

**Fix and impact.** Obtain a certificate and enable TLS on port 443 in the web server configuration, then send HTTP requests on to HTTPS (TLS-01). The KISA guide records the impact of the fix as none in ordinary cases. Pages that load images or scripts from `http://` addresses have to be changed to `https://`, because browsers block such mixed content on an HTTPS page.

**Wording for a report.**

> The site answers over HTTP on port 80 and refuses connections on port 443, so it cannot be reached over TLS. Traffic sent to it over HTTP can be read and changed on the way, so a certificate has to be installed and TLS enabled.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): items WEB-20 (Enable SSL/TLS), WEB-21 (HTTP redirection) and SN (Plaintext data transmission)
- [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996): deprecating TLS 1.0 and TLS 1.1
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446): TLS 1.3
- [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465): prohibiting RC4 cipher suites
- [Sweet32](https://www.sweet32.info/), [CERT/CC VU#243585 (FREAK)](https://kb.cert.org/vuls/id/243585), [Logjam](https://weakdh.org/): attacks on weak cipher suites
- [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797): HTTP Strict Transport Security, and the [requirements of the HSTS preload list](https://hstspreload.org/)
- [CA/Browser Forum Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/): requirements for certificate keys and the schedule of maximum validity
- Changes to the defaults and recommendations for certificate keys: [Certbot change log](https://raw.githubusercontent.com/certbot/certbot/main/certbot/CHANGELOG.md) (5.11.0, 8 December 2026), [announcement by Let's Encrypt](https://letsencrypt.org/2026/12/03/crypto-algorithms) (3 December 2026). The NSA advisory that Certbot gives as the reason was not read
- Joint statement of five US agencies: [USG Follow-Up Joint Statement on Post Quantum Cryptography](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) (NIST, 30 December 2026). The NSA Cybersecurity Advisory that the statement refers to was not read
- End of browser support for TLS 1.0 and 1.1: [Firefox 78 release notes](https://www.firefox.com/en-US/firefox/78.0/releasenotes/), [Microsoft Edge schedule notice](https://blogs.windows.com/msedgedev/2020/03/31/tls-1-0-tls-1-1-schedule-update-edge-ie11/), [Chrome 84 removals](https://developer.chrome.com/blog/chrome-84-deps-rems/)
- Distrust of ECDSA P-256 CA keys: [announcement on the Google security blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (3 December 2026, updated 11 December), [announcement by the Chrome Root Program](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (4 December 2026), [announcement by Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) (10 December 2026), [announcement by the Microsoft Trusted Root Program](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md) (4 December 2026, "Microsoft to Remove Trust in ECDSA P-256 Root Certificates"), [announcement by the Microsoft Edge team](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/) (4 December 2026), [transition plan of Google Trust Services](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults) (December 2026), [post on the Android Developers Blog](https://developer.android.com/blog/posts/securing-androids-network-connections-for-the-quantum-era) (29 December 2026)
