English | [한국어](pqc.ko.md)

# Check guide: post-quantum

The two checks PQC-01 and PQC-02 look at whether the server can make connections with encryption that is prepared for quantum computers. Post-quantum cryptography (PQC) means cryptographic methods designed to be hard to break even with a quantum computer. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## PQC-01 Hybrid key exchange

Checks that the server can agree on a connection's encryption key using a classical method and a post-quantum method together.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | At least one TLS 1.3 hybrid ML-KEM key exchange group is supported. | None | 2.7.1 |

**Concept.** Each time they connect, the browser and the server agree on an encryption key for that connection alone, in a step called key exchange. The key exchange methods in wide use today can be broken once a sufficiently large quantum computer exists. ML-KEM is the post-quantum method for key exchange that the US National Institute of Standards and Technology (NIST) standardized in August 2024 (FIPS 203). Hybrid key exchange uses a classical method and ML-KEM together, so that the connection stays protected as long as either one is secure. It is like fastening two locks at once. The three hybrid groups used in TLS 1.3 were standardized in RFC 10024 in August 2026.

**Why it matters.** Even though quantum computers are not yet practical, the risk begins with today's traffic. An attacker can store the encrypted traffic exchanged today and decrypt it once a quantum computer is available. This is called a "harvest now, decrypt later" attack. The longer the information a service exchanges has to stay protected, the sooner the service needs to move. In its transition guidance of October 2026 (NIST IR 8547), NIST classifies public-key cryptography that is vulnerable to quantum computers as deprecated after 2030 and disallowed after 2035. In Korea a national master plan for the transition to post-quantum cryptography was announced in July 2023; according to press reports its target is to move the country's cryptographic systems by 2035, and a draft standard published in November 2026 brings the target for critical systems such as state secrets and infrastructure forward to 2031. For the financial sector, the Financial Services Commission set out a transition plan at a roundtable on 28 December 2026. According to press reports, a public-private council is to be formed in January 2027 to draw up a roadmap and guidelines, the five-stage procedure of the National Intelligence Service's transition guidebook is to be applied, the shared electronic finance network and the internet banking and card payment systems of large financial companies are to move first, and large financial companies are to submit transition plans to the Financial Supervisory Service. One of the reports adds that existing cryptography and post-quantum cryptography are to be run together (a hybrid approach) during the transition. The reports name no algorithm and no completion year, and do not say which protocols the plan covers. In the United States, five agencies published a follow-up joint statement on 30 December 2026 that asks for the migration to NIST's post-quantum standards to be accelerated. It says that cryptography on prime-field elliptic curves other than P-384 and P-521 (its examples are ECDH and ECDSA on P-256, and Ed25519) should be transitioned quickly, sets no deadline, and does not mention TLS or hybrid key exchange; [TLS-06](tls.md#tls-06-certificate-key) describes it in more detail.

**Example.** Information sent this year that has to be kept for a long time (contract terms, personal data and so on) is collected in encrypted form and decrypted ten years later. If the information still has to be protected in ten years, the time to reduce the risk is now, when it is sent, not when it is decrypted.

**What is checked.** Whether the server supports at least one of the three hybrid groups defined in RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`). The check covers key exchange only; the move of the digital signatures used in certificates to post-quantum algorithms is outside it (see "Post-quantum transition of certificates" below). When the target is behind a CDN, the CDN's settings are measured, not the origin server's.

**Fix and impact.** Enable a hybrid group in the server configuration. The server software may need to be updated (nginx and Apache need OpenSSL 3.5 or later, and Caddy needs 2.10 or later). With a CDN or load balancer, enable it in that service's settings. A browser that does not support hybrid groups connects with a classical method, so existing visitors are not affected. On the browser side support has already begun. Firefox added it in version 132 (October 2024, desktop), Chrome announced the move to this method from version 131, and Apple states that it is supported from iOS 26 and macOS 26. Once the server enables the feature, connections with these browsers can use hybrid key exchange.

Android apps are joining the browsers. According to a post on the Android Developers Blog of 29 December 2026, `X25519MLKEM768` is being rolled out as the preferred TLS 1.3 key exchange on supported devices running Android 12 and higher through January 2027. The post states that WebView, HttpEngine, Cronet and Chrome already prefer it, and that Conscrypt, which `HttpsURLConnection` and OkHttp in its default configuration use, is to follow in January 2027 through Google Play system updates, with its default order changing from X25519, P-256, P-384 to `X25519MLKEM768`, P-384, X25519, P-256. It asks operators to deploy `X25519MLKEM768` on their back ends and CDNs, because both the server and the client have to support it, and to verify two things on the server side: that endpoints handle a TLS ClientHello split across several TCP segments (and larger QUIC Initial packets), and that servers and firewalls, bot protection and denial-of-service protection in particular, handle a change of key exchange groups and signature algorithms correctly. A hybrid key share makes the ClientHello larger, which is why the first of these matters. This check reports whether the server supports a hybrid group. It does not reproduce the ClientHello of an Android client, so what the equipment in front of the server does with one has to be tested separately. The post describes a plan, and the dates can change.

On Apache, a server that includes the TLS options file installed by Certbot (`options-ssl-apache.conf`) also needs its Certbot version checked. The options file installed up to Certbot 5.11.0 contains an `SSLOpenSSLConfCmd Curves` line that sets the key exchange groups to `X25519`, `prime256v1` and `secp384r1`. That list has no hybrid group, so a server on which the line applies may be unable to use a hybrid group even after OpenSSL is updated to 3.5 or later. From version 5.12.0 (15 December 2026) Certbot installs an options file without that line on Apache built with OpenSSL 3.5.0 or later, and its change log states that the file allows ML-KEM hybrid handshakes. On Apache built with an older OpenSSL it continues to install the file with the line. According to the header of the options file, Certbot cannot update a file that was modified by hand, so on such a server the line has to be corrected by hand. The change log names Apache only for this change, and the options files that Certbot installs for nginx have no line that sets the groups. This was confirmed in Certbot's change log and source, not on a running server. The pass criterion and the score of this check are unchanged.

**Wording for a report.**

> The server does not support the key exchange method that is prepared for quantum computers (hybrid ML-KEM). Encrypted traffic sent today can be collected and decrypted later with a quantum computer, so services that handle information needing long-term protection should move first. The method was published as an Internet standards document (RFC 10024) in August 2026, and enabling it on the server does not affect users whose software does not support it.

## PQC-02 Hybrid preferred

Checks that the server chooses the hybrid method when a browser offers classical and hybrid methods together.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | A hybrid group is selected when the client offers it together with classical groups. | None | 2.7.1 |

**Concept.** At the start of a connection the browser offers the list of key exchange methods it supports, and the server chooses one of them. Depending on the order of preference in the server configuration, a server that supports a hybrid method can still choose a classical one first.

**Why it matters.** A server may support a hybrid method, but if it does not choose it for actual connections, those connections are protected by a classical method. In that case the server meets PQC-01 while its real traffic remains unprepared for quantum computers.

**Example.** It is like installing a new lock and continuing to use only the old one.

**What is checked.** A connection that offers hybrid and classical groups together is attempted to see which group the server chooses. When the server supports no hybrid group (PQC-01 fails) there is nothing to check, and the verdict is "not applicable".

**Fix and impact.** Put the hybrid group ahead of the classical groups in the server's list of key exchange groups. Only the order changes, and a browser that does not support hybrid groups connects with a classical method, so there is no impact.

**Wording for a report.**

> The server supports the key exchange method that is prepared for quantum computers, but chooses a classical method first for actual connections. Changing only the order of preference in the configuration applies the new method to connections with browsers that support it, and existing users are not affected.

## Post-quantum transition of certificates

PQC-01 and PQC-02 cover key exchange, and the digital signatures of certificates are not part of the verdicts or of the post-quantum readiness score. The transition of certificates has not reached production yet. The plans announced in December 2026 are as follows.

- Chrome has stated that completing the post-quantum transition of the web requires post-quantum authentication through Merkle Tree Certificates (MTC). It has announced that it will support MTC and is working with certificate authorities to make them available early in 2027.
- Google Trust Services has announced that it plans to offer an MTC test endpoint in January 2027. MTC is a way to apply post-quantum signatures such as ML-DSA to TLS certificates while reducing the size of the signatures carried in the handshake.
- Mozilla has given the first quarter of 2027 as its target for MTC support in Firefox.
- Android has announced that it plans to add support for private ML-DSA trust anchors early in 2027 and a post-quantum trust store based on MTC later in the year, and to distrust public root and intermediate certificates with ECDSA P-256 keys shortly after Chrome's transition in March 2027.
- Ahead of that, Chrome and Firefox plan to stop trusting CA certificates with ECDSA P-256 keys from 15 March 2027 and Microsoft Edge by the same date, and Microsoft plans to remove trust in root certificates with such keys on Windows earlier, on 23 February 2027. [TLS-08](tls.md#tls-08-ca-keys-in-the-certificate-chain) checks whether a site is affected. P-384 and RSA, the keys recommended in their place, are not post-quantum algorithms, so the verdict of TLS-08 is not part of the post-quantum readiness score.

These are plans as announced, and the dates can change. The current version does not check MTC or certificates with post-quantum signatures.

## References

- [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024): hybrid key exchange groups for TLS 1.3 (August 2026)
- [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): the ML-KEM standard (13 August 2024)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final): Transition to Post-Quantum Cryptography Standards (final, October 2026)
- [NIST, What Is Post-Quantum Cryptography?](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography): an explanation of post-quantum cryptography and the harvest-now, decrypt-later threat for general readers
- [KISA, post-quantum cryptography page](https://seed.kisa.or.kr/kisa/ngc/pqc.do) (in Korean): the announcement of the national master plan (July 2023). The 2035 target and the draft standard of November 2026 were confirmed from press reports, not from this page
- Financial Services Commission, roundtable on the financial sector's transition to post-quantum cryptography (28 December 2026): confirmed from press reports (in Korean: [Daily Secu](https://www.dailysecu.com/news/articleView.html?idxno=210566), [Financial News](https://www.fnnews.com/news/202612281741402028), [Dailian](https://www.dailian.co.kr/news/view/1732667/%EA%B8%88%EC%9C%B5%EC%9C%84-%EA%B8%88%EC%9C%B5%EA%B6%8C-%EC%96%91%EC%9E%90%EB%82%B4%EC%84%B1%EC%95%94%ED%98%B8-%EC%A0%84%ED%99%98-%EC%B6%94%EC%A7%84-2026)). The Commission's own press release was not confirmed, and the hybrid approach is stated in the Dailian report only
- Browser support: [Firefox 132 release notes](https://www.firefox.com/en-US/firefox/132.0/releasenotes/), [Google Security Blog on the change in Chrome 131](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html), [Apple support document](https://support.apple.com/en-us/122756). Chrome is described from its announced plan; a notice after the release was not confirmed
- Android: [Securing Android's network connections for the quantum era](https://developer.android.com/blog/posts/securing-androids-network-connections-for-the-quantum-era) (Android Developers Blog, 29 December 2026)
- Joint statement of five US agencies: [USG Follow-Up Joint Statement on Post Quantum Cryptography](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) (NIST, 30 December 2026)
- Certbot's options file for Apache: [Certbot change log](https://raw.githubusercontent.com/certbot/certbot/main/certbot/CHANGELOG.md) (5.12.0, 15 December 2026). The content of the options file and the condition that selects it were confirmed in the source of the Certbot repository at the tags 5.11.0, 5.12.0 and 5.12.1 and on the main branch (1 January 2027)
- Plans for certificates: [announcement on the Google security blog](https://blog.google/security/keeping-https-connections-safe-in-chrome/) (3 December 2026), [announcement by Google Trust Services](https://developers.google.com/public-key-infrastructure/updates/december2026-issuing-ca-defaults) (December 2026), [announcement by Mozilla](https://groups.google.com/a/mozilla.org/g/dev-security-policy/c/Hz2eddjL68c) (10 December 2026)
