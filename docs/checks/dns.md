English | [한국어](dns.ko.md)

# Check guide: DNS

The three checks DNS-01 to DNS-03 look at the two parts of a domain's DNS settings that bear directly on trust in its web service. One is the CAA record, which says which certification authorities may issue certificates for the domain. The other is DNSSEC, which lets a DNS answer be verified as not forged. DNS (the Domain Name System) turns a domain name into the address of a server, and both a visitor's connection and the issuance of a certificate start from a DNS answer. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## How the lookups are made

The DNS checks send no request to the scanned server. What they look at is not on the server but in the public DNS. They are therefore part of the default scan and run without an option.

- Lookups go to two public DNS resolvers (Cloudflare, Google) over DNS over HTTPS. These are the resolvers that ownership verification asks for the TXT record, and no option or environment variable changes them.
- The domain's name servers are not contacted directly. No zone transfer (AXFR) request is sent.
- One resolver is asked at most 12 questions. For an ordinary domain it is about 6.
- Both resolvers validate DNSSEC signatures. The validation result that an answer carries (the AD flag) is used for the verdict.
- When the two resolvers answer differently, the verdict is "Could not check". Shortly after a DNS change the answers can differ while the change spreads. When only one resolver answered, its answer decides, and the resolver that did not answer is recorded in the observed values.
- The lookups are not requests to the server, so they are not in the "Requests sent" table of the report and do not count against the request limit (100 connections). The names asked and the records received are recorded in the observed values of each check.

| ID | Check | Records looked up |
| --- | --- | --- |
| DNS-01 | CAA records | CAA records of the host name and of its parent names, climbing to the top-level domain until a name has records |
| DNS-02 | DNSSEC signing | DS records of the registrable domain, and the address records (A or AAAA) of the host name |
| DNS-03 | DNSSEC algorithms | DS and DNSKEY records of the registrable domain |

The KISA "Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" has no item on CAA or DNSSEC. Its DNS items are in the server chapters: U-49 (DNS security patches), U-50 (DNS zone transfer settings), U-51 (no insecure dynamic updates in the DNS service), W-25 (DNS zone transfer settings) and W-32 (DNS service operation). They look at settings inside a DNS server. The three checks therefore show "None" under KISA, and their verdicts rest on the internet standards (RFCs) listed under [References](#references). The mapping to ISMS-P criteria follows the way the other checks are mapped and is webposture's reading; those criteria do not ask for DNS settings directly.

## DNS-01 CAA records

Checks that the DNS names the certification authorities that may issue certificates for this domain.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | The CAA records that apply to the host name say which certification authorities may issue certificates. | None | 2.7.2 |

**Concept.** A certification authority (CA) issues a certificate after confirming that the applicant controls the domain. There are many publicly trusted authorities, and unless something says otherwise, any of them may issue a certificate for this domain. A CAA (Certification Authority Authorization) record is a DNS record in which the owner of a domain names the authorities that may issue its certificates (RFC 8659). An authority looks the record up before it issues, and must not issue when it is not named. A record applies to its own name and to the names below it. The `issue` property names the authorities that may issue certificates, and the `issuewild` property the authorities that may issue wildcard certificates.

**Why it matters.** When the confirmation procedure of a single authority has a flaw, or is deceived, someone who does not own a domain can obtain a valid certificate for it. A fake site with such a certificate is shown by browsers as the real one. CAA records limit the authorities that can issue to the ones actually in use, and so narrow where such a mistaken issuance can happen. They also serve as a control that keeps certificates from being issued by an authority the organisation has not approved.

**Example.** A company has decided to use one certification authority only. Without a CAA record, nothing in the DNS stops a third party from applying to another authority, one with a weaker confirmation procedure, for a certificate for the company's domain. With a CAA record that names only the authority in use, another authority must not issue even when it receives the application.

**What is checked.** The first CAA records found when climbing from the host name to its parent names, which is the order a certification authority follows, are looked at, and the check passes when they hold at least one `issue` property. It fails when there is no record, or when there are only a reporting contact (`iodef`) or `issuewild` properties, which do not restrict ordinary certificates. Whether the authority that issued the certificate the server uses is among the named ones is not compared. Whether the named authorities are the right ones, and whether authorities in fact honour the record, are not checked either. A CAA record is looked up by an authority at the time of issuance and not by browsers, so it has no effect on certificates that were already issued.

**Fix and impact.** Add CAA records to the domain's DNS that name the authorities you get certificates from. Before applying them, find out which authority issued the current certificate and which one automatic renewal uses. An authority that is not named refuses new certificates and renewals, so a missing authority makes renewal fail and can end in an expired certificate. When a CDN or hosting provider obtains the certificate for you, the authorities it names have to be included, and it is worth checking whether subdomains use another authority.

**Wording for a report.**

> The domain has no DNS record (CAA) that names the certification authorities allowed to issue its certificates. Any publicly trusted authority may therefore issue a certificate for this domain, which widens the room for a third party to obtain a valid certificate when an authority's confirmation procedure is abused. A CAA record that names only the authorities actually in use should be added, after confirming that the authority used for automatic certificate renewal is not left out.

## DNS-02 DNSSEC signing

Checks that the domain is signed, so that its DNS answers can be verified as not forged.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | The domain is signed with DNSSEC and the address answer for the host validates. | None | 2.10.3 |

**Concept.** DNS was designed without a way to tell whether an answer is genuine. DNSSEC (DNS Security Extensions) attaches digital signatures to the DNS records of a domain, so that whoever receives an answer can verify that it is what the domain's administrator published. The zone of the domain is signed, and a DS record, which is a fingerprint of the signing key, is published in the parent zone (such as `.kr` or `.com`). Trust then runs from the root down to the domain. DNSSEC verifies that answers were not altered. It does not encrypt lookups.

**Why it matters.** When a domain is not signed, a DNS answer that was forged on its way cannot be told from a genuine one. A forged answer can send visitors to another server, and it can deceive the procedure by which a certification authority confirms control of a domain, so that a certificate is issued. The CA/Browser Forum requires publicly trusted authorities to validate the signatures of domains that use DNSSEC in their CAA lookups and in the DNS lookups made to confirm control of a domain (Ballot SC-085, in effect from 15 March 2026). For a signed domain, the CAA records and the issuance procedure are therefore protected from forged DNS answers. A visitor's connection is protected first by HTTPS and the certificate, which is why webposture gives this check low severity.

**Example.** An attacker sends a forged answer to a certification authority's DNS lookup, so that the name used to confirm control of the domain appears to point at the attacker's server. When the domain is signed, an authority that validates signatures does not accept the forged answer.

**What is checked.** Whether the parent zone holds a DS record for the registrable domain (such as `example.co.kr`), and whether the two resolvers mark the address answer for the scanned host name as validated. Even when the domain is signed, a host name that is an alias (CNAME) for a name in another zone that is not signed gets an answer that does not validate. The check then fails, and the report names the target of the alias. When a resolver answers with an error but answers normally once validation is turned off, the verdict is that DNSSEC validation fails. Other host names of the same domain and mail records are not checked. Whether the DNS a visitor uses validates signatures is outside this check.

**Fix and impact.** Turn on DNSSEC signing at the DNS service, and have the DS record published in the parent zone through the domain registrar. Both steps have to be complete. When the DS record does not match the zone's signing key, visitors whose DNS validates signatures cannot reach the site, so publish exactly the values the DNS service gives and scan again afterwards. The same outage can happen when the DNS service or the registrar is changed, so DNSSEC belongs in the procedure for such a change. When the DNS service or registrar in use does not support DNSSEC, nothing can be done there, and when the target of an alias is in another provider's zone, whether that zone is signed is up to that provider.

**Wording for a report.**

> The domain does not use DNSSEC, which lets DNS answers be verified as unaltered. Attacks that use forged DNS answers to lead visitors to another server, or to deceive the procedure for issuing a certificate, can therefore not be detected in the DNS. DNSSEC can be applied by turning on signing at the DNS service and publishing a DS record in the parent zone through the registrar. A mismatch in these settings leads to an outage, so the result should be confirmed after it is applied.

## DNS-03 DNSSEC algorithms

Checks that no algorithm that is ruled out for DNSSEC signing or delegation is in use.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | No algorithm that is ruled out for DNSSEC signing or delegation is in use. | None | 2.7.1 |

**Concept.** DNSSEC signatures can be made with several cryptographic algorithms, each of which has a number. The DNSKEY records of a domain carry the signing keys and the number of their algorithm, and the DS record in the parent zone carries the number of the hash (digest) algorithm used for the fingerprint of the key. The internet standards give a recommendation on the use of each algorithm, and change it to rule an algorithm out once it is no longer considered safe.

**Why it matters.** A signature made with a weak algorithm may be forged, which weakens the protection DNSSEC gives. RFC 9904 (November 2025) rules out signing with the RSAMD5, DSA and ECC-GOST families of algorithms, and RFC 9905 (November 2025) rules out creating keys, signatures and DS records with the signing algorithms that use SHA-1 (RSASHA1 and RSASHA1-NSEC3-SHA1). When the validating side does not support such an algorithm, the domain is treated as an unsigned one, so DNSSEC is in place and still gives no protection.

**Example.** A domain was signed with DNSSEC long ago and its settings were never changed, so it is still signed with an algorithm based on SHA-1. A DNS that has stopped supporting SHA-1 signatures treats this domain like one that is not signed.

**What is checked.** The algorithm numbers in the DS and DNSKEY records of the registrable domain. The check fails when a signing algorithm is one of RSAMD5 (1), DSA (3), RSASHA1 (5), DSA-NSEC3-SHA1 (6), RSASHA1-NSEC3-SHA1 (7) or ECC-GOST (12), or when the digest of a DS record is SHA-1 (1) or GOST R 34.11-94 (3). One record with a ruled-out algorithm is enough to fail, even next to records with recommended algorithms. RSASHA512 (10) is an algorithm RFC 9904 does not recommend for signing; the report mentions it, and the verdict does not change. The length of RSA keys is recorded in the observed values and not judged. When the domain is not signed there is nothing to look at, and the verdict is "Not applicable". The validity period of signatures and the schedule of key changes are not checked.

**Fix and impact.** Move the zone to a recommended signing algorithm (ECDSAP256SHA256, ED25519 or RSASHA256) and publish the DS record with a SHA-256 digest. An algorithm change has to add the keys and signatures of the new algorithm, then replace the DS record in the parent zone, then remove the old keys. In the wrong order DNSSEC validation fails and an outage can follow. With a managed DNS service, follow the procedure that service provides for the change.

**Wording for a report.**

> The domain uses, for DNSSEC signing or delegation, an algorithm that the internet standards rule out. A DNS that does not support such an algorithm treats the domain as unsigned, so the protection of DNSSEC does not apply. The algorithm should be replaced with a recommended one, following the procedure of the DNS service, because a change made in the wrong order leads to an outage.

## References

- [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659): DNS CAA records (November 2019). The order in which the applicable records are found, the meaning of the `issue` and `issuewild` properties, and how records without a property that restricts issuance are treated
- [CA/Browser Forum, Ballot SC-085v2](https://cabforum.org/2025/06/18/ballot-sc-085v2-require-validation-of-dnssec-when-present-for-caa-and-dcv-lookups/): the decision that certification authorities validate DNSSEC in CAA lookups and in the DNS lookups made to confirm control of a domain (in effect from 15 March 2026)
- [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904): recommendations for DNSSEC cryptographic algorithms and the process for updating them (November 2025, replacing RFC 8624). The tables of recommendations for signing algorithms and DS digest algorithms
- [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905): deprecating the use of SHA-1 in DNSSEC signature algorithms (November 2025)
- [KISA press release, 7 September 2026](https://www.kisa.or.kr/402/form?postSeq=2633) (in Korean): an outline of DNSSEC and the notice of the change of the root zone's key signing key (KSK)
- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure": the DNS items of the server chapters (U-49, U-50, U-51, W-25, W-32). The guide has no item that corresponds to the three checks in this document
- KISA, ISMS-P certification criteria handbook (November 2023): 2.7.1 application of cryptographic policy, 2.7.2 cryptographic key management, 2.10.3 public server security. The mapping to these three criteria is webposture's reading
- The RFCs and the CA/Browser Forum document were read in December 2026. The checks were tested with mock answers and have not yet been run against the answers of the real public resolvers. Statistics on the use of DNSSEC among domains in Korea were not confirmed
