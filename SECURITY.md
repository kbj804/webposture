# Security policy

English | [한국어](SECURITY.ko.md)

## Reporting a vulnerability

If you find a security vulnerability in webposture, do not open a public issue. Report it privately through **Report a vulnerability** on the **Security** tab of this repository.

The following problems are handled first.

- A way to skip or deceive ownership verification
- A way to make requests go to a target other than the verified domain, or to an internal network address
- A leak of tokens or scan results to a place that was not intended

Please include steps to reproduce and the affected version.

## Supported versions

Fixes are made to the most recent release and to the `main` branch.

## Position on misuse

webposture is designed to check only domains that you own or are authorized to test. For that reason ownership verification cannot be turned off and no offensive requests are sent.

Because it is open source, nothing can stop someone from editing the code to remove verification. This project does not support such use. Scanning sites without permission can carry legal liability.

If you see a case of webposture being misused, please report it through the same channel.

## What ownership verification protects

Ownership verification confirms that the scan was started by someone who can edit the domain's DNS. It guarantees nothing beyond that.

### What it blocks

- Scanning an unverified domain. If the TXT record is missing or has been removed, no scan runs.
- Passing verification with forged DNS answers. The resolvers are fixed, and lookups do not use proxy or certificate settings from environment variables.
- Forging a verification record from the public TXT record. DNS carries only the SHA-256 of the token, and the token exists only on the machine of the user who verified.
- Requests to private, loopback and link-local addresses.

### What it does not block

- It does not confirm who owns the server that the verified name points to. If the domain owner points an A record at someone else's IP address, TLS handshakes and first-page requests are sent to that server (at most 100 per scan, usually about 25). The requests are read-only and the User-Agent identifies webposture.
- Subdomains are covered by the verification of the registrable domain. Subdomains that point to external hosting or a CDN can also be scanned. Whether that service allows testing is for the user to confirm.
- It cannot prevent changes to the code or the environment on the user's machine. With a changed operating system resolver (including `/etc/hosts`), the verified name can lead to a different server.
- Permission to edit DNS and permission to test are separate. For a company domain, separate approval from the security team may be needed even if you can edit DNS.
