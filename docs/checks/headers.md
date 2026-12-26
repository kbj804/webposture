English | [한국어](headers.ko.md)

# Check guide: headers

The eight checks HDR-01 to HDR-08 look at the security headers the server sends with its responses. Response headers are extra information the server passes to the browser along with a page, and security headers instruct the browser how to treat that page. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## HDR-01 Content Security Policy

An allowlist that tells the browser which origins a page may run scripts from.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | Content-Security-Policy is present and does not rely on unsafe-inline. | XS (related) | 2.10.3 |

**Concept.** Web pages work by running scripts. An attack in which a malicious script is slipped into a post or part of an address so that it runs in another user's browser is called cross-site scripting (XSS). With a Content Security Policy (CSP) the server declares, in the `Content-Security-Policy` header, the origins of the scripts allowed to run on the page. The browser refuses to run a script that is not on the list, in the way that a person who is not on the guest list is not let in.

**Why it matters.** The fundamental defense against XSS is to validate input and encode output, and the cross-site scripting item of the KISA guide (XS) uses this as its criterion. A CSP is an additional defense that limits the damage when that defense has a gap. When a policy contains `'unsafe-inline'`, every script written directly in the page is allowed, so an injected script runs too and most of the policy's effect is lost.

**Example.** An attacker posts a message that contains a script on a bulletin board. The script runs in the browser of each user who opens the message and can send the information that represents the user's signed-in state to the attacker. As the threat for its XS item, the guide names the theft of a user's cookie (session) and steering users to a phishing site. On a page whose CSP does not allow inline scripts, the browser refuses to run this script.

**What is checked.** Whether the response for the first page has the header, and whether the policy for scripts (`script-src`, or `default-src` when that is absent) relies on `'unsafe-inline'`. When a nonce or a hash is given as well, so that browsers ignore `'unsafe-inline'`, the check passes. A policy that has neither `script-src` nor `default-src` (one that sets only `frame-ancestors`, for example) does not restrict scripts, so the check fails. When only `Content-Security-Policy-Report-Only` is present, which reports violations without blocking them, the check fails. Whether the allowed origins are suitably narrow is not assessed, and this tool cannot tell whether input is validated. Allowing a whole shared public CDN is wide, because anyone can publish a file there, so prefer the specific files the page uses, or subresource integrity. A CSP is one layer: it restricts where the browser loads scripts and sends some requests, but it does not close every channel by which data can leave the browser.

**Fix and impact.** This fix needs to be tested before it is applied. If the external scripts the site uses (analytics, payment, maps and so on) are left out of the policy, those features stop working. Development work to tidy up scripts written directly in pages may be needed. First use the report-only header to see what would be blocked, then enforce the policy.

**Wording for a report.**

> The site does not apply the setting that restricts where scripts on a page may come from (Content Security Policy), or the policy it applies allows scripts in the page without restriction. This setting is an additional defense that limits the damage of malicious script injection (XSS). Because it can affect existing features, it should be tested in report-only mode first and then applied in stages.

## HDR-02 MIME sniffing protection

A setting that makes the browser treat a file as the type the server declares, without guessing the type from the content.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | X-Content-Type-Options: nosniff is present. | None | 2.10.3 |

**Concept.** With every response the server states the type of the content (an image, a document, a script and so on) in the `Content-Type` header. When this is missing or looks wrong, a browser may examine the content and guess the type, which is called MIME sniffing. `X-Content-Type-Options: nosniff` instructs the browser not to guess.

**Why it matters.** If an attacker uploads a file that is disguised as a text file or another harmless type but hides a script, a browser that guesses the type may run the file as a script. With this header, the browser blocks a response requested as a script or a style sheet when its declared type does not match.

**Example.** On a bulletin board where users can upload files, an attacker uploads a script file disguised as a text file and then has another page load that file as a script.

**What is checked.** Whether the response for the first page has the header with the value `nosniff`.

**Fix and impact.** Add the header to every response. If the server has been declaring the wrong type for scripts or style sheets, those files can be blocked, so check after the change that pages are displayed correctly.

**Wording for a report.**

> The site does not apply the setting that stops browsers from guessing the type of a file (X-Content-Type-Options: nosniff). Without it, a file disguised as another type may be run as a script. It can be fixed by adding one response header.

## HDR-03 Clickjacking protection

A setting that stops other sites from displaying this site's pages inside their own pages.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | X-Frame-Options or CSP frame-ancestors is present. | None | 2.10.3 |

**Concept.** A web page can display a page of another site inside a container called a frame. In the attack called clickjacking, an attacker lays another site's page invisibly over their own page and leads a visitor to press a button on the hidden page. The `X-Frame-Options` header and the CSP directive `frame-ancestors` restrict which sites may put this page in a frame.

**Why it matters.** If the visitor is signed in to the site, a button pressed on the hidden page is handled with the visitor's own authority. The visitor carries out an action such as a settings change or an order without knowing what was pressed.

**Example.** A visitor presses a button labelled "Claim your prize", but the "Confirm order" button of a shop the visitor is signed in to has been laid invisibly over that spot.

**What is checked.** Whether the response for the first page has `X-Frame-Options` set to `DENY` or `SAMEORIGIN`, or a CSP `frame-ancestors` that does not allow arbitrary sites. A value that browsers ignore (such as `ALLOW-FROM`) is treated as not set.

**Fix and impact.** Add the header. If some pages are meant to be embedded in the pages of other sites (a screen provided to a partner, for example), list only those sites in `frame-ancestors`. Without such pages there is normally no impact.

**Wording for a report.**

> The site does not apply the setting that prevents the attack in which another site lays this site's page invisibly over its own and leads users to click (clickjacking). A signed-in user could carry out an unintended action, so a response header that restricts embedding should be added.

## HDR-04 Referrer policy

A setting that decides how much of the address of the previous page is passed on when a visitor follows a link to another site.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | A Referrer-Policy that does not send the full address to other sites is used. | IL (related) | 2.10.3 |

**Concept.** When it sends a request, a browser passes along the page the request came from in the `Referer` header. The address of a page holds not only the domain but also the path and information such as search terms. The `Referrer-Policy` header decides how much of this is passed on.

**Why it matters.** When an address contains internal or personal information (a document title, a search term, an account-related link and so on), the address is passed to an external site and stays in that site's access log. Without the header, the major browsers of today default to a policy that passes only the domain to other sites (`strict-origin-when-cross-origin`): Chrome from version 85 and Firefox from version 87, and Safari uses a similar default. Browsers older than that pass the full address. Setting the header applies the same policy whatever the browser or its version.

**Example.** An internal document has the address `https://intra.example.com/reports/reorganization-review`. When a reader follows an external link from it, the whole address may be passed to the external site, depending on the policy.

**What is checked.** Whether the response for the first page has the header, and whether the policy the browser applies is one that does not pass the full address to other sites. `unsafe-url` and `no-referrer-when-downgrade` pass the full address, so they fail. Without the header the policy is left to the browser default, so the check fails.

**Fix and impact.** Add `Referrer-Policy: strict-origin-when-cross-origin`. External sites receive only the domain, and navigation inside the site is not affected.

**Wording for a report.**

> The site does not specify how much of the previous page's address is passed on when a user moves to an external site. An address that contains internal information could be passed outside, so a response header that passes only the domain should be set.

## HDR-05 Server banner

Checks that the server does not state the version of its product in its response headers.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | Headers that name a product, such as Server and X-Powered-By, contain no version. | WEB-16, IL | 2.10.3 |

**Concept.** In their default configuration, web servers and application frameworks state the product and version in response headers, as in `Server: nginx/1.24.0` and `X-Powered-By: PHP/8.1.2`. Anyone can see this information.

**Why it matters.** As the threat for its item on restricting server information in response headers (WEB-16), the KISA guide states that when web server and operating system information is exposed, an attacker can attack through the known vulnerabilities of that version. Hiding the version does not remove a vulnerability, so the fundamental measure is security patching. This measure makes it harder for an attacker to pick out targets.

**Example.** When a vulnerability in a particular version of a web server is published, attackers automatically search for servers that state that version in their response headers and target them.

**What is checked.** Whether the headers that name a product contain a version in the response for the first page. A product name without a version passes. The guide's own remediation example is a setting that leaves only the product type (`ServerTokens Prod` in Apache). Responses for other paths and error pages are not checked.

**Fix and impact.** Turn off the version in the server configuration, and turn off headers added by the application in the application's settings. The guide states that this measure normally has no impact.

This check does not compare the version with a list of vulnerabilities. When a version is exposed, compare it with the fixed versions in the product's security advisories, and consider updating if it is lower. As an example, the security advisories of nginx list six vulnerabilities that are fixed in 1.30.9 and 1.31.11, both released on 9 December 2026, so an nginx version below those falls within the vulnerable range the advisories give. Whether a server is actually affected also depends on the conditions each entry describes, such as the use of TLS 1.3, HTTP/3 or the mp4 module. The version number alone does not settle the question either. Operating system distributions such as Debian and Red Hat Enterprise Linux apply security fixes to the version they ship and keep its version number (backporting), so a server that shows an old version may already have the fix. With a distribution package, check the distribution's security advisories or the package changelog. Whether the distributions have fixed these six vulnerabilities was not checked for this guide.

**Wording for a report.**

> The server states the version of its server product in the response headers. An exposed version makes the server easy to pick out for attacks on the known vulnerabilities of that version, so the version should be turned off in line with the KISA guide's item on restricting server information in response headers (WEB-16). The measure does not affect the service, and it does not replace security patching.

## HDR-06 CORS

Checks that the site does not allow scripts of other sites to read its data too broadly.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | Arbitrary origins are not allowed together with credentials. | None | 2.10.3 |

**Concept.** A browser does not let a script of one site read the responses of another site. This is called the same-origin policy, and an origin is the scheme, domain and port of an address taken together. CORS (cross-origin resource sharing) is the way a server makes an exception to this restriction, by declaring in response headers that reading is allowed for a particular origin. Credentials are information that represents a user's signed-in state, such as cookies.

**Why it matters.** When a server allows any origin, including requests that carry credentials, the same-origin policy is in effect switched off. If a user visits a malicious site while signed in, the script of that site can read data with the user's authority. This mostly happens when the server is written to allow whatever origin the request names, without checking it.

**Example.** An employee who is signed in to the company portal opens a malicious site in another tab. The script of the malicious site sends a request to the portal and reads the employee's personal information page.

**What is checked.** One request that names an arbitrary origin is sent for the first page, and the response headers are examined. If an arbitrary origin is allowed and credentials are allowed too, the check fails. Only the first page is checked, so the settings of individual API paths are not.

**Fix and impact.** Fix the allowed origins as a list and change the application to compare the origin of a request against that list. If a site that is legitimately integrated is missing from the list, that integration stops working, so confirm the list first.

**Wording for a report.**

> The site has a setting (CORS) that allows any external site to read data with the authority of a signed-in user. Information could leak merely because a user visits a malicious site, so the application should be changed to limit the sites allowed to read data to a fixed list.

## HDR-07 Permissions policy

A setting that decides whether a page, and the frames embedded in it, may use browser features such as the camera, the microphone and location.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | Permissions-Policy is present and does not allow features such as camera, microphone and geolocation for every origin. | None | 2.10.3 |

**Concept.** Browsers give web pages access to features such as the camera, the microphone and location information. The `Permissions-Policy` header declares which features are allowed, and for which origins, on the page and in the frames embedded in it. For example, `camera=()` means the camera cannot be used anywhere.

**Why it matters.** It stops scripts running in the page, including third-party scripts the page loads (advertising, analytics and so on) and injected scripts, from asking visitors for permission to use the camera or their location, and it limits which embedded frames the page can pass such a feature on to. Content from another origin in a frame cannot use these features by default in current browsers; the header covers the page itself and what the page passes on. Turning off in advance the features a site does not use leaves less room for those features to be abused.

**Example.** An advertising script loaded into a page asks for permission to use location information, and the visitor allows it in the belief that the site itself is asking.

**What is checked.** Whether the response for the first page has the header, and whether features that reach a device or a payment (camera, microphone, geolocation and so on) are not allowed for every origin (`*`). A header that browsers cannot parse, or only the older `Feature-Policy` header, is treated as not set. According to MDN's compatibility data (checked in December 2026), the browsers that support this header are the Chromium family, such as Chrome and Edge; Firefox and Safari do not support it. The effect is therefore limited to the browsers that support it.

**Fix and impact.** Add a header that turns off the features the site does not use. Turning off a feature the site really uses (the current location on a map, a video consultation and so on) stops that feature from working, so for features in use, state the origins to allow.

**Wording for a report.**

> The site does not specify how far a page and the frames embedded in it may use browser features such as the camera, the microphone and location. It can be fixed by adding a response header that blocks the features not in use; the effect of the setting is limited to the browsers that support it.

## HDR-08 Cross-origin opener policy

A setting that has the browser separate this site's windows from the windows of other sites, so that neither can hold a reference to the other.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | Cross-Origin-Opener-Policy is same-origin, same-origin-allow-popups or noopener-allow-popups. | None | 2.10.3 |

**Concept.** When a page opens a new window through a link or a popup, the opener and the opened window can hold references to each other. The side that holds a reference can send the other window to a different address and observe some of its state. The `Cross-Origin-Opener-Policy` (COOP) header instructs the browser to separate this page from windows of other origins and cut such references.

**Why it matters.** When another site keeps a reference to a window of this site, it can observe changes in the window's state to infer information about the user (attacks known as XS-Leaks), or send the window to another address. Separating the windows closes these routes.

**Example.** A malicious site opens this site in a new window and keeps a reference to it. It then observes state that differs according to whether the user is signed in, or sends the window to an impostor page.

**What is checked.** Whether the header value in the response for the first page is `same-origin`, `same-origin-allow-popups` or `noopener-allow-popups`.

**Fix and impact.** This fix needs to be tested before it is applied. A site that opens a payment or sign-in window as a popup and exchanges a result with it can have that flow broken by `same-origin`, so use `same-origin-allow-popups`. If, on the other hand, this page is opened as a popup by another site and returns a result to it, test the behavior before applying the header.

**Wording for a report.**

> The site does not apply the setting that has the browser separate its windows from those of external sites (Cross-Origin-Opener-Policy). An external site could hold a reference to a window of this site and observe its state or send it to another address, so the response header should be added; where payment or sign-in flows use popups, the behavior should be tested before it is applied.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): items WEB-16 (Restrict server information in response headers), IL (Information leakage) and XS (Cross-site scripting)
- MDN Web Docs: [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CSP), [X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options), [Clickjacking](https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Clickjacking), [X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Frame-Options), [Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy), [CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS), [Permissions-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Permissions-Policy), [Cross-Origin-Opener-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy)
- [OWASP Secure Headers Project](https://secure-headers-project.owasp.org/response-headers/): recommended response headers and the [headers it recommends removing](https://secure-headers-project.owasp.org/best-practices/)
- [PortSwigger Web Security Academy: CORS](https://portswigger.net/web-security/cors): the risk of a CORS configuration that allows arbitrary origins
- Default referrer policy of browsers: [Chrome](https://developer.chrome.com/blog/referrer-policy-new-chrome-default), [Firefox 87](https://blog.mozilla.org/security/2021/03/22/firefox-87-trims-http-referrers-by-default-to-protect-user-privacy/)
- [OWASP Top 10:2025](https://top10.owasp.org/2025/): missing security headers fall under A02 (Security Misconfiguration)
- [nginx security advisories](https://nginx.org/en/security_advisories.html) and the [change log of nginx 1.30](https://nginx.org/en/CHANGES-1.30): the six vulnerabilities fixed in 1.30.9 and 1.31.11 (9 December 2026)
- Fixes carried in distribution packages without a new version number: [Debian security FAQ](https://www.debian.org/security/faq), [Red Hat, "What is backporting?"](https://www.redhat.com/en/topics/security/what-backporting)
