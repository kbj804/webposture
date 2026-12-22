English | [한국어](cookies.ko.md)

# Check guide: cookies

The three checks CKY-01 to CKY-03 look at the protective attributes of the cookies a site stores in the browser. A cookie is a small piece of data that a site leaves with the visitor's browser, and the browser sends it back with every request to that site. A cookie that keeps a user signed in is called a session cookie. A session cookie is like the wristband of an event: the server treats whoever presents it as the signed-in user. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

The three checks look only at the cookies set by the first page. When the first page sets no cookie the verdict is "not applicable", and cookies set after sign-in cannot be checked with this tool. Cookie values are neither read nor stored.

## CKY-01 Cookie Secure

An attribute that makes a cookie travel over encrypted HTTPS connections only.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | All cookies have the Secure attribute. | SN (related) | 2.10.3 |

**Concept.** When a cookie has the `Secure` attribute, the browser includes it in HTTPS requests only. Without the attribute, the cookie is also included in HTTP requests to the same site.

**Why it matters.** Even when a site is served over HTTPS, the cookie is sent unencrypted if the visitor's browser sends a single HTTP request, because of an old link for example. An attacker who intercepts that cookie can act as the signed-in user without knowing the password.

**Example.** On a public wireless network a visitor's browser sends a request to the HTTP address of a site. An attacker on the same network reads the session cookie in the request, puts it in their own browser and enters the user's account.

**What is checked.** Whether every cookie set by the first page has the `Secure` attribute.

**Fix and impact.** Cookies are created in the session settings of the application or framework, so turn the attribute on there. When the whole site is served over HTTPS there is no impact. If some pages are still served over HTTP, the cookie is not delivered to them, so carry out the move to HTTPS (TLS-01) together with this change.

**Wording for a report.**

> The site's cookies lack the attribute that restricts them to encrypted connections (Secure). A cookie sent over an unencrypted connection can be intercepted and used to take over the user's signed-in state, so the attribute should be applied in the application's cookie settings.

## CKY-02 Cookie HttpOnly

An attribute that stops scripts on a page from reading a cookie.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | Session cookies have the HttpOnly attribute. | XS (related), CC (related) | 2.10.3 |

**Concept.** By default a script running on a page can read the cookies of that site. When a cookie has the `HttpOnly` attribute, the browser uses it only for sending to the server and does not hand it to scripts.

**Why it matters.** Even when an attack that injects a malicious script into a page (XSS) succeeds, the script cannot read the session cookie and send it elsewhere. As the threat for its cross-site scripting item (XS), the KISA guide names the theft of a user's cookie (session), and it lists this attribute among the remediation steps of its cookie tampering item (CC).

**Example.** A script injected into a post sends the session cookie of each user who opens the post to the attacker's server. When the session cookie has this attribute, the script cannot read it.

**What is checked.** Among the cookies set by the first page, whether those that look like session cookies by name (a name containing `sess`, `sid`, `auth`, `token` and the like) have the attribute. This is a guess from the name, so a session cookie can be missed and another cookie can be taken for one. When no cookie looks like a session cookie, the verdict is "not applicable". Cookies whose names contain `csrf` or `xsrf` are left out, because scripts read them by design.

**Fix and impact.** Turn the attribute on in the framework's session cookie settings. If a feature has a script on the page read the cookie directly, that feature has to be changed.

**Wording for a report.**

> The site's session cookies lack the attribute that blocks access by scripts (HttpOnly). If a malicious script injection attack occurs, the user's signed-in state can be stolen, so the attribute should be applied to session cookies.

## CKY-03 Cookie SameSite

An attribute that decides whether a cookie is sent with requests that start from another site.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | SameSite is Lax or Strict. | CF (related), CC (related) | 2.10.3 |

**Concept.** Browsers have traditionally sent the cookies of the receiving site with a request, whichever site's page the request started from. The `SameSite` attribute limits this. `Strict` does not send the cookie with any request that starts from another site, `Lax` sends it only with some, such as following a link, and `None` sets no limit.

**Why it matters.** When a user visits a malicious site while signed in, the malicious site can send requests to the original site without the user knowing. If the cookie travels with such a request, the server handles it as the user's own. This is called cross-site request forgery (CSRF). As the threat for the item (CF), the KISA guide states that a password change, a bank transfer, the deletion of a post and the like can be carried out regardless of the user's intention. The guide's criterion is the use of CSRF tokens, and the `SameSite` attribute is a supplementary measure listed among the remediation steps. Chromium-based browsers treat a cookie with no attribute as `Lax`, but other browsers do not, so the attribute has to be stated for the same protection to apply in every browser.

**Example.** A user who is signed in to a bank's site opens a malicious page in another tab, and a hidden form on that page sends a transfer request to the bank's site. If the cookie is not sent with it, the bank's server handles the request as one from a user who is not signed in.

**What is checked.** Whether the `SameSite` value of every cookie set by the first page is `Lax` or `Strict`. This tool cannot tell whether CSRF tokens are used.

**Fix and impact.** This fix needs to be tested before it is applied. Features that need the cookie on a request that starts from another site may need `SameSite=None`: the return to the site after an external payment, a feature embedded in the pages of other sites, single sign-on. Make an exception for such cookies and record the reason. With `Strict`, the first page reached through an external link can look as if the user were signed out, so `Lax` is the usual choice.

**Wording for a report.**

> The site's cookies do not state the attribute that limits sending them with requests that start from external sites (SameSite), or set it to None. It is a supplementary measure against the attack in which a request is forged with a user's authority when the user visits a malicious site (CSRF), so the attribute should be set; features that need an exception, such as external payment and single sign-on, should be identified beforehand.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): items XS (Cross-site scripting), CF (Cross-site request forgery), SN (Plaintext data transmission) and CC (Cookie tampering)
- MDN Web Docs: [Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie), [secure cookie configuration](https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/Cookies)
