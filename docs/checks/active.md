English | [한국어](active.ko.md)

# Active checks

These five checks are the KISA web-application items that can only be judged by sending crafted input. They run only with `webposture scan --active`, only against a host whose ownership was verified, and they send nothing destructive. Each one puts a harmless marker into an input the site exposes — on the home page or on one of a few same-host pages the home page links to — and reads a single sign from the answer. A verdict here is an indicator for the authorised assessor to confirm, not a finished finding of a working attack.

Every request these checks send is a GET. They never submit a form, so input that a page sends by POST is not tested: a search or lookup form with `method="post"`, a login form, a request a script sends as JSON. The requests that a front-end framework sends on its own, such as the update requests of Livewire components, are not tested either. So that a clean result is not read as covering that input, the summary of each item says how many forms submitted by POST were seen on the pages read, and the summary of the code injection item says when a page carries Livewire components. Both are taken from pages the check had already read; no request is sent for them, and neither changes a verdict. Input of this kind is confirmed in vulnerability testing and recorded in the [assessment worksheet](../kisa-guide.md#assessment-worksheet).

## SI SQL injection

Whether a value put into a request reaches a database query without being handled safely.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | A single quote does not make a database error appear in the answer. | SI | 2.10.3, 2.11.2 |

**Concept.** SQL injection happens when input is joined into a database query as text, so that a character the input carries changes the query instead of being treated as data. A single quote is the character that ends a string in SQL; when it is not handled, it breaks the query and the database driver returns a syntax error.

**Why it matters.** A query an attacker can change reads, alters or deletes data the application was never meant to expose, and in some setups runs commands on the database server. The KISA guide rates SQL injection as a high-importance item because it leads directly to the loss of the data behind the application.

**Example.** A search page puts the search term straight into a query. A term with a single quote returns a database error, and a term crafted around the quote returns rows the search was never meant to show.

**What is checked.** For each parameter the site exposes, one GET request sends a single quote as that parameter's value, and the start of the answer is read for a database error message common drivers print (for MySQL, PostgreSQL, Oracle, SQLite and SQL Server). The sign is that a database error appeared; the answer's bytes are not stored. Only a single quote is sent: no boolean, union or timing payload, and nothing that reads or changes data. A pass means no error appeared in the parameters tested, within this limited check, not that the application is free of SQL injection.

A form submitted by POST is outside this check, and a case disclosed in December 2026 shows why that limit matters. According to a report by Byline Network of 29 December 2026, MatrixCloud, a provider of cloud contact-centre services, stated that an attacker entered its server on 25 December through a flaw in a web program, by SQL injection, and took a list of the names of recording files; the file names held the telephone numbers of callers, about 24,000 numbers of the customers of 10 client companies. The report does not say which input was used, and the company's own notice was not read for this document. On a site whose search or lookup form is submitted by POST, a pass of this check says only that the GET parameters tested showed no database error.

**Fix and impact.** Use bind variables (parameter binding) for every query and never join input into the query string. An ORM or prepared statements do this by default. Where an identifier such as a column name must be dynamic, check it against an allowlist. The fix changes how queries are written, not what the application does, so its impact in ordinary use is none.

**Wording for a report.**

> A value put into an input of the site reached a database query: a single quote made the database return an error. This is a sign of possible SQL injection and has to be confirmed and fixed by binding parameters in the query.

## XS Cross-site scripting

Whether a value put into a request comes back in the page without being encoded.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | The value sent does not come back in the answer unencoded. | XS, CC (related), CF (related) | 2.10.3, 2.11.2 |

**Concept.** Cross-site scripting happens when input is written into a page without being encoded for the place it goes, so that characters such as angle brackets are read as HTML instead of as text. A value that comes back with its angle brackets intact shows that output is not encoded, which is what a script injected through that input would need to run in a visitor's browser.

**Why it matters.** A script that runs in a visitor's browser acts as that visitor: it can read their session, submit forms as them and change what the page shows. The KISA guide rates cross-site scripting as a high-importance item, and the cookie items (CC, CF) list output encoding and cookie attributes among the measures that reduce its effect.

**Example.** A page shows the search term back to the visitor. A term that contains an HTML tag is written into the page as a tag, so a term crafted as a script tag runs in the browser of anyone who opens that search link.

**What is checked.** For each parameter the site exposes, one GET request sends an inert random marker wrapped in angle brackets, and the answer is checked for the marker coming back with its brackets intact. The marker runs nothing; it only shows whether output is encoded. The sign is that the value came back unencoded; the answer's bytes are not stored. A pass means the marker did not come back unencoded in the parameters tested, within this limited check.

**Fix and impact.** Encode user input for the context it is written into (HTML body, attribute, JavaScript, URL). A framework's auto-escaping does this; keep it on. Pass any HTML that has to be allowed through a vetted sanitizer, and add a Content-Security-Policy as a second layer. The fix changes how output is written, so its impact in ordinary use is none.

**Wording for a report.**

> A value put into an input of the site came back in the page without being encoded. This is a sign of possible cross-site scripting and has to be confirmed and fixed by encoding output for the context it is written into.

## FD File download

Whether a value that names a file lets a request reach a file outside the web root.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | A file outside the web root cannot be downloaded with a traversal sequence. | FD | 2.10.3, 2.11.2 |

**Concept.** A download feature that builds a file path from input is open to path traversal when it does not confine the path: a sequence of `../` climbs out of the intended directory to a file elsewhere on the server. Reaching a file outside the web root shows that the path is not confined.

**Why it matters.** A path that is not confined lets a visitor download configuration files, source code or system files such as the account file, which hold secrets and the information needed for a deeper attack. The KISA guide rates file download as a high-importance item for this reason.

**Example.** A page serves a document named by a `file` parameter. A value of `../../../../etc/passwd` returns a file from outside the document directory instead of the intended document.

**What is checked.** For each parameter the site exposes, one GET request sends a short relative traversal sequence, and the start of the answer is checked for the harmless first line of a file that lives outside the web root. The sign is that such a file appeared; the file's contents past that first line are never read or stored. A pass means no file outside the web root appeared in the parameters tested, within this limited check.

**Fix and impact.** Pick the file to serve by an identifier, not by a path. Where a path is taken, normalize it and confirm it stays inside the intended directory, and reject parent-directory sequences and absolute paths. Keep the download directory's permissions minimal. The fix limits which files can be served, so its impact in ordinary use is none.

**Wording for a report.**

> A value that names a file reached a file outside the web root. This is a sign that files can be downloaded by path traversal and has to be confirmed and fixed by confining the path to the intended directory.

## SF Server-side request forgery (SSRF)

Whether a parameter makes the server fetch a URL given in input.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | User input does not make the server send a request to another address. | SF | 2.10.3, 2.11.2 |

**Concept.** Server-side request forgery happens when a feature fetches a URL taken from input, so that an attacker can point the server at an address of their choosing, including the internal network and cloud metadata services the attacker cannot reach directly. A parameter that takes a URL as its value is the shape the flaw needs.

**Why it matters.** The server often reaches addresses a visitor cannot, so a request it makes on the attacker's behalf can read internal services and the credentials a cloud metadata service hands out. The KISA guide rates server-side request forgery as a high-importance item.

**Example.** A page fetches and shows a preview of a link given in a `url` parameter. A value that names an internal address makes the server fetch that internal address and return what it found.

**What is checked.** This is the one active check that is not confirmed automatically, because confirming it means making the server reach another address, which the probe will not do. The probe only reads whether a parameter looks like it takes a URL (by its name, or because its value is already a URL) and reports that as a lead for the assessor. It names only a reserved example host that resolves nowhere and reaches no internal address. The verdict is "could not check" with a note to confirm by hand, never a pass or a fail from the probe alone.

**Fix and impact.** Stop the server from fetching an address taken from input. Where it is needed, limit the target host with an allowlist, block requests to private ranges and the cloud metadata address, and do not follow redirects. The fix limits which addresses the server will reach, so its impact in ordinary use is none.

**Wording for a report.**

> A parameter of the site looks like it takes a URL as its value. Server-side request forgery involves requests to internal addresses, so it is not confirmed automatically; confirm by hand whether this parameter makes the server fetch a URL, and if so, limit the addresses it may reach.

## CI Code injection

Whether a value put into a request is evaluated as code or a template by the server.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | An expression sent does not come back computed by the server. | CI | 2.10.3, 2.11.2 |

**Concept.** Code injection happens when input is evaluated as program code, a shell command or a template expression instead of being treated as data. When an expression sent as input comes back as its computed result, the input was evaluated, which is what running injected code needs.

**Why it matters.** Input that runs as code lets an attacker run their own code on the server, which is the most serious outcome a web flaw can have: it gives control of the application and often of the server. The KISA guide rates code injection as a high-importance item.

**Example.** A template shows a greeting built from a `name` parameter. A value written as a template expression is computed by the engine, so an expression that runs a function runs it on the server.

**What is checked.** For each parameter the site exposes, one GET request sends an inert random marker followed by a harmless expression that computes a fixed number, and the answer is checked for the marker followed by that number. Finding it means the expression was evaluated. The probe runs no command and executes nothing on the server; the expression only computes a number. The sign is that the expression was computed; the answer's bytes are not stored. A pass means the expression did not come back computed in the parameters tested, within this limited check.

The check tests the parameters of the site's own pages. It does not send the requests that a framework's components send, and a flaw in such a request cannot be seen by it. Livewire's advisory of 29 December 2026 (GHSA-cj62-77f8-5j8p) is an example: in versions 4.3.2 to 4.4.13, an attacker who is not logged in and can reach any component that uses the `WithPagination` trait can execute code on the server. The advisory states that no special configuration is required, that there is no workaround other than upgrading to 4.4.14, and that an application that may have been targeted before the upgrade should rotate its `APP_KEY` and stored credentials. It lists Livewire 3.x and 4.0.0 to 4.3.1 as not affected and does not mention exploitation. The installed version cannot be read from outside: the address of Livewire's script in the page carries a hash of the build, not the version number. When a page read carries Livewire components, the summary of this item therefore says to check the version on the server (for example, `composer show livewire/livewire`) against Livewire's security advisories. That sentence is not a verdict. The presence of Livewire is not a flaw, and the check does not tell whether the installed version is an affected one.

**Fix and impact.** Do not evaluate input as code, a command or a template expression. Call fixed functions instead of `eval` or a shell, turn on auto-escaping in the template engine, and never place user input where it is parsed as an expression. Validate input against an allowlist. The fix changes how input is handled, so its impact in ordinary use is none.

**Wording for a report.**

> An expression put into an input of the site came back computed by the server. This is a sign that input may run as code or a template and has to be confirmed and fixed by not evaluating input as code.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): the web application items CI, SI, XS, SF and FD
- MatrixCloud breach: [report by Byline Network](https://byline.network/2026/12/29-604/) (in Korean, 29 December 2026). Confirmed from this report only; the company's notice was not read, and the report does not name the input that was used
- Livewire: [security advisory GHSA-cj62-77f8-5j8p](https://github.com/livewire/livewire/security/advisories/GHSA-cj62-77f8-5j8p) (29 December 2026). That the script address carries a build hash and that components are rendered with the attributes `wire:snapshot` and `wire:id` was confirmed in the source of the Livewire repository (`src/Mechanisms/FrontendAssets/FrontendAssets.php`, `src/Mechanisms/HandleComponents/HandleComponents.php`, main branch, 1 January 2027), not on a running application
