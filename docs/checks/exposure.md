English | [한국어](exposure.ko.md)

# Check guide: exposure

The eight checks EXP-01 to EXP-08 look at whether things that should not be visible from outside can be seen from outside. EXP-01 to EXP-04 ask for fixed paths: the list of files in a directory, source code repositories and environment files, the status pages and examples that server software ships with, a development server left reachable, and administrator pages. EXP-05 and EXP-06 read the page the site shows for an address that does not exist, and EXP-07 and EXP-08 ask the server which methods it accepts, to see whether WebDAV and the TRACE method are enabled. Unlike encryption or security headers, this kind of exposure is not closed by one setting. It comes from mistakes in deployment and from defaults that were never cleaned up after installation. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## Checks that run only when asked for

The other checks are decided from TLS handshakes and requests for the first page. The exposure checks send requests to paths the site did not link to, and three requests with methods other than GET. A firewall or a security operations team may record such requests as probing for vulnerabilities. For that reason the exposure checks are not part of the default scan and run only when asked for, as in `webposture scan example.com --exposure`. The report of a scan that did not ask for them lists the eight checks under "Checks not run". Not run does not mean pass. The same option also runs the DNS zone transfer check (DNS-04), which is explained in the [check guide: DNS](dns.md#dns-04-dns-zone-transfer-restriction).

The exposure checks keep their requests within the following limits.

- One GET request goes to each of the 32 paths in the table below. The list is fixed. No word list is tried, no file names are guessed, and no links on pages are followed.
- First, one request goes to a path that cannot exist, to learn how the site answers a page that is not there. When the answer redirects within the same host, one more request goes to that address. EXP-05 and EXP-06 read the answer as the error page of the site, so they add no request of their own.
- When an administrator path redirects within the same host, one more request goes to that address. A redirect to another host is not followed.
- After the paths, two OPTIONS requests (for the first page and for the path that cannot exist) and one TRACE request (for the first page) are sent for EXP-07 and EXP-08. OPTIONS asks which methods the server supports, and TRACE asks the server to send the request back. Neither changes anything on the server.
- The requests never exceed 51 in total, and they count against the limits of the whole scan (100 connections, 5 per second).
- The checks stop when the server answers 429 (too many requests) or does not answer three times in a row. A check with a path that could not be confirmed gets the verdict "could not check", not "pass".
- They run last, after every other check has finished, so that a server that blocks their requests cannot affect the other verdicts.
- No login is attempted, no form is submitted, and nothing but GET, OPTIONS and TRACE is sent. PUT, DELETE and the other methods that change what is stored on the server are never sent. No request carries a cookie: a cookie the site sets is dropped after each answer.
- Only the start of a response body is read (up to 512 bytes for a file, 64 KB for a page and 2 KB for the answer to TRACE). The body of an error answer is read only for the path that cannot exist and for the development-server path of EXP-03. What is read is compared with fixed marks and then discarded, and the report and the JSON result record only which mark matched. The contents of an exposed environment file therefore do not travel any further through this tool.

<!-- paths:begin -->

| ID | Check | Paths requested | Mark used for the verdict |
| --- | --- | --- | --- |
| EXP-01 | Directory listing | `/images/`, `/css/`, `/js/`, `/assets/`, `/upload/`, `/uploads/` | The title or fixed text of the listing page that Apache, nginx, Tomcat, IIS, Caddy and others generate |
| EXP-02 | Repository and environment files | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.DS_Store` | The first bytes of each file format |
| EXP-03 | Default and status pages | `/server-status`, `/server-info`, `/phpinfo.php`, `/info.php`, `/manual/`, `/examples/`, `/docs/`, `/@vite/client` | The titles of the Apache status and information pages and manual, of phpinfo, and of the Tomcat examples and documentation; fixed text of the client module of a Vite development server, or of the page with which it refuses a host name |
| EXP-04 | Administrator pages | `/admin/`, `/administrator/`, `/manager/`, `/master/`, `/adm/`, `/wp-login.php`, `/phpmyadmin/`, `/adminer.php`, `/adminer/`, `/manager/html`, `/cgi-bin/mt/mt.cgi`, `/cgi-bin/mt/mt-wizard.cgi`, `/mt/mt.cgi`, `/mt/mt-wizard.cgi` | A page with a password field, or a 401 authentication prompt |

<!-- paths:end -->

A pass means that nothing was found on the paths above. It does not mean that no other path of the site has the same problem. Someone who knows how the site is built has to continue from here with the directories and administrator addresses the site actually uses. A pass also reflects only the moment of the scan: a later configuration or deployment change can leave an administrator page open, so re-check right after each deployment.

The other four checks ask for no path from the list.

| ID | Check | Request used | What decides the verdict |
| --- | --- | --- | --- |
| EXP-05 | Default error page | The GET request for the path that cannot exist | The form of the built-in error pages of nginx, Apache HTTP Server, Tomcat, IIS and Python's built-in server |
| EXP-06 | Information in error pages | The same request | A version of server software, a stack trace, a file path of the server, or the debug page of a framework |
| EXP-07 | WebDAV enabled | OPTIONS for the first page and for the path that cannot exist | The `DAV` header, or `DAV` among the values of `MS-Author-Via` |
| EXP-08 | Unneeded HTTP methods | TRACE for the first page | A 2xx answer with the content type `message/http`, or with the marker of the request in its body |

## EXP-01 Directory listing

Whether the web server shows the list of files in a directory as a page.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | No file listing is shown on the directory paths checked. | WEB-04, DI | 2.10.3 |

**Concept.** When a request arrives for a directory address and the directory has no start page (such as index.html), the web server either answers with an error or generates and shows a list of the files in the directory, depending on its configuration. The latter is called a directory listing (also directory indexing).

**Why it matters.** When a listing is shown, anyone can find and download files that no link pointed to. The KISA guide gives, as the threat for these items (WEB-04, DI), that an unauthorized person can see and reach every file in the directory, and that the structure of the server and files that must not be public, such as backup and source files, can be exposed.

**Example.** If listing is enabled on the directory where uploaded attachments are stored, a visitor only has to type that directory's address to see the names of every file other users uploaded, and to download them.

**What is checked.** Six fixed directory paths are requested, and the title or fixed text of the response shows whether it is a listing page generated by the server. The listing pages of Apache, nginx, lighttpd, Tomcat, Python's built-in server, IIS and Caddy are recognized. File lists that an application builds itself are not recognized. Other directories the site actually uses are not checked.

**Fix and impact.** Turn off the listing feature in the web server configuration. The KISA guide records the impact of the fix as none in ordinary cases. If, however, a directory used the listing page on purpose to distribute files, that path needs a page of its own. Also check whether any file that was shown in the listing should not have been public.

**Wording for a report.**

> The site shows the list of files in some of its directories to the outside. When a listing is shown, anyone can find and download files that were never linked, and backup files or internal material can be exposed, so the directory listing feature of the web server has to be turned off.

## EXP-02 Repository and environment files

Whether the internal files of a source code repository and environment files can be downloaded from outside.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| High | The .git, .svn, .env and .DS_Store files cannot be downloaded from outside. | IL, WEB-07 (related), WEB-13 (related) | 2.10.3 |

**Concept.** Development tools leave hidden files in the working directory. `.git` and `.svn` are repository directories that keep the change history of the source code. `.env` is a file that holds settings such as the database password and the keys of external services. `.DS_Store` is a file macOS creates in each directory, and it holds the names of the files in that directory. When a working directory is copied as it is into the document path of a web server, these files become public with it.

**Why it matters.** When the `.git` directory is open, the whole source code and its change history can be restored with public tools, and passwords and keys that remain in the history leak with them. When the `.env` file is open, the database connection details are exposed as they are. The KISA guide requires, under information leakage (IL), that no unnecessary information that reveals how the service is run or how the server is built be exposed, and gives, as the threat for the item on exposure of configuration files (WEB-13), the exposure of sensitive information such as the address, name and password of a database.

**Example.** When the person deploying a site uploads the directory the repository was cloned into as it is, an attacker who sees that the address `/.git/HEAD` answers can download the whole repository and obtain the administrator account and the payment service key written in the source code.

**What is checked.** Four fixed file paths are requested, and the first bytes of the response show whether it has the format of that file. `.git` is checked through its `HEAD` file, which holds only a branch name. The `config` file, which can hold credentials, is not requested. At most 512 bytes of the response are read, and the contents are not recorded. Backup files whose names would have to be guessed (archives, database dumps and the like), and the same files in subdirectories, are not checked. This check looks only at files that the checked host serves. A public repository on an external code hosting service such as GitHub is not a response of the checked host and is not checked, and a pass does not mean that no source code, secret or file with personal data is public in such a repository.

**Fix and impact.** Remove these files and directories from the deployed path, and block requests for paths that begin with a dot at the web server. Blocking is a supplementary measure. The underlying fix is to change the deployment procedure so that repository and environment files are not placed under the document path. The `/.well-known/` path, which certificate issuance uses, has to be left out of the block. Treat the passwords and keys in a file that was already exposed as leaked, and replace them.

After a key is replaced, check the records of its use during the time it was exposed. Replacement only stops later use, and access made with the key before it was replaced can be found only in the records. For a cloud access key, check the source of each access, its time and the actions performed in the cloud's audit log. For a GitHub token, check the audit records of the account and the organization and the change history of the repositories. Check also whether the same credential is stored in other configuration files or on other servers. On 30 December 2026 KISA posted its report "How to use the hacking diagnosis tool #9" (in Korean), on cloud credentials exposed on a development and deployment server and the detection of the malicious activity that follows. According to a press report on it, the report builds and analyses a scenario in which a cloud access key and a GitHub token stored in plain text on a development and deployment server are stolen and lead to the compromise of a production web server, and as a response it gives the checks above together with widening the investigation to the connected cloud environment, the source code repositories and the production web servers. According to the press report, what the KISA report covers is a constructed scenario and not a real incident, and the credentials leak from files stored on a server that was broken into, not from a file exposed over the web. Applying these checks on a leaked key to a file found by this check is this document's own reading. In a security notice of 16 July 2026 KISA also stated that when a credential was uploaded to a code repository, deleting the file is not enough because the information can remain in the commit history, and that the credential has to be revoked and replaced. webposture does not check whether a key was replaced or how it was used.

Public repositories on external code hosting services have to be checked separately from this check. Find the repositories set to public among those of the organization's account and the personal accounts of its members, and check whether they hold files with secrets or personal data. According to press reports between 29 December 2026 and 1 January 2027, material with the names, student numbers, history of major selection and changes of academic status of 1,974 students of the College of Liberal Studies at Seoul National University could be downloaded by anyone from a public GitHub repository for about 23 months, until 17 December 2026. The reports state that a former visiting professor of the college uploaded the material while developing a program. As reported, the material was not on the institution's web server but in a personal repository on an external service, so a check of the institution's site cannot find it. This case was confirmed through press reports; the university's own notice was not read. The KISA security notice above recommends checking for exposure with a tool that detects confidential information automatically before an upload, and reducing access to repositories to what the work requires.

**Wording for a report.**

> The internal files of a source code repository, or an environment file, can be downloaded from the site from outside. Source code, its change history and database connection details can leak, so these files have to be removed from the deployed path and access to them blocked, and the passwords and keys they held have to be replaced.

## EXP-03 Default and status pages

Whether the status pages, diagnostic pages, manual and examples that server software ships with, or a development server, are shown to the outside.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | Status pages of the server software, phpinfo, the default manual and examples, and a development server are not shown to the outside. | WEB-07, IL | 2.10.3 |

**Concept.** Web servers and application servers come with pages meant for their operators. The Apache status page (`/server-status`) shows the requests being processed and the addresses of the clients, and the information page (`/server-info`) shows the whole configuration of the server. A file that prints `phpinfo()` shows the PHP version, its settings, and the paths and environment variables of the server. The Apache manual and the Tomcat documentation and example applications are files that are put in place at installation. A development server is a different kind of leftover: a tool such as Vite serves the source of a project unbundled while it is being written, and is meant to be used on the developer's own machine. A production site serves the built output instead.

**Why it matters.** These pages give away the product and version of the server, its internal paths and its settings, so an attacker uses them to look up known vulnerabilities of that version. Example applications are not maintained to the standard of the production service, so they are a target in themselves. The KISA guide requires, under removal of unnecessary files (WEB-07), that the sample and manual files created by default at installation do not exist, and gives the Apache manual directory and the Tomcat docs directory as remediation cases. A development server that answers from outside hands out the source files and the structure of the project, and its own flaws become reachable: a code-execution vulnerability of the Vite development server (CVE-2026-140097) was exploited in December 2026, when Censys counted about 40,000 development servers reachable from the internet. The guide has no item on development servers; placing one under this check is webposture's interpretation.

**Example.** When a `phpinfo.php` file that was created to look into an incident is never deleted, a visitor can read the server's operating system, the PHP version, the document path and the values set in environment variables at that address.

**What is checked.** Eight fixed paths are requested. For seven of them the title of the response shows whether it is the page in question. A documentation or examples page that the site itself made at the same path is not judged as failing. The eighth, `/@vite/client`, is the client module a Vite development server serves: the check fails when the answer holds the fixed text of that module, or the page with which a Vite development server refuses a host name that is not in `server.allowedHosts`. That refusal applies to host names only and not to requests sent to an IP address, so the server counts as reachable. The Vite version cannot be seen from outside, so the verdict says that a development server answers, not that it is vulnerable. A development server that uses another base path or listens on another port, and the development servers of other tools, are not checked. Diagnostic files and test pages kept under other names, and pages without a fixed path such as the nginx status page, are not checked.

**Fix and impact.** Restrict the status and information pages so that they open from inside only, or disable their modules. Delete `phpinfo()` files, the manual and the example applications. If a monitoring tool uses the status page, the address of that tool has to be among those allowed. Take a development server down and serve the built output from a web server; when it is needed for development, run it on a local address only, without `--host` or `server.host`, and do not publish it through a container port, a proxy or a tunnel. If it could be reached from outside for some time, upgrade it to a fixed release and rotate the secrets it could read. Taking it down affects only those who were using it from outside.

**Wording for a report.**

> The site shows a status page or a default page of its server software to the outside. The version, internal paths and settings of the server are exposed and can be used in an attack, so pages needed for operation have to be restricted to internal access and unnecessary files have to be deleted. Where a development server answers from outside, it has to be taken down and replaced by the built output, because it serves the source of the project and is itself a target of attack.

## EXP-04 Administrator pages

Whether an administrator login page answers from outside at an address that is easy to guess.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | No login form or authentication prompt answers from outside on administrator paths that are easy to guess. | AE | 2.6.3, 2.10.3 |

**Concept.** An administrator page is where posts, member data and settings are managed. If an administrator login page sits at a widely used address such as `/admin/` and opens from anywhere on the internet, anyone can try to log in there.

**Why it matters.** A stolen administrator account leads to defacement of the site and to data leaks. A login page that is open to the outside is a target for password guessing and for attacks on vulnerabilities of the administration tool itself. The KISA guide requires, under this item (AE), that the administrator page cannot be reached through a URL that is easy to guess, and gives restricting access to designated IP addresses as the fundamental fix. ISMS-P control 2.6.3 requires that applications for administrators only be controlled so that unauthorized people cannot reach them.

Two cases made public in December 2026 show that an administration page or a login page reachable from outside becomes a way in on systems other than an organization's main production site as well. In a notice of 21 December 2026 the Apache Software Foundation stated that on 8 December it had identified unauthorized access to parts of its internal infrastructure, and that the access came through a public demonstration instance of Apache Syncope that gave out administrator credentials for testing. According to the notice, a component that Syncope includes by default allowed an administrator to execute commands on the server (CVE-2026-149407, fixed in Syncope 4.1.5 and 4.2.0), and the access reached some internal systems, backups and the credentials stored there. The foundation stated that it does not believe the source code or releases of any project were affected. In Korea, a breach of the groupware of KFC Korea was reported on 31 December 2026. According to press reports that cite the company's notice, from 26 to 28 December an outsider signed in to the company's groupware with account information and downloaded documents, and the company blocked the account that was used and blocked access from outside to the administrator page of the groupware. How the account information was obtained has not been disclosed.

**Example.** A site that shows its administrator login page when `/admin/` is typed after its address becomes a target for automated tools that try common administrator account names and lists of leaked passwords again and again.

**What is checked.** Fourteen fixed administrator paths are requested, including common database administration tools (phpMyAdmin, Adminer, which have had serious vulnerabilities of their own) and the administrator script and install wizard of Movable Type (which has been under active exploitation), to see whether a page with a password field or a 401 authentication prompt answers. An answer that is the same as the one the site gives for a page that does not exist is not taken as an administrator page. When a path answers differently from a missing page but it cannot be told whether it is a login page, the verdict is "could not check" and the report names the path. No login is attempted. Administrator pages at other addresses and on other ports, and whether access restrictions or a second authentication factor apply, cannot be checked.

**Fix and impact.** Restrict the administrator page so that only designated IP addresses can reach it. The KISA guide has a second authentication factor applied to the login when the page has to be exposed, so a failing verdict for this check needs a final judgement on how the page is operated. Restricting access stops administrators and contractors who connected from outside, so the addresses to allow, or an alternative route such as a VPN, have to be settled first.

The same restriction applies to demonstration and test servers and to internal business systems such as groupware. A demonstration server is sometimes run with published or default accounts, so it is placed on a host and network separated from internal systems on the assumption that a third party can use its administrative functions, and backups and credentials of the production environment are kept out of its reach. For groupware, the login page and the administrator page are restricted to the internal network, a VPN or designated IP addresses, and a second authentication factor is applied where access from outside is needed: while the login page is open to the outside, a password alone does not stop an outsider who holds valid account information. These two points are this document's reading of the cases above, not recommendations contained in the notices of the organizations concerned. This check looks only at the fixed paths on the host name that was scanned. A demonstration server or groupware run under another host name has to be scanned under that host name, and login paths that differ from product to product may not be in the path list, so a pass does not mean that the login page of such a system is closed to the outside.

**Wording for a report.**

> An administrator login page of the site answers from outside at an address that is easy to guess. It can become a target for password guessing and for attacks on vulnerabilities of the administration tool, so access has to be restricted to designated IP addresses, and a second authentication factor has to be applied where access from outside is needed.

## EXP-05 Default error page

Whether the site answers a page that does not exist with an error page of its own, not with the one built into its server software.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | A path that does not exist is not answered with the default error page of the server software. | WEB-22 | 2.10.3 |

**Concept.** When a request cannot be served, the server answers with an error code such as 404 (not found) or 500 (server error) and a page that explains it. Server software has such pages built in, and a site can replace them with a page of its own.

**Why it matters.** A built-in error page has the same form on every server that runs the product, so the page alone tells which server software a site uses, even where the `Server` header has been removed, and some of these pages print the version as well. The KISA guide's item on error page management (WEB-22) rates a site as good when error pages of its own are set, and as vulnerable when none are set or when sensitive information is exposed on an error. Its fix is one error page for the main error codes.

**Example.** nginx answers an address that does not exist with a page that says "404 Not Found" above a line with the product name and, unless `server_tokens` is turned off, its version. Anyone who types an address the site does not have learns from that page which server software runs the site.

**What is checked.** The answer to the one path that cannot exist is compared with the built-in error pages of nginx and servers built on it, Apache HTTP Server, Apache Tomcat, IIS and Python's built-in server. A pass means the page is none of these; the default pages of other software, such as JEUS, WebtoB and application frameworks, are not recognized, and the summary of the check says so. An error response without a body passes. When the site answers a missing path with a page and a 2xx status, there is no error page to look at and the verdict is "not applicable"; when it redirects elsewhere, the verdict is "could not check". No request is sent for this check beyond the one the exposure checks already send. Only the page for a missing address is looked at: the pages for other error codes (400, 403, 500 and so on) and the error page settings in the server configuration are not checked.

**Fix and impact.** Set one error page of the site's own for the main error codes in the web server configuration. The KISA guide records the impact of the fix as none in ordinary cases. The page should keep answering with the error code: monitoring tools and search engines rely on it, so a missing address should not start answering 200.

**Wording for a report.**

> The site answers an address that does not exist with the default error page of its server software. The page shows which server software the site uses, so an error page of the site's own has to be set for the main error codes.

## EXP-06 Information in error pages

Whether the error page shows details of the server, such as its version, a file path or a stack trace.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | The error page for a path that does not exist shows no server version, file path or stack trace. | WEB-22, EP | 2.10.3 |

**Concept.** A stack trace is the list of function calls at the moment of an error, which a program prints for its developers. Web frameworks have a debug mode that shows the stack trace, file paths and settings on the error page, and server software can print its name and version at the foot of its error pages.

**Why it matters.** A version leads an attacker to the known vulnerabilities of that version, and a file path or a stack trace shows how the application is built. The KISA guide's item on error pages of web applications (EP) rates a site as good when an error is answered with an error page the site defines and no excessive information is exposed, and as vulnerable when a default error page shows unnecessary information such as the server version, system paths and stack traces. The item on error page management (WEB-22) likewise rates the exposure of sensitive information on an error as vulnerable.

**Example.** A site that was deployed with the debug mode of its framework left on answers an address that does not exist with a page that lists every address pattern of the application, and answers an error with the source lines around the failure.

**What is checked.** The same answer as in EXP-05 is searched for four kinds of information: a version of server software written as the product writes it (as in `nginx/1.24.0`; an address such as `/docs/php/8.3/` is not taken for one), a stack trace or error line in the form Java, Python, PHP and .NET print it, a path of the server's file system, and the debug page of a framework. The report names the kind that was found and does not record the text. The guide's method for EP is to provoke an error, a server error (500) included. This check sends no input meant to provoke an error, so the pages shown on a server error or on wrong input are not checked and remain for vulnerability testing. Traces in other forms, such as those of Node.js or Ruby, are not recognized.

**Fix and impact.** Turn off the version on error pages (`server_tokens off` in nginx, `ServerSignature Off` in Apache, `showServerInfo="false"` on Tomcat's error report valve), turn off the debug mode of the framework in production, and answer errors with the site's own page. Details of an error belong in the server log, where the operator can read them and a visitor cannot. Turning off debug output does not change how the service works.

**Wording for a report.**

> The error page of the site shows details of the server, such as its version, a file path or a stack trace. This information helps an attacker choose an attack, so the version and debug output have to be turned off and errors answered with the site's own error page.

## EXP-07 WebDAV enabled

Whether the server announces that WebDAV, which lets files on the server be changed over HTTP, is enabled.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | No answer to an OPTIONS request carries a header that announces WebDAV. | WEB-18, WM (related) | 2.10.3 |

**Concept.** WebDAV (Web Distributed Authoring and Versioning, RFC 4918) is an extension of HTTP for editing and managing files on a web server from a distance. It adds methods such as PROPFIND, MKCOL, COPY and MOVE and works with PUT and DELETE. A server answers an OPTIONS request with the methods it supports, and a server with WebDAV says so in a `DAV` header.

**Why it matters.** With WebDAV enabled, the web server accepts requests that create, change and delete files, so a weakness in its authentication leads directly to files being planted on the server. The KISA guide's item on disabling WebDAV (WEB-18) rates a server as good when the WebDAV service is disabled and gives, as the threat, access to WebDAV resources by bypassing authentication. The item on unnecessary methods (WM) recommends disabling WebDAV as the extension through which PUT and DELETE create and delete files.

**Example.** WebDAV was turned on for a directory so that an agency could upload files, and was never turned off after the project. If that directory accepts writes without authentication, anyone can upload a script file to it with a PUT request.

**What is checked.** Two OPTIONS requests are sent, one for the first page and one for the path that cannot exist, and the answers are checked for a `DAV` header or for `DAV` among the values of `MS-Author-Via`. An answer that is a redirect, a 429 or a server error does not count as the server's answer, and when either request is left without one, the verdict is "could not check". Two paths are asked because Apache answers OPTIONS for a directory that has an index page without the header even when WebDAV is on; this was confirmed on Apache 2.4.58. OPTIONS only asks what the server supports and changes nothing on it. No PROPFIND, PUT or other WebDAV request is sent. A WebDAV setting that does not show in an answer to OPTIONS cannot be seen: nginx with `dav_methods` answered OPTIONS with 405 and no header on nginx 1.24. The settings of other directories are not seen either. A pass therefore does not show that WebDAV is off, and the server configuration still has to be checked.

**Fix and impact.** Turn WebDAV off in the web server configuration, for every directory. In Apache, the `Dav On` line itself has to be changed to `Dav Off` or deleted: on Apache 2.4.58, a `Dav Off` added in a subdirectory or in another block did not turn off WebDAV while a `Dav On` remained. When the WebDAV modules are unloaded instead, every `Dav` and `DavLockDB` line has to be removed first, because without the modules those lines stop the server from starting; test the configuration (`apachectl -t`) before restarting. The KISA guide records the impact of the fix as none in ordinary cases. If a tool or a person publishes files through WebDAV, that work stops, so another route has to be settled first. Where WebDAV has to stay, the guide's item on methods has it run on a separated internal network behind proper authentication.

**Wording for a report.**

> The server of the site announces that WebDAV is enabled. WebDAV accepts requests that create and delete files on the server and has to be disabled unless it is needed, and where it is needed, it has to be restricted to an internal network with authentication.

## EXP-08 Unneeded HTTP methods

Whether the server sends a TRACE request back, and which methods that write the server lists.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Low | The server does not send a TRACE request back. | WM | 2.10.3 |

**Concept.** An HTTP request starts with a method that says what is to be done. A page is read with GET and a form is sent with POST; PUT stores a file, DELETE removes one, and TRACE asks the server to send the request back as it received it, which is meant for diagnosis.

**Why it matters.** A server that answers TRACE returns the headers of the request, cookies included, in the body of the response. In the attack called cross-site tracing (XST), a script uses this to read a cookie that `HttpOnly` hides from scripts. Browsers have long refused to send TRACE from scripts, so the risk today is small, which is why the severity is low. The KISA guide's item on unnecessary methods (WM) notes that a method being enabled is not enough to judge vulnerability; it rates a site as vulnerable when a request changed to PUT, DELETE, TRACE or CONNECT can be abused, and recommends turning off methods that are enabled without need.

**Example.** Apache HTTP Server answers TRACE by default. A request `TRACE /` with a cookie comes back with status 200 and the cookie in the body, until `TraceEnable Off` is set.

**What is checked.** One TRACE request is sent for the first page, with a random marker in a header and no cookie. The verdict is a fail when the answer is a 2xx response with the content type `message/http` or with the marker in its body. A server that answers TRACE with its ordinary page, as Caddy's file server does, passes. When the answer is a redirect, a 429 or a server error other than 501, it does not show what the server does with TRACE, and the verdict is "could not check": on Apache 2.4.58, a redirect configured for the first page answered `TRACE /` with 302 while TRACE was still sent back on other paths. The methods that write (PUT, DELETE, PATCH and the WebDAV methods) which the `Allow` header of the OPTIONS answers lists are named in the summary, without changing the verdict. PUT and DELETE are not sent, because they change what is on the server, so whether they work is not checked. The guide's method for this item is to try creating and deleting a file, and that remains for vulnerability testing in a test environment.

**Fix and impact.** Turn TRACE off (`TraceEnable Off` in Apache) and refuse the methods the site does not use. A site that takes requests from other origins needs OPTIONS for CORS preflight requests, and an application that offers an API with PUT, DELETE or PATCH needs those methods, and the guide notes that they are not vulnerable by design there, so the methods to refuse have to be settled against what the application uses.

**Wording for a report.**

> The server of the site sends a TRACE request back as it received it. The method is meant for diagnosis and is not needed in service, so TRACE and the other methods the site does not use have to be turned off in the web server configuration.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): the items WEB-04 (prevent directory listing), WEB-07 (remove unnecessary files from the web service path), WEB-13 (restrict exposure of configuration files), WEB-18 (disable WebDAV), WEB-22 (error page management), DI (directory indexing), EP (insufficient error pages), IL (information leakage), AE (administrator page exposure) and WM (abuse of unnecessary methods)
- KISA's certification criteria handbook for ISMS-P (November 2023, in Korean): 2.6.3 Application access, 2.10.3 Public server security. The content of 2.6.3 was confirmed through a secondary source that quotes the handbook
- Cases in which an administration page or a login page was the way in: [security notice of the Apache Software Foundation](https://infra.apache.org/blog/security-notice-2026.html) (21 December 2026). The breach of KFC Korea's groupware (reported on 31 December 2026) was confirmed through press reports in Korean ([Boannews](https://www.boannews.com/news/articleView.html?idxno=148383), [Dailysecu](https://www.dailysecu.com/news/articleView.html?idxno=210636), [Digital Today](https://www.digitaltoday.co.kr/news/articleView.html?idxno=726823)); the company's own notice was not read
- Follow-up on a leaked key and external public repositories (EXP-02): KISA, [How to use the hacking diagnosis tool #9](https://www.boho.or.kr/kr/bbs/view.do?bbsId=B0000127&nttId=73349&menuNo=205021) (30 December 2026, in Korean). The title and the date of the post were confirmed; the attached report was not read, and its content was confirmed through [a report by Dailysecu](https://www.dailysecu.com/news/articleView.html?idxno=210645) (1 January 2027, in Korean). KISA security notice, [request to strengthen the prevention of incidents caused by credentials exposed in development and operation environments](https://www.krcert.or.kr/kr/bbs/view.do?bbsId=B0000133&menuNo=205020&nttId=72132) (16 July 2026, in Korean). The exposure of student data of the College of Liberal Studies at Seoul National University in a public GitHub repository was confirmed through press reports ([The Korea Herald](https://koreaherald.com/article/10982674) (29 December 2026), [Etoday](https://www.etoday.co.kr/news/view/2667580) and [Special Times](https://www.specialtimes.co.kr/news/articleView.html?idxno=504711) (1 January 2027, in Korean)); the university's own notice was not read
- Apache HTTP Server documentation: [mod_autoindex](https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html), [mod_status](https://httpd.apache.org/docs/2.4/mod/mod_status.html), [mod_info](https://httpd.apache.org/docs/2.4/mod/mod_info.html)
- nginx documentation: [ngx_http_autoindex_module](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html), [error_page](https://nginx.org/en/docs/http/ngx_http_core_module.html#error_page), [ngx_http_dav_module](https://nginx.org/en/docs/http/ngx_http_dav_module.html)
- Apache HTTP Server documentation: [ErrorDocument](https://httpd.apache.org/docs/2.4/mod/core.html#errordocument), [TraceEnable](https://httpd.apache.org/docs/2.4/mod/core.html#traceenable), [mod_dav](https://httpd.apache.org/docs/2.4/mod/mod_dav.html)
- Vite documentation: [server options](https://vite.dev/config/server-options) (`server.host`, `server.allowedHosts`). Exposure and exploitation of Vite development servers: [Censys advisory](https://censys.com/advisory/cve-2026-140097/) (16 December 2026), [CrowdSec report](https://www.crowdsec.net/vulntracking-report/cve-2026-140097-vite-dev-server-rce) (28 December 2026)
- RFC 9110, HTTP Semantics: [the OPTIONS and TRACE methods](https://www.rfc-editor.org/rfc/rfc9110#name-methods). RFC 4918, [HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV)](https://www.rfc-editor.org/rfc/rfc4918)
- The marks of listing pages and default pages were confirmed against the real output and the distributed files of nginx 1.24, Apache 2.4.58, Caddy 2.6.2, PHP 8.3 and Tomcat 10.1. The listing pages of IIS, lighttpd and later versions of Caddy were not confirmed on real servers. The marks of the Vite development server were confirmed in the distributed client module of seven releases from 2.9 to 8.3.7 and against a development server of 8.3.7 started locally (December 2026); they were not confirmed on a server behind a proxy
- The error pages and the answers to OPTIONS and TRACE were confirmed on nginx 1.24, Apache 2.4.58, Caddy 2.6.2 and the built-in server of Python 3.13 (December 2026). The mark of the Tomcat error page follows the source of its error report valve (10.1) and was not confirmed on a running server, and the mark of the IIS error page was not confirmed on a real server
