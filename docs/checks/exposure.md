English | [한국어](exposure.ko.md)

# Check guide: exposure

The four checks EXP-01 to EXP-04 look at whether things that should not be visible from outside can be opened from outside: the list of files in a directory, source code repositories and environment files, the status pages and examples that server software ships with, and administrator pages. Unlike encryption or security headers, this kind of exposure is not closed by one setting. It comes from mistakes in deployment and from defaults that were never cleaned up after installation. How these documents are laid out, and the basic terms, are explained in the [check guide](README.md).

## Checks that run only when asked for

The other checks are decided from TLS handshakes and requests for the first page. The exposure checks send requests to paths the site did not link to. A firewall or a security operations team may record such requests as probing for vulnerabilities. For that reason the exposure checks are not part of the default scan and run only when asked for, as in `webposture scan example.com --exposure`. The report of a scan that did not ask for them lists the four checks under "Checks not run". Not run does not mean pass. The same option also runs the DNS zone transfer check (DNS-04), which is explained in the [check guide: DNS](dns.md#dns-04-dns-zone-transfer-restriction).

The exposure checks keep their requests within the following limits.

- One GET request goes to each of the 25 paths in the table below. The list is fixed. No word list is tried, no file names are guessed, and no links on pages are followed.
- First, one request goes to a path that cannot exist, to learn how the site answers a page that is not there.
- When an administrator path redirects within the same host, one more request goes to that address. A redirect to another host is not followed.
- The requests never exceed 40 in total, and they count against the limits of the whole scan (100 connections, 5 per second).
- The checks stop when the server answers 429 (too many requests) or does not answer three times in a row. A check with a path that could not be confirmed gets the verdict "could not check", not "pass".
- They run last, after every other check has finished, so that a server that blocks their requests cannot affect the other verdicts.
- No login is attempted, no form is submitted, and nothing but GET is sent.
- Only the start of a response body is read (up to 512 bytes for a file and 64 KB for a page). What is read is compared with fixed marks and then discarded, and the report and the JSON result record only which mark matched. The contents of an exposed environment file therefore do not travel any further through this tool.

<!-- paths:begin -->

| ID | Check | Paths requested | Mark used for the verdict |
| --- | --- | --- | --- |
| EXP-01 | Directory listing | `/images/`, `/css/`, `/js/`, `/assets/`, `/upload/`, `/uploads/` | The title or fixed text of the listing page that Apache, nginx, Tomcat, IIS, Caddy and others generate |
| EXP-02 | Repository and environment files | `/.git/HEAD`, `/.svn/wc.db`, `/.env`, `/.DS_Store` | The first bytes of each file format |
| EXP-03 | Default and status pages | `/server-status`, `/server-info`, `/phpinfo.php`, `/info.php`, `/manual/`, `/examples/`, `/docs/` | The titles of the Apache status and information pages and manual, of phpinfo, and of the Tomcat examples and documentation |
| EXP-04 | Administrator pages | `/admin/`, `/administrator/`, `/manager/`, `/master/`, `/adm/`, `/wp-login.php`, `/phpmyadmin/`, `/manager/html` | A page with a password field, or a 401 authentication prompt |

<!-- paths:end -->

A pass means that nothing was found on the paths above. It does not mean that no other path of the site has the same problem. Someone who knows how the site is built has to continue from here with the directories and administrator addresses the site actually uses.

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

**What is checked.** Four fixed file paths are requested, and the first bytes of the response show whether it has the format of that file. `.git` is checked through its `HEAD` file, which holds only a branch name. The `config` file, which can hold credentials, is not requested. At most 512 bytes of the response are read, and the contents are not recorded. Backup files whose names would have to be guessed (archives, database dumps and the like), and the same files in subdirectories, are not checked.

**Fix and impact.** Remove these files and directories from the deployed path, and block requests for paths that begin with a dot at the web server. Blocking is a supplementary measure. The underlying fix is to change the deployment procedure so that repository and environment files are not placed under the document path. The `/.well-known/` path, which certificate issuance uses, has to be left out of the block. Treat the passwords and keys in a file that was already exposed as leaked, and replace them.

**Wording for a report.**

> The internal files of a source code repository, or an environment file, can be downloaded from the site from outside. Source code, its change history and database connection details can leak, so these files have to be removed from the deployed path and access to them blocked, and the passwords and keys they held have to be replaced.

## EXP-03 Default and status pages

Whether the status pages, diagnostic pages, manual and examples that server software ships with are shown to the outside.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | Status pages of the server software, phpinfo, and the default manual and examples are not shown to the outside. | WEB-07, IL | 2.10.3 |

**Concept.** Web servers and application servers come with pages meant for their operators. The Apache status page (`/server-status`) shows the requests being processed and the addresses of the clients, and the information page (`/server-info`) shows the whole configuration of the server. A file that prints `phpinfo()` shows the PHP version, its settings, and the paths and environment variables of the server. The Apache manual and the Tomcat documentation and example applications are files that are put in place at installation.

**Why it matters.** These pages give away the product and version of the server, its internal paths and its settings, so an attacker uses them to look up known vulnerabilities of that version. Example applications are not maintained to the standard of the production service, so they are a target in themselves. The KISA guide requires, under removal of unnecessary files (WEB-07), that the sample and manual files created by default at installation do not exist, and gives the Apache manual directory and the Tomcat docs directory as remediation cases.

**Example.** When a `phpinfo.php` file that was created to look into an incident is never deleted, a visitor can read the server's operating system, the PHP version, the document path and the values set in environment variables at that address.

**What is checked.** Seven fixed paths are requested, and the title of the response shows whether it is the page in question. A documentation or examples page that the site itself made at the same path is not judged as failing. Diagnostic files and test pages kept under other names, and pages without a fixed path such as the nginx status page, are not checked.

**Fix and impact.** Restrict the status and information pages so that they open from inside only, or disable their modules. Delete `phpinfo()` files, the manual and the example applications. If a monitoring tool uses the status page, the address of that tool has to be among those allowed.

**Wording for a report.**

> The site shows a status page or a default page of its server software to the outside. The version, internal paths and settings of the server are exposed and can be used in an attack, so pages needed for operation have to be restricted to internal access and unnecessary files have to be deleted.

## EXP-04 Administrator pages

Whether an administrator login page answers from outside at an address that is easy to guess.

| Severity | Pass criterion | KISA | ISMS-P |
| --- | --- | --- | --- |
| Medium | No login form or authentication prompt answers from outside on administrator paths that are easy to guess. | AE | 2.6.3, 2.10.3 |

**Concept.** An administrator page is where posts, member data and settings are managed. If an administrator login page sits at a widely used address such as `/admin/` and opens from anywhere on the internet, anyone can try to log in there.

**Why it matters.** A stolen administrator account leads to defacement of the site and to data leaks. A login page that is open to the outside is a target for password guessing and for attacks on vulnerabilities of the administration tool itself. The KISA guide requires, under this item (AE), that the administrator page cannot be reached through a URL that is easy to guess, and gives restricting access to designated IP addresses as the fundamental fix. ISMS-P control 2.6.3 requires that applications for administrators only be controlled so that unauthorized people cannot reach them.

**Example.** A site that shows its administrator login page when `/admin/` is typed after its address becomes a target for automated tools that try common administrator account names and lists of leaked passwords again and again.

**What is checked.** Eight fixed administrator paths are requested, to see whether a page with a password field or a 401 authentication prompt answers. An answer that is the same as the one the site gives for a page that does not exist is not taken as an administrator page. When a path answers differently from a missing page but it cannot be told whether it is a login page, the verdict is "could not check" and the report names the path. No login is attempted. Administrator pages at other addresses and on other ports, and whether access restrictions or a second authentication factor apply, cannot be checked.

**Fix and impact.** Restrict the administrator page so that only designated IP addresses can reach it. The KISA guide has a second authentication factor applied to the login when the page has to be exposed, so a failing verdict for this check needs a final judgement on how the page is operated. Restricting access stops administrators and contractors who connected from outside, so the addresses to allow, or an alternative route such as a VPN, have to be settled first.

**Wording for a report.**

> An administrator login page of the site answers from outside at an address that is easy to guess. It can become a target for password guessing and for attacks on vulnerabilities of the administration tool, so access has to be restricted to designated IP addresses, and a second authentication factor has to be applied where access from outside is needed.

## References

- KISA, "2026 Detailed Guide to Technical Vulnerability Analysis and Assessment for Critical Information Infrastructure" (in Korean): the items WEB-04 (prevent directory listing), WEB-07 (remove unnecessary files from the web service path), WEB-13 (restrict exposure of configuration files), DI (directory indexing), IL (information leakage) and AE (administrator page exposure)
- KISA's certification criteria handbook for ISMS-P (November 2023, in Korean): 2.6.3 Application access, 2.10.3 Public server security. The content of 2.6.3 was confirmed through a secondary source that quotes the handbook
- Apache HTTP Server documentation: [mod_autoindex](https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html), [mod_status](https://httpd.apache.org/docs/2.4/mod/mod_status.html), [mod_info](https://httpd.apache.org/docs/2.4/mod/mod_info.html)
- nginx documentation: [ngx_http_autoindex_module](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html)
- The marks of listing pages and default pages were confirmed against the real output and the distributed files of nginx 1.24, Apache 2.4.58, Caddy 2.6.2, PHP 8.3 and Tomcat 10.1. The listing pages of IIS, lighttpd and later versions of Caddy were not confirmed on real servers
