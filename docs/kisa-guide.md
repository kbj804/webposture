English | [한국어](kisa-guide.ko.md)

# Covering the KISA guide

KISA's "Detailed guide to technical vulnerability analysis and assessment for critical information infrastructure" (2026) has 47 web items: 26 for the web service and 21 for the web application. webposture covers these 47 items in four ways. This document states, for each item, which way is used and what is checked, and what is not checked.

## Four ways

| Way | Command | Items | Who judges |
| --- | --- | --- | --- |
| Outside check | `webposture scan --exposure` | 13 | webposture, from the responses of the site. |
| Active check | `webposture scan --active` | up to 5 | webposture, by sending a benign marker to a domain whose ownership was verified and looking for a signal in the answer. Off by default. SF (SSRF) is left as "could not check". |
| Server-side inspection | `webposture inspect` | 19 | webposture, from the configuration files, file modes and process accounts of the server. What turns on the operator's judgment is left as "needs review". |
| Assessor's record | `webposture assess init` | 10 | The assessor checks the item and records the outcome and the grounds in the assessment worksheet. webposture prints the record in the report. The worksheet also takes the assessor's conclusion on the server-side items left as "needs review". |

The results of the four ways appear together under "Results by KISA guide item" in the HTML report, with a table of the verdicts over the 47 items.

The active check sends crafted input that is kept benign: a single quote, an inert marker, a parent-path sequence or a harmless expression, by GET, into the inputs the site exposes (on the home page and a few same-host pages it links to), and looks for a signal in the answer. It runs only when asked for (`--active`) and only against a domain whose ownership was verified; it sends no destructive or state-changing request, makes no login attempt and stores no response body. Of the 15 web application items that need an active test, five (SI, XS, FD, SF, CI) are covered this way, within the limits the check states, and the other 10 need a logged-in account and an authorised tester, whose outcome is recorded in the assessment worksheet.

## Order of work

```bash
# 1. Outside check (add --active to also run the active checks against the verified domain).
webposture scan www.example.com --exposure --active --format json -o result.json

# 2. Server-side inspection: log in to the web server and run it there.
sudo webposture inspect -o inspection.json

# 3. Make the worksheet: it lists the items the outside check did not judge directly.
webposture assess init --result result.json --inspection inspection.json

# 4. Fill in the worksheet, then write the report.
webposture report result.json --inspection inspection.json --assessment assessment.yaml
```

Steps 2 and 3 can each be left out. The items that way covers then stay unjudged in the report. The worksheet of step 3 also lists the 19 server-side items, each with the result of the inspection noted for reference, so that the assessor can settle the ones that need review.

## Server-side inspection

`webposture inspect` reads the configuration of Nginx, Apache HTTP Server, Tomcat and IIS on the server it runs on and judges the 19 server-side items of the guide.

- It reads configuration files, looks up the mode and owner of files and reads the account of the running server processes from `/proc`. To learn the version it runs `nginx -v` and `apache2 -v` (or `httpd -v`) and, for Tomcat, reads `lib/catalina.jar`. To learn the account Tomcat starts under it reads the systemd unit files.
- It sends no network request and changes no file on the server.
- It does not scan a domain, so ownership verification is not used. Running it requires permission to read the configuration files of that server. webposture does not check that the inspected server is the one that serves the domain of the report, and the report says so.
- It has to run under an account that can read the configuration. A configuration that could not be read is judged "could not check". When only part of it was read (an included directory that cannot be listed, an include whose path holds a variable without a value, an Apache macro, a Tomcat file that cannot be parsed), the items that part could change are held back from pass or "not applicable" to "could not check", and the result names what was not read. A file or directory this account is not allowed to look at is treated the same way for the item that needs it. A fail found in the part that was read stays a fail.
- Passwords are not recorded in the result. For a Tomcat administrator password only whether it meets the complexity rule is recorded, and for a database connection only the name and type of the resource or realm. In a configuration line recorded as grounds, the following are masked: credentials in a URL, the query string of a URL, the value given to a name with `secret`, `password`, `token`, `key` or the like in it (after `=`, after a command line flag, or after a name in capitals), the value a rewrite rule puts into the environment, and the arguments of a program a log is piped to. Other values in the recorded lines are stored as written, so read the result before passing it on.
- The sentences of the result are stored in the language of the run (`--lang`). To put it into a report, run it in the language of the scan result.

### Files read

| Server | Where it is looked for | Files read |
| --- | --- | --- |
| Nginx | `/etc/nginx/nginx.conf`, `/usr/local/nginx/conf/nginx.conf` and similar. `--nginx` names it. | `nginx.conf` and the files brought in with `include` |
| Apache | `/etc/apache2/apache2.conf`, `/etc/httpd/conf/httpd.conf` and similar. `--apache` names it. | The main configuration file, the files brought in with `Include` and `IncludeOptional`, and `envvars` in the same directory |
| Tomcat | `CATALINA_BASE`, `CATALINA_HOME`, `/opt/tomcat` and similar. `--tomcat` names it. | `conf/server.xml`, `conf/web.xml`, `conf/context.xml`, the user file the configuration names (`conf/tomcat-users.xml` by default), the Context files of each host (also under a `xmlBase`), the `WEB-INF/web.xml` and `META-INF/context.xml` of each unpacked application (also of one a Context names with `docBase`), `lib/catalina.jar` for the version, and the systemd unit files of Tomcat with their drop-ins |
| IIS | `C:\Windows\System32\inetsrv\config\applicationHost.config` and similar. `--iis` names it (the file, or the directory holding it). | `applicationHost.config`, and the `web.config` of each site, read at the site's physical path and under the directory given. IIS runs only on Windows; the inspection reads the files on any platform |

With `--no-detect` only the servers whose path is given are inspected. The result is saved as JSON in `inspection.json` (or the file given with `-o`), and the screen shows the result of each item and the grounds for the items that need action. The exit code is 0 even when items fail. It is 3 when no server configuration was found, or when a path given with `--nginx`, `--apache` or `--tomcat` holds no configuration file.

### Verdict values

| Value | JSON code | Meaning |
| --- | --- | --- |
| Pass | `pass` | The configuration meets the guide's criterion. It is a pass within the scope checked. |
| Fail | `fail` | The configuration does not meet the guide's criterion. The configuration lines or file modes it rests on are recorded. |
| Needs review | `review` | The configuration was read, but something only the operator can judge remains, such as whether a setting is needed. The settings needed for that judgment are recorded as grounds. |
| Not applicable | `not_applicable` | The guide does not name that server as a target of the item, or the feature the item is about is not used. |
| Could not check | `unknown` | The configuration, or a part of it the item depends on, could not be read, or a file needed for the verdict was not found. |

With more than one server, the result of an item is the worst of the per-server results (fail, needs review, could not check, pass, not applicable, in that order).

### Criterion for each item

A server the guide does not name as a target of the item is marked "not a target". Of the guide's targets, JEUS and WebtoB are not inspected yet (see "Limits of the verdicts").

| Item | Guide importance | Nginx | Apache | Tomcat | IIS |
| --- | --- | --- | --- | --- | --- |
| WEB-01 Change the default administrator account name | High | Not a target | Not a target | Fail when an account with an administrator role (`manager-*`, `admin-*`), given directly or through a group, has a default name such as `tomcat` or `admin`. Pass when there is no such account. The accounts are read from the user file the configuration names | Not a target |
| WEB-02 Restrict weak passwords | High | Not a target | Not a target | Fail when an administrator password is in plain text and falls short of the complexity rule. Where the realm that reads the user file stores digests, fail when the algorithm is weaker than SHA-256, or when a stored value is not in the form of a digest | Needs review: the IIS Manager accounts and their passwords are in the Windows account policy and the IIS Manager user store, not in these files |
| WEB-03 Password file permissions | High | Not a target | Not a target | Fail when the mode of the user file the configuration names (`conf/tomcat-users.xml` by default) is wider than 600 | Needs review: the permissions of the IIS Manager user store are NTFS permissions, not in these files |
| WEB-05 Restrict execution of unspecified CGI/ISAPI | High | Needs review when there is a `fastcgi_pass`, `scgi_pass` or `uwsgi_pass` | With a CGI module loaded: fail when `ExecCGI` is allowed for the whole server, a whole virtual host or a directory that holds the `DocumentRoot` (also through a wildcard), on `ScriptAlias /`, or on a `ScriptAliasMatch` that takes every path. Needs review when it is allowed in a section whose reach the configuration does not settle (`<Files>`, `<If>`, pattern sections). Pass when it is limited to named directories | Needs review when the CGI servlet is mapped, also when `conf/web.xml` declares it and an application maps it | Fail when `isapiCgiRestriction` has `notListedIsapisAllowed` or `notListedCgisAllowed` set to `true`. Pass otherwise, because both default to false (unlisted modules are blocked) |
| WEB-06 Restrict access to parent directories | High | Fail when a `location` path does not end with `/` while its `alias` does. Otherwise needs review | Needs review (`AllowOverride` and the authentication settings are given as grounds) | Fail when there is an `allowLinking="true"` | Fail when a `requestFiltering` has `allowDoubleEscaping="true"`. Pass otherwise, because it defaults to false |
| WEB-08 Limit file upload and download size | Low | Fail on `client_max_body_size 0`. Pass when it is not set, because the default of 1m applies | Fail when any `LimitRequestBody` is 0. Needs review when no limit applies to the whole server (at the top level, or in every virtual host), or when `AllowOverride All` lets `.htaccess` files change it | Fail when `maxPostSize` is negative. Needs review when it is 0 or not a number. Pass when it is not set, because the default of 2 MiB applies | Pass when a `requestFiltering` sets `requestLimits maxAllowedContentLength`. Needs review when none is set, because the default (30,000,000 bytes) applies |
| WEB-09 Restrict web service process privileges | High | Fail on `user root` (or `0`) or when a worker process runs as root | Fail on `User root` (or `#0`) or when every process runs as root | Fail when the running process is root, or the systemd unit, with its drop-ins, has no `User=` or names root. Needs review when neither is found | Fail when an application pool runs as `LocalSystem`. Needs review when a pool runs as a named account (`SpecificUser`), whose privilege is not in the file. Pass otherwise |
| WEB-10 Restrict unnecessary proxy settings | High | Needs review when there is a `proxy_pass` | Fail on `ProxyRequests On`. Needs review when there is a `ProxyPass`, a `RewriteRule` with the `P` flag or a `SetHandler "proxy:..."`, or when `AllowOverride` (`All`, `FileInfo`) lets `.htaccess` files add one | Needs review when a Connector has `proxyName` or `proxyPort` | Needs review when the Application Request Routing `proxy` is enabled. Pass otherwise |
| WEB-11 Web service path settings | Medium | Fail when `root` is an installation default (the `html` directory of the installation included) or a system directory. Needs review when a server has no `root` and may serve files from the default path. Pass when no server serves files itself | Fail when `DocumentRoot`, read from `ServerRoot` when it is relative, is an installation default or a system directory. Needs review when there is no `DocumentRoot` | Fail when the documentation and example applications (`docs`, `examples`) are still there. Needs review when `appBase` is the default and the root application (`path=""` in `server.xml`, or `ROOT.xml`) has no `docBase` of its own | Needs review when a site is served from the default path (`inetpub\wwwroot`), or no site physical path is found. Pass when every site is served from a path of its own |
| WEB-12 Prohibit the use of links | Medium | Fail when a server has `disable_symlinks` neither `on` nor `if_not_owner` | Fail when an `Options` turns `FollowSymLinks` on, or `Options` is not set anew for every site (at the top level or in a top-level `<Directory />`). Needs review when `AllowOverride` or `AllowOverrideList` lets `.htaccess` files change `Options` | Fail when there is an `allowLinking="true"` | Needs review (IIS has no option to follow symbolic links; junctions are a Windows matter) |
| WEB-13 Restrict exposure of configuration files | High | Not a target | Not a target | Fail when a configuration file that holds a database connection (a data source `Resource`, or a `Realm` that connects to a database) has a mode wider than 600 | Fail when request filtering is weakened so `web.config` or a hidden segment (`bin`, `App_Data`) could be downloaded (a denied extension re-allowed or removed, a hidden segment removed). Pass otherwise, because the defaults block them |
| WEB-14 Access control for files in the web service path | High | Fail when a configuration file, the configuration directory or a `root` path grants permissions to other users. Could not check when a `root` is a relative path, holds a variable or does not exist | Fail when a configuration file, the configuration directory or the `DocumentRoot` grants permissions to other users. Could not check when a `DocumentRoot` directory is not found | Fail when the `conf` directory, a file in it or the `appBase` grants permissions to other users | Needs review (the permissions of the files in the web path are NTFS permissions) |
| WEB-15 Remove unnecessary script mappings | High | Not a target | Not a target | Fail when `conf/web.xml` maps `invoker`. Needs review when it maps a servlet other than `default` and `jsp` | Needs review when a handler maps an extension the service may not use (`.printer`, `.htr` and the like). Pass otherwise |
| WEB-17 Remove virtual directories | Medium | Needs review when there is an `alias` | Needs review when there is an `Alias` or `ScriptAlias` | Needs review when a Context names a `docBase` or maps a path with `PreResources`, `PostResources` or `JarResources` | Not a target |
| WEB-19 Restrict Server Side Includes (SSI) | Medium | Fail when there is an `ssi on` | Fail when `Options` contains `Includes` and `mod_include` is loaded. With `mod_include` loaded, needs review when `AllowOverride` or `AllowOverrideList` lets `.htaccess` files change `Options` | Fail when the SSI servlet or filter is mapped, also when `conf/web.xml` declares it and an application maps it | Needs review when a server-side include handler (`.stm`, `.shtm`) is mapped. Pass otherwise |
| WEB-23 Configure LDAP algorithms appropriately | Medium | Not a target | Not a target | Fail when the digest algorithm of a `JNDIRealm` is weaker than SHA-256. Needs review when the `JNDIRealm` names no algorithm. Not applicable when no `JNDIRealm` is used | Not a target |
| WEB-24 Use a separate upload path with permissions | Medium | Needs review (`location` blocks that look like upload paths are given as grounds) | Needs review (directory sections that look like upload paths are given as grounds) | Needs review (the storage location of `multipart-config` is given as grounds) | Needs review (the upload path and its permissions are in the application settings and NTFS permissions) |
| WEB-25 Apply security patches and vendor recommendations regularly | High | Needs review (the installed version is given as grounds) | Needs review (the installed version is given as grounds) | Needs review (the version in `catalina.jar` is given as grounds) | Needs review (the patch level cannot be judged from configuration files) |
| WEB-26 Log directory and file permissions | Medium | Fail when the files or directories of `access_log` and `error_log` grant permissions to other users | Fail when the files or directories of `ErrorLog` (the default `logs/error_log` when it is not set) and `CustomLog` grant permissions to other users | Fail when the `logs` directory, the directory of an `AccessLogValve` or a file in them grants permissions to other users | Needs review when a site's `logFile` directory is set. Could not check when no site logging is in the configuration |
 --- |
The password complexity rule is the guide's: eight characters or more with at least three of upper case, lower case, digits and special characters, or ten characters or more with at least two. A password that contains the account name, has four or more repeated or sequential characters in a row, or is a well-known default is treated as falling short.

### Limits of the verdicts

- "Needs review" is neither a pass nor a fail. WEB-24 (upload path) and WEB-25 (patches) cannot be judged from configuration files alone and always need review. WEB-06 on Nginx and Apache needs review unless a fail is found, because the operator decides which directories to restrict. Once the outcome is recorded in the assessment worksheet, these items appear in the report as judged by the assessor.
- Applied as written, the guide's examples fail most default installations. For example, the configuration files of a distribution package have mode 644, which fails WEB-14, and the default of `disable_symlinks` in Nginx is off, which fails WEB-12. The verdicts follow the guide's criteria and examples; an item an organization treats as an exception under its own rules is recorded in the assessment worksheet with the grounds.
- Conditional sections of Apache such as `<IfModule>` and `<IfDefine>` are not evaluated; what they contain is read as if it applied. The inheritance of `Options` is not computed section by section: the verdict turns on whether any directive turns `FollowSymLinks` or `Includes` on. `.htaccess` files are not read; where `AllowOverride` or `AllowOverrideList` lets them change the setting an item is about, a pass on WEB-05, WEB-08, WEB-10, WEB-12 and WEB-19 becomes "needs review". The body of a `<Macro>` is not read, and a configuration that uses one with `Use` has its passes held back to "could not check".
- Apache modules that are compiled in do not show in `LoadModule`. In a configuration without any `LoadModule`, the CGI and SSI modules are taken to be possibly present. Where `LoadModule` lines are used, a module absent from them is taken to be not loaded, so a CGI or SSI module statically compiled in alongside loadable modules is not detected and WEB-05 or WEB-15 could read as a pass; on the mainstream distributions the guide targets these modules are loadable.
- WEB-26 is judged "could not check" when no log file or directory was found, and when a log is written where the configuration does not say: a relative path, a path with a variable or an `access_log` or `error_log` that is not set (Nginx), a log piped to a program or a default error log that is not found (Apache), or more log files than are looked at (Tomcat, 5,000). A fail found among the files that were looked at stays a fail.
- A variable without a value holds passes back. In Apache, `${VAR}` in `User` and in the log directives is handled by the item concerned; in any other directive every pass becomes "could not check". In Tomcat, `${catalina.base}` and `${catalina.home}` are filled in; a path with any other property is treated as not read.
- A Tomcat XML file that defines entities is not read; a document type declaration that only names a DTD is accepted. Neither is a file in an encoding the parser does not support, such as EUC-KR. When `conf/server.xml` is such a file, every Tomcat item is "could not check"; when another file is, only the items that file decides are. An application that is still a packed WAR file is not read and is treated the same way.
- Database credentials, upload paths and authentication settings an application keeps in files of its own are not read.
- File permissions are judged by POSIX mode bits only. ACLs and SELinux settings are not taken into account, and on Windows the permission items are judged "could not check".
- For IIS, a site's `web.config` can override the server-wide `system.webServer` settings. The inspection reads each site's `web.config` at its physical path, and any `web.config` under the directory given. A site counts as accounted for only when its own `web.config` is read; a `web.config` found under the directory given still has its settings read (so a weakened one is caught) but cannot be tied to a site. When any site is left unaccounted for, which is the usual case on a live server (the site roots are elsewhere) and whenever the physical path does not resolve, a server-wide pass on an item a site could override (WEB-06, WEB-08, WEB-10, WEB-13, WEB-15, WEB-19) is reported as "needs review" rather than a pass. Several IIS items rest on Windows file permissions or on the accounts in IIS Manager, which are not in these files, and always need review (WEB-02, WEB-03, WEB-12, WEB-14, WEB-24). An `applicationHost.config` or `web.config` that declares a document type (DTD) is not read, so an entity-based attack has no way in. The IIS verdicts were checked against test configurations and the documented defaults of the IIS configuration reference; they were not confirmed on a running IIS server.
- WEB-25 on IIS is judged "needs review" with no version as grounds, because `applicationHost.config` and `web.config` do not record which updates are installed. On a server that runs ASP.NET applications, the security updates of .NET Framework have to be checked along with those of Windows and IIS. CVE-2026-142748, for which Microsoft released updates on 8 December 2026, shows why: it is a flaw in the ASP.NET runtime compilation of .NET Framework 3.5 and 4.x through which a request from someone who is not logged in can run code, it is fixed by a .NET Framework security update, and Microsoft, Rapid7 and Unit 42 report that it has been exploited since December 2026. According to Microsoft's guidance of 11 December 2026, restarting IIS or recycling the application pools is not sufficient after the update and the server has to be rebooted, and on a server where compromise is suspected or confirmed the ASP.NET machine keys have to be replaced, because patching alone does not remove access gained with stolen keys. Rapid7 and Unit 42 report that attackers collected machine keys from servers they had entered, and Unit 42 additionally recommends rotating the keys. webposture reads neither the installed build of .NET Framework nor the machine keys, and the Windows audit leaves its patch item (W-38) as "needs review" as well, so these are confirmed by the operator with Microsoft's advisory and recorded in the assessment worksheet.
- The configuration of a server other than Nginx, Apache HTTP Server, Tomcat and IIS is not read. LiteSpeed Web Server and OpenLiteSpeed are such servers. LiteSpeed Web Server uses Apache-style directives written in Apache configuration files and in `.htaccess`, so where an Apache configuration file is in one of the places under "Files read" on such a server, the inspection judges that file as the configuration of Apache HTTP Server. Those verdicts rest on the behaviour and the defaults of Apache HTTP Server, and whether LiteSpeed handles each directive in the same way was not confirmed. LiteSpeed's own configuration is not read, so the items for this server are recorded on the record sheet.
- JEUS and WebtoB are not inspected yet. Their configuration formats are known (JEUS keeps `domain.xml` and `jeus-web-dd.xml`; WebtoB keeps `http.m`), but TmaxSoft's directive-level reference, with the defaults a verdict would rest on, is not reliably reachable in public, and a verifiable inspection needs a real sample of each (a real `http.m` and a real `domain.xml`, with the product version) to check the verdicts against. Until then their items are recorded in the assessment worksheet.

## Unix server audit

The guide has a Unix server chapter of 67 items (U-01 to U-67) about the operating system itself, separate from the web items above: its accounts, the permissions of its files, the services it runs, its patch level and its logs. `webposture audit` reads those settings on the machine it runs on and judges the items it can. This is an early, growing feature.

- It judges the Unix server chapter (67 items, U-01 to U-67: account management, file and directory management, service management, patch management and log management). On a Linux host it judges all five categories. On Solaris, AIX and HP-UX it judges the whole chapter (U-01 to U-67) from each operating system's own files (for example the shadow file at AIX's `/etc/security/passwd`); where a service could still be enabled through a manager this file-based audit cannot read (SMF/inetadm, SRC/lssrc, rc.config.d), that item is left "needs review" rather than passed. On any other operating system every item is left "could not check".
- Like the server-side inspection, it only reads: it opens no network connection, sends no request and changes nothing. It never reads the contents of the shadow password file or any other secret. It looks at file permissions and at configuration, not at stored password hashes; U-13 judges the hash algorithm from `login.defs` and PAM, not from the hashes.
- For the account items it reads, among others, `/etc/passwd` and `/etc/group` (not the shadow file's contents), `/etc/ssh/sshd_config`, `/etc/login.defs`, `/etc/security/pwquality.conf` and `faillock.conf`, the PAM files (`/etc/pam.d/system-auth`, `password-auth`, `common-password`, `common-auth`, `su`), `/etc/securetty` and `/etc/profile`. A file that is simply absent is read the way the guide treats it; a file that exists but cannot be read, usually for want of privilege, holds a pass back to "could not check".
- For the file- and directory items it checks the owner and permission bits of the files the guide names (`/etc/passwd`, `/etc/shadow` — its bits only — `/etc/hosts`, the inetd/xinetd and syslog configuration, `/etc/services`, the start-up scripts, users' environment files and home directories, `/etc/hosts.lpd`), the `PATH` and `umask` settings, and `.rhosts`/`hosts.equiv`. Permissions are compared bitwise, so "644 or less" means no bit beyond 644. A few items need a filesystem scan (files with no owner, world-writable files, regular files under `/dev`); these are bounded, and on a very large host they report that they saw only part and ask for a manual `find`.
- For the service items it asks whether a network service is turned off and whether the services in use are configured safely. A service's state is read from configuration — an uncommented line in `/etc/inetd.conf`, an xinetd file without `disable = yes`, or a systemd `.wants` symlink — not from the live process list, so where that distinction matters the operator confirms with the service manager. It also reads the FTP, SNMP, mail (Sendmail, Postfix, Exim), DNS (BIND), cron and sudoers configuration. SNMP community strings are secret-like and are judged for strength without being copied into the result.
- For the patch and log items it reads the OS version (`/etc/os-release`) and kernel, the time-synchronisation configuration (NTP, Chrony, systemd-timesyncd), the syslog configuration, and the owner and permissions of the files under `/var/log`.
- `--root` points the audit at a copied tree of settings instead of `/`, for an offline review. A copy is judged by the operating system that its `/etc/os-release` names (Linux or Solaris), also on a computer that runs another operating system, provided that computer is a POSIX system; a copy without that file is judged by the rules of the computer it is audited on. A file that is not in the copy is judged as absent from the host, so a copy should hold every file the items read. Where a copy lacks a file every host has (`/etc/passwd`, `/etc/group`, the shadow file), a pass that rests on that file is held back to "could not check". The items on the owner of a file use the owner the copy shows, so where copying changed the owner their verdicts can differ from the host. The result of a copy carries a note that says so. The result is saved as JSON in `os-audit.json` (or the file given with `-o`); the exit code is 0 even when items fail.
- The verdict values are the same as the server-side inspection's. The items that turn on operational policy always need the operator's review rather than an automatic pass or fail, and the grounds are listed: U-07 unused accounts, U-08 admin-group membership, U-09 unused groups, U-23 SUID/SGID files, U-25 world-writable files, U-28 the IP and port restriction, U-33 hidden files, the mail and DNS version items U-45 and U-49, U-64 the patch policy, and U-66 the logging policy.

## DBMS audit

The guide has a DBMS chapter of 26 items (D-01 to D-26) about the database server: its accounts, access control, options and patch level. `webposture db-audit` connects to a database read-only and judges the items that target the connected product. This is an early, growing feature.

- It judges PostgreSQL and MySQL so far. The guide also covers Oracle, MS-SQL, Altibase, Tibero and Cubrid; those need a real server or a sample to verify, and their items are left "not applicable" until then. An item the guide does not list for the connected product is also "not applicable".
- It connects read-only and runs only `SELECT` and `SHOW` statements, so it never changes the database. It never reads a password hash, a connection string or any other secret into the result: for the hash-algorithm item (D-08) it reads only whether a stored hash uses a strong algorithm, never the hash.
- Because it works over a connection, items that rest on file permissions (D-14), the operating-system account that runs the server (D-07) or operational and version policy (D-02, D-04, D-06, D-11, D-20, D-21, D-25, D-26) are left "needs review" with the facts that were read. The default-account-password, password-policy, hash-algorithm and remote-access items are judged pass or fail.
- Most items need an account with DBA rights to read the server's catalogs. Give the password in the `WEBPOSTURE_DB_PASSWORD` environment variable or when prompted; it is never written to the result or a log. The result is saved as JSON in `db-audit.json` (or the file given with `-o`); the exit code is 0 even when items fail.
- The verdicts were checked against a running PostgreSQL 16 and MySQL 8 and by unit tests with a fake read-only client; the audit has not been run against a production database.

## Windows server audit

The guide has a Windows server chapter of 64 items (W-01 to W-64) about the Windows host: its accounts, services, patch level, logging and security settings. `webposture windows-audit` reads this host's settings and judges the items webposture builds. This is an early, growing feature.

- It runs on Windows only and judges the whole chapter (W-01 to W-64): account, service, patch, log and security management. A network service that is not installed (IIS, FTP, DNS, SNMP, Telnet) makes its items a pass.
- It reads only and changes nothing: the security policy from a `secedit` export, registry values directly, and the local accounts and group members through PowerShell. It never reads a password hash, an SNMP community string or any other secret into the result.
- Items that rest on a person's judgement, such as which accounts are necessary or who should hold a logon right, are left "needs review" with the facts that were read. Concrete policy and registry settings (the Guest account, the lockout and password policies, the anonymous-access settings) are judged pass or fail.
- The result is saved as JSON in `windows-audit.json` (or the file given with `-o`); the exit code is 0 even when items fail.
- The judging logic is covered by unit tests with a fake collector, and the audit is smoke-run against a real Windows runner in CI; it has not been run on a server in operation.

## Network-device audit

The guide has a network-device chapter of 38 items (N-01 to N-38) about a router or switch: its accounts, remote access, patch level, logs and the services it runs. `webposture net-audit <config-file>` reads a saved `show running-config` and judges the items it can. It reads only the file and connects to no device. This is an early, growing feature.

- Only Cisco IOS is judged. The guide also covers Alteon, Passport, Juniper and PIOLINK, but it gives no configuration keys for them, so they need their own parser and are left "could not check".
- A `show running-config` omits most settings left at their default. For a feature on by default (CDP, source routing, Proxy ARP, ICMP unreachable and redirect, domain lookup, PAD), the absence of its disabling line is read as a fail; for one off by default (finger, small servers, identd, directed broadcast, mask-reply), the absence is read as a pass. The per-item defaults follow the guide; running the device with `show running-config all` makes the input explicit.
- Items that turn on an organisation's policy, the network topology, whether a service is needed, or an up-to-date version are left "needs review" (N-01, N-02, N-05, N-09, N-12, N-13, N-14, N-17, N-22, N-23, N-24).
- Passwords and SNMP community strings are never copied into the result. For the community-string item (N-18) the length and character classes are judged without storing the value; the guide's list of vendor-default strings was not copied, so a known default short of the complexity rule is caught by the length and class test rather than by name.
- The verdicts were checked against crafted Cisco configurations in unit tests; the audit has not been run against a device in operation.

The guide's security-equipment chapter (S-01 to S-23, for firewalls, VPNs, IDS/IPS and the like) is not automated. The guide gives no device configuration for it: its checks are made in each product's admin screen or from operational documents, and it names no vendor's configuration keys. Those items belong in the assessment worksheet, where the assessor records the outcome and the grounds.

## Assessment worksheet

`webposture assess init` writes the items the outside check does not judge directly as a YAML file: 34 without `--result`. Each item carries the guide's criterion and what to look at, and the assessor fills in `status` and `evidence`.

```yaml
kind: webposture-assessment
schema_version: '0.1'
target: www.example.com
assessor: Kim Boan
assessed_on: '2027-01-05'
items:
- code: SI
  name: SQL injection
  importance: High
  criterion: (the gist of the guide's criterion)
  how: (what to look at)
  status: pass
  evidence: Tested the login, search and board inputs. Every query uses bind variables (code review).
```

- `status` takes one of pass, fail and not applicable (in Korean: 양호, 취약, 해당 없음). An item left empty stays unjudged in the report. `assessed_on` has to be a real date written as YYYY-MM-DD.
- `evidence` goes into the report as written. Do not put passwords, tokens or other secrets in it.
- With `--result`, the items that scan judged directly are left out of the worksheet. With `--inspection`, each item notes the result of the server-side inspection for reference; the items the inspection judged stay in the worksheet, and a record made there takes the place of the inspection's result in the report.
- An existing file is not overwritten. Give `--force` to overwrite it.

### Items covered by the assessor's record only

Of the guide's web application items, the following 15 need tests that send crafted input or are carried out with a logged-in account. All of them have importance High. Five (CI, SI, XS, SF, FD) are judged by `webposture scan --active` against a verified domain (SF stays "could not check"); when that check is run, they drop from the worksheet. The other 10 need a logged-in account and are recorded by the assessor.

| Code | Item | Confirmed by |
| --- | --- | --- |
| CI | Code injection | Active test (manipulated input); `scan --active` |
| SI | SQL injection | Active test (manipulated input); `scan --active` |
| XS | Cross-site scripting | Active test (manipulated input); `scan --active` |
| SF | Server-side request forgery (SSRF) | Active test (manipulated input); `scan --active` |
| FD | File download | Active test (manipulated input); `scan --active` |
| CF | Cross-site request forgery (CSRF) | Active test (needs an account) |
| BF | Weak password policy | Active test (needs an account) |
| IA | Insufficient authentication | Active test (needs an account) |
| IN | Insufficient authorization | Active test (needs an account) |
| PR | Weak password recovery | Active test (needs an account) |
| PV | Missing process validation | Active test (needs an account) |
| FU | Malicious file upload | Active test (needs an account) |
| IS | Insufficient session management | Active test (needs an account) |
| CC | Cookie tampering | Active test (needs an account) |
| AU | Automated attacks | Active test (needs an account) |

The worksheet gives each item a short description of how it is confirmed. For FU (malicious file upload) the description asks, besides the guide's two points (a file with an executable extension is refused, and an uploaded file does not run from the upload path), whether the extension is validated on the server against an allowlist and cannot be bypassed, whether the web server is configured not to execute scripts in the upload directory, whether uploaded files are stored outside the document path or under a name the server chooses, and whether every function that accepts uploads was checked. An incident disclosed in December 2026 is the kind of case the item is about: according to a report by Nocut News of 29 December 2026, an official of the Ministry of Education said that an attacker used a security vulnerability to upload a web shell to the site of RISS, the research information service run by KERIS, on 24 December, and that personal data of about 550,000 members was taken. The report does not say which function or what vulnerability was used, and the institution's own notice was not read for this document.

## Putting it into the report

`webposture report result.json --inspection inspection.json --assessment assessment.yaml` adds the following to "Results by KISA guide item" in the HTML report. Each option can be given alone, and both are for the HTML format only.

- A table of the items judged by the server-side inspection and the assessor. For each item: the criterion, the grounds (the result for each server with the settings it rests on, and the grounds the assessor recorded) and the result. An item the inspection could not check is shown in this table and also stays in the list of items the report does not cover.
- The verdicts over the 47 web items of the guide: the number of pass, fail, needs review, could not check and not applicable for each way of judging (outside check, active check, server-side inspection, assessor's record, no verdict).
- The name of the server the inspection ran on and when, and the assessor and the date.

Where results overlap, they are handled as follows.

- An item an outside check judges directly keeps the result of the outside check. The assessor's record for that item is not used, and the report lists the items for which it was not used.
- Where an item has both a result from the server-side inspection and a record by the assessor, the assessor's record is the result and the inspection is shown with it.
- The assessor's record is printed as recorded. webposture does not verify it, and the report says so.

## What was verified

- For Nginx and Apache, `tests/lab/test_inspect.py` passes the configurations the inspection reads through the server's own configuration check (`nginx -t`, `apache2 -t`) on Nginx 1.24.0 and Apache 2.4.58 (Ubuntu 24.04) and compares 8 of the 13 verdicts of each server: WEB-05, 06, 08, 10, 11, 12, 17 and 19 for Nginx and WEB-05, 08, 09, 10, 11, 12, 17 and 19 for Apache. It also observes on a running server the behaviour four verdicts rest on: symbolic links are followed by default (Nginx, Apache), an `alias` whose trailing slash does not match reads the parent directory (Nginx), a request body of 2 MiB is refused by default and accepted with `client_max_body_size 0` (Nginx), and SSI runs only when it is turned on (Nginx, Apache). The other verdicts, and the rules for configurations that were only partly read, are covered by unit tests on test configurations.
- The default configuration of the Ubuntu packages (`/etc/nginx`, `/etc/apache2`) was read without an error. The layout of the RHEL family (`/etc/httpd`) and of a source installation was checked with test configurations only.
- The verdicts for Tomcat are covered by unit tests on test configurations. The default configuration files of the Tomcat 10.1 source repository (`conf/server.xml`, `conf/web.xml`, `conf/tomcat-users.xml`, `conf/context.xml`) were run through the inspection by hand; that run is not part of the test suite. Nothing was confirmed on a running Tomcat.
- That the default of Apache's `LimitRequestBody` changed from 0 to 1 GiB in 2.4.54 was confirmed in Red Hat's article and in the fix itself (CVE-2022-29404); the default was not measured on a running server.
- The active checks (`scan --active`) are covered by unit tests with an in-memory transport: that inputs on a linked same-host page are found and tested, that the crawl stays on the verified host and does not follow static-file links, that requests go only to the verified host with GET and no stored body, that a database error, a reflection, a path traversal and a computed expression are judged a fail, that a reflected secret is not stored, that a 429 stop is not read as a pass, and that forms submitted by POST and Livewire components on the pages read are reported as seen and not tested, with no request sent for them. They have not yet been run against a service in operation.
- It has not yet been run on the server of a service in operation.

## References

- KISA, "Detailed guide to technical vulnerability analysis and assessment for critical information infrastructure" (2026), chapter 3 Web service and chapter 10 Web application
- Nginx documentation: [Core functionality](https://nginx.org/en/docs/ngx_core_module.html) (`user`), [ngx_http_core_module](https://nginx.org/en/docs/http/ngx_http_core_module.html) (`client_max_body_size`, `disable_symlinks`, `alias`, `root`)
- Apache HTTP Server documentation: [core](https://httpd.apache.org/docs/2.4/mod/core.html) (`Options`, `LimitRequestBody`, `AllowOverride`)
- Apache Tomcat 10.1 documentation: [The HTTP Connector](https://tomcat.apache.org/tomcat-10.1-doc/config/http.html) (`maxPostSize`), [The Resources Component](https://tomcat.apache.org/tomcat-10.1-doc/config/resources.html) (`allowLinking`)
- LiteSpeed Web Server documentation: [Configuration](https://docs.litespeedtech.com/lsws/configuration) (Apache-style directives written in Apache configuration files and in `.htaccess`)
- Red Hat, [A new default for the LimitRequestBody directive in httpd configuration](https://access.redhat.com/node/6975397)
- CVE-2026-142748 (WEB-25 on IIS): [guidance on the Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) (11 December 2026, updated 17 December), [analysis by Rapid7](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/) (9 December 2026, updated 22 December), [analysis by Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) (11 December 2026, updated 17 December). The entry for the CVE in Microsoft's Security Update Guide was not read
- RISS incident (FU): [report by Nocut News](https://m.nocutnews.co.kr/news/amp/6628515) (in Korean, 29 December 2026). Confirmed from press reports only
