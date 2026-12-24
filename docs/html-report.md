English | [한국어](html-report.ko.md)

# HTML report

`webposture scan --format html` writes the result of a scan as one HTML file laid out as a check result document: what was checked, when, how and against which criteria, the verdicts with the values they rest on, the results arranged by KISA guide item and by ISMS-P control, a remediation plan to fill in, and, when an earlier result is given, a comparison that shows what was fixed since. The file is meant to be read in a browser, printed on A4 or saved as a PDF, and kept as a record.

Samples generated from mock responses used in tests are in [sample-report.html](https://github.com/kbj804/webposture/blob/main/docs/sample-report.html) (English) and [sample-report.ko.html](https://github.com/kbj804/webposture/blob/main/docs/sample-report.ko.html) (Korean). They are not the result of scanning a real site. GitHub shows the source of an HTML file, so download a sample and open it in a browser.

## How to produce it

```bash
# scan and write report.html
webposture scan www.example.com --format html

# keep the JSON result of each scan as well; it is what a later scan is compared with
webposture scan www.example.com --format json -o 2027-01-04.json

# after remediation: scan again and compare with the earlier result
webposture scan www.example.com --format html --baseline 2027-01-04.json -o follow-up.html

# write the report again from a saved JSON result, without scanning
webposture report 2027-01-18.json --baseline 2027-01-04.json -o follow-up.html

# put the server-side inspection and the assessment worksheet into the results by KISA guide item
webposture report 2027-01-18.json --inspection inspection.json --assessment assessment.yaml
```

`webposture report` reads a result that `scan --format json` saved and writes it as HTML (the default) or Markdown (`--format md`). It sends nothing over the network, so it needs no ownership verification. The report is written in the language of the scan that produced the result, whatever `--lang` says, because the sentences of a result are stored in that language. Results saved by versions before 0.2.0 can be read too.

## What the report holds

| Section | Contents |
| --- | --- |
| 1. Scan overview | Target, time of the scan, ownership verification, tool version and criteria version, method (number of requests, no response bodies read), reference documents, and two cells for the person who performed the check and the person who reviewed it |
| 2. Summary | Number of checks by verdict, the readiness score, notes to read before the verdicts, and the failed checks by severity |
| 3. Comparison with the earlier scan | Only with `--baseline`: for each check the earlier verdict, this verdict and the change (fixed, still failing, newly failing) |
| 4. Results by KISA guide item | For each guide item the scan bears on: the guide's importance, the gist of its criterion with the page, the checks that judge it directly, the related checks, the automated result, and what remains to be confirmed by a person; an item no check judges directly also says how to confirm the item itself. Then the guide items the scan does not cover, each with the gist of its criterion, the way it is confirmed (a check from outside, an active test, or a look inside the server) and what to look at. With `--inspection` or `--assessment`: a table of the items judged by the server-side inspection and the assessor (criterion, grounds, result) and the verdicts over the 47 web items of the guide |
| 5. Results by ISMS-P control | The checks grouped by control number, with the count of each verdict |
| 6. Detailed results by check | For each check the criterion, the result, the observed values under the names the JSON uses, the standards it maps to and, for a failed check, the fix with configuration examples |
| 7. Remediation plan and follow-up | One row per failed check with empty cells for priority, owner, due date, outcome and remarks |
| 8. Post-quantum readiness | The score and its breakdown, the key exchange groups and the migration timeline |
| 9. Appendix | Every request that was sent, the checks that were not run, the method with its limits, and the reference documents |

## How the layout follows the KISA guide and the ISMS-P criteria

The layout was decided after reading how results are judged and followed up in the two schemes the report maps to. The table says what was read, where, and what the report does with it.

| What was read | Where | What the report does |
| --- | --- | --- |
| The guide's criteria are recommendations. The person carrying out the assessment makes the final call between good and vulnerable in view of the policies and operating conditions in place, and an item that the criteria call vulnerable may be judged good when compensating measures and grounds exist | KISA, 2026 detailed guide to technical vulnerability analysis and assessment for critical information infrastructure, page 2 (original PDF) | Verdicts are called preliminary in the overview, with this caveat. The plan table has a remarks column for the reason and the compensating measures when an item is not fixed |
| Each guide item gives a code, an importance (high, medium, low), what is checked, the criterion for good and vulnerable, the remediation and a worked example | The same guide, item pages (original PDF) | Section 4 shows the item's code, importance, page and the gist of its criterion beside the checks, and keeps checks that test the criterion itself apart from checks that only reduce the same risk |
| Besides the 21 web application items (chapter 10), the guide has a web service chapter (chapter 3, WEB-01 to WEB-26) for web server settings. Three of its items can be observed from outside with requests for the first page: WEB-16 (server information in response headers), WEB-20 (SSL/TLS enabled) and WEB-21 (HTTP redirection). When the exposure checks are run, WEB-04 (directory listing) and WEB-07 (unnecessary files) can be checked within a fixed list of paths, WEB-22 (error page management) on the page for one address that does not exist, and WEB-18 (WebDAV) as far as an answer to OPTIONS shows it. Of the 47 items of the two chapters, 13 can be judged from outside in this way; 19 need a look inside the server and 15 an active test | The same guide, item tables on pages 272 to 273 and 678 (original PDF) | The checks are mapped to these items as well (see the next table). Section 4 lists the web items no check bears on (39 in a default scan, 30 when the exposure checks are run with it), so that silence is not read as a pass, and gives for each the way it is confirmed and what to look at, so that the list can be handed to whoever checks the server or carries out the tests |
| A record of a vulnerability check holds the date, target, method, results, findings and remediation. Remediation is confirmed by a follow-up check, an item that cannot be fixed needs its reason and compensating measures reported to the person responsible, and earlier results are compared to see whether a vulnerability has come back | ISMS-P control 2.11.2, as summarised from KISA's certification criteria handbook (November 2023) by a secondary source. The handbook's own wording for this control was not compared | Section 1 holds the date, target and method, with cells for who performed and who reviewed the check. Section 7 is the remediation plan. `--baseline` adds the comparison with the earlier scan |
| Operators of critical information infrastructure assess vulnerabilities every year, plan the remediation, and the plans (short, mid and long term) are reviewed in a compliance check | KISA's page on protecting private-sector critical information infrastructure, and a ministry guideline for infrastructure operators | The plan table has a priority cell (immediate, short, mid or long term) and a due date for each failed check |

Not confirmed: the text of the notice that sets the standards for vulnerability analysis and assessment (Ministry of Science and ICT notice 2025-62) was not read, no official form for a result report was found, and the formula for a security level score was seen only in a 2014 paper, so the report gives no such score. How assessors and auditors work on site is not published, so the layout rests on the documents above.

The mapping to the web service chapter, to the settings the guide lists among its remediation steps, and of the exposure checks:

| Check | Guide item | Kind |
| --- | --- | --- |
| TLS-01 HTTPS redirect | WEB-21 HTTP redirection | Direct: the item's criterion is the redirect itself |
| HDR-05 Server banner | WEB-16 Restrict server information in response headers | Direct |
| TLS-09 TLS enabled | WEB-20 Enable SSL/TLS, SN Plaintext data transmission | Direct for WEB-20: the item's criterion is whether SSL/TLS is enabled. Related for SN |
| TLS-02 to TLS-05 | WEB-20 Enable SSL/TLS | Related: these test the quality of the enabled TLS, not whether it is enabled |
| CKY-02 Cookie HttpOnly | XS Cross-site scripting | Related: the guide lists the cookie attributes among the remediation steps |
| CKY-03 Cookie SameSite | CF Cross-site request forgery | Related: the guide lists SameSite among the remediation steps |
| EXP-01 Directory listing | WEB-04 Prevent directory listing, DI Directory indexing | Direct: only when the exposure checks are run, and within six fixed directory paths |
| EXP-03 Default and status pages | WEB-07 Remove unnecessary files from the web service path, IL Information leakage | Direct: only when the exposure checks are run. Includes the Apache manual and the Tomcat docs, which the guide gives as cases |
| EXP-02 Repository and environment files | IL Information leakage, WEB-13 Restrict exposure of configuration files | Direct for IL, related for WEB-13: the criterion of WEB-13 is file permissions inside the server, and this check only sees whether an environment file opens from outside |
| EXP-04 Administrator pages | AE Administrator page exposure | Direct: only when the exposure checks are run, and within eight fixed administrator paths. Whether a second authentication factor applies cannot be checked |
| EXP-05 Default error page | WEB-22 Error page management | Direct: only when the exposure checks are run, and for the page of one address that does not exist. The pages for other error codes are not checked |
| EXP-06 Information in error pages | WEB-22 Error page management, EP Insufficient error pages | Direct, within the same page. The guide's method for EP provokes errors, server errors included, which this check does not do |
| EXP-07 WebDAV enabled | WEB-18 Disable WebDAV, WM Abuse of unnecessary methods | Direct for WEB-18, as far as an answer to OPTIONS shows WebDAV; a pass does not show that it is off. Related for WM |
| EXP-08 Unneeded HTTP methods | WM Abuse of unnecessary methods | Direct for TRACE only. PUT and DELETE are not sent, so the guide's own method (trying to create and delete a file) remains for vulnerability testing |
| DNS-01 to DNS-03 | None | The guide has no item on CAA or DNSSEC. Its DNS items (U-49, U-50, U-51, W-25, W-32) are in the server chapters and look at settings inside a DNS server |
| DNS-04 DNS zone transfer restriction | U-50, W-25 DNS zone transfer settings | Direct: only when the zone transfer check is run. The guide looks at the settings inside the server, and this check at whether a request from outside is refused. The two items are outside the web chapters (chapter 1 Unix server, chapter 2 Windows server), so they are not counted among the items not covered |

The criteria in the report are gists written by webposture, not the guide's wording. Check the original before citing them in a submission.

## Follow-up check with a baseline

A follow-up check answers one question: was each finding fixed? Keep the JSON result of the first scan, fix the findings, scan again with `--baseline`, and section 3 answers it check by check.

| Change | Meaning |
| --- | --- |
| Fixed | Failing in the earlier scan, passing in this one |
| Still failing | Failing in both |
| Newly failing | Not failing in the earlier scan, failing in this one. This includes a fixed item that has become vulnerable again |
| Still passing | Passing in both |
| Not in the earlier scan | A check the earlier version did not have |

The two results must be scans of the same host, and the baseline must be the earlier one. A baseline that cannot be used stops the command before any request is sent. When the two scans were made with different tool versions or criteria, the report says so, because a verdict can then change without the configuration changing.

## Printing and filling in

- The yellow cells (performed by, reviewed by, and the cells of the plan table) can be typed into in the browser. What is typed is not saved in the file. Print the page or save it as a PDF afterwards.
- The page is set for A4. Colours of verdicts are printed, and every verdict is also written as text.
- Section 6 is long, one block per check. Print only the pages needed when the full evidence is kept as a file.

## Safety of the file

- The file contains no script and loads nothing: no font, image or style sheet from another host. Its Content-Security-Policy allows only the one style sheet inside it, by hash.
- Header values, cookie names and other text from the scanned server are escaped before they are written. Control characters and characters that reorder or hide text are shown as `\uXXXX`.
- The report contains the host name, the addresses contacted and the observed configuration. Treat it as you would any record of a vulnerability check.

## Limits

- The report is self-assessment material. It does not replace an assessment or an audit, or the judgment of the person who carries one out.
- The automated result of a guide item covers only what a remote check can see. What remains is written under each item in section 4.
- The HTML was checked by tests for structure and escaping and by rendering it to PDF pages. It has not been checked by hand in each browser.
- The result of the server-side inspection reports the configuration of the server the command ran on; whether that server serves the domain of the report is not checked. The verdicts and grounds of the assessment worksheet are printed as the assessor recorded them and are not verified by webposture. The report states both above the table. The criterion for each item and the limits are in [Covering the KISA guide](kisa-guide.md).
- The MCP server returns Markdown or JSON, not HTML. Save the JSON and run `webposture report` to get the HTML report.
