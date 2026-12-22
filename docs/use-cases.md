English | [한국어](use-cases.ko.md)

# Use cases

This document describes what to do with the result of a scan, in three settings: preparing evidence for an ISMS-P audit, checking a host in a delivery pipeline, and tracking the migration to post-quantum cryptography. Every scan in this document starts from a domain whose ownership is verified (see [How ownership verification works](https://github.com/kbj804/webposture#how-ownership-verification-works)).

## The basic loop

The three settings share one loop.

1. Scan the host. The command prints a one-line summary and writes the report.
2. Read "Fix first" in the report. It lists the three failed checks with the highest severity and the action for each.
3. Apply the configuration example from the "Fixes" section for your web server, CDN or load balancer.
4. Scan again. The verdict of a fixed check changes to "Pass", and the two reports show the state before and after the change. With `--format html --baseline`, one report compares the two scans check by check ([docs/html-report.md](https://github.com/kbj804/webposture/blob/main/docs/html-report.md)).

```bash
webposture scan www.example.com -o before.md
# apply the fixes listed in before.md
webposture scan www.example.com -o after.md
```

`webposture explain <check ID>` prints the criterion and the fix for one check without running a scan.

## Evidence for an ISMS-P audit

### When to use it

An organization that prepares for an ISMS-P certification audit or a follow-up audit collects evidence that the encryption settings of its public web servers are checked and that the findings are followed up. The same applies to the vulnerability assessment of critical information infrastructure that KISA's detailed guide describes.

### What to run

Keep one HTML report and one JSON file for each host and date. The HTML report is the document for people to read, print and sign off, and the JSON file keeps the observed values and is what a later scan is compared with. After remediation, scan again with `--baseline` to get a report that shows which findings were fixed. The Markdown report holds the same verdicts when a plain-text file is preferred.

```bash
mkdir -p evidence
webposture scan www.example.com --lang ko --format json -o "evidence/$(date +%F)-www.example.com.json"
webposture report "evidence/$(date +%F)-www.example.com.json" -o "evidence/$(date +%F)-www.example.com.html"

# after remediation, on a later day: compare with the earlier result
webposture scan www.example.com --lang ko --format html \
  --baseline evidence/2027-01-04-www.example.com.json -o "evidence/$(date +%F)-www.example.com-follow-up.html"
```

### How to use the result

| Part of the report | Use as evidence |
| --- | --- |
| Scan overview | The date, target and method of the check, the tool and criteria versions, and cells for who performed and who reviewed it |
| Results by KISA guide item and by ISMS-P control | The checks that bear on each guide item or control (2.7.1, 2.7.2 and 2.10.3), their verdicts, and what remains to be confirmed by a person |
| Detailed results by check | The verdict, the criterion and the observed values for each check, and the fix with the configuration to apply |
| Remediation plan and follow-up | A row for each failed check with cells for priority, owner, due date, outcome and remarks |
| Comparison with the earlier scan (`--baseline`) | Proof that a finding was closed: the check is marked "Fixed", with the verdict of each scan |
| Appendix, "Requests sent" | What was tested and when. The requests can be matched against the server's access log by the User-Agent |

### Limits

- The report is self-assessment material. It does not replace the audit or the auditor's judgment. KISA's guide itself says that the person carrying out an assessment makes the final call on each item.
- The automated result of a KISA guide item covers only what a remote check can see. The report lists the guide items it does not cover, so that they are checked by other means.
- The mapping between checks and KISA or ISMS-P items is webposture's reading. Check the criteria in the original documents before citing an item number in a submission.
- Only the first page of a host is checked. Pages behind a login, administrative interfaces and internal systems are outside the scope, and so are the organizational controls that the criteria also ask for.

## A check in a delivery pipeline

### When to use it

A change to a web server, CDN or load balancer configuration can remove a security header or re-enable an old protocol version without anyone noticing. A scan in the pipeline, after a deployment to a staging host and before promotion to production, or on a schedule against production, stops such a change or reports it within a day.

webposture connects only to public addresses, so the host has to be reachable from the runner over the internet. A staging host on a private network cannot be scanned.

### What to run

Two conditions end the job with a non-zero exit code. `--fail-under B` returns exit code 1 when post-quantum readiness is below grade B. The `jq` line fails when any check of high severity has failed, using the language-neutral codes in the JSON output.

```bash
webposture scan staging.example.com --format json -o report.json --fail-under B
jq -e '[.findings[] | select(.status == "fail" and .severity == "high")] | length == 0' report.json
```

The runner needs the verification record that `webposture verify check` wrote on your machine (`~/.webposture/domains.json`). Store the content of that file as a secret and restore it before the scan. The scan checks the DNS TXT record again on every run, so removing the record stops the pipeline scans as well.

A GitHub Actions workflow with these steps:

```yaml
name: Web posture
on:
  workflow_dispatch:
  schedule:
    - cron: "0 0 * * 1"

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: astral-sh/setup-uv@v5
      - name: Restore the verification record
        env:
          WEBPOSTURE_DOMAINS: ${{ secrets.WEBPOSTURE_DOMAINS }}
        run: |
          mkdir -p "$RUNNER_TEMP/webposture"
          printf '%s' "$WEBPOSTURE_DOMAINS" > "$RUNNER_TEMP/webposture/domains.json"
          echo "WEBPOSTURE_HOME=$RUNNER_TEMP/webposture" >> "$GITHUB_ENV"
      - name: Scan
        run: uvx webposture scan staging.example.com --format json -o report.json --fail-under B
      - name: Fail on high-severity findings
        run: jq -e '[.findings[] | select(.status == "fail" and .severity == "high")] | length == 0' report.json
```

### How to use the result

| Exit code | Meaning in the pipeline |
| --- | --- |
| 0 | The scan finished and met the threshold |
| 1 | The scan finished, and readiness is below the `--fail-under` grade (or the `jq` condition failed) |
| 2 | The domain is not verified on the runner. Nothing was scanned. Check the secret and the TXT record |
| 3 | The scan could not run, for example because of a network error. Treat it as "unknown", not as "passed" |

### Limits

- The job log contains the one-line summary with the host name and the number of failed checks. In a public repository the log is public. Run the workflow in a private repository if the findings of the host must not be published.
- The secret holds the verification token. Anyone who has it can scan the domain while the TXT record exists, and nothing else.
- The runner must be able to connect directly to the host and to the two DNS over HTTPS resolvers. A runner that reaches the internet only through a proxy cannot scan.
- The workflow above was not run as written. Its parts were checked separately: one real domain was verified and scanned on a GitHub-hosted runner, reading the record from `WEBPOSTURE_HOME` and the exit codes are covered by the unit tests, and the `jq` expressions were run against the JSON form of the sample report.

## Tracking the migration to post-quantum cryptography

### When to use it

Korea's national master plan sets 2035 as the target for moving to post-quantum cryptography, and NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030. An organization that has to report where each of its services stands needs the same measurement repeated over time, not a single result.

### What to run

Scan every verified host on a schedule and keep the JSON files. One `jq` command turns them into a table with one row per scan.

```bash
mkdir -p pqc
for host in www.example.com api.example.com; do
  webposture scan "$host" --format json -o "pqc/$(date +%F)-$host.json"
done
jq -r '[.scanned_at[:10], .host, .pqc_score, .pqc_grade, .tls_preferred_group] | @csv' pqc/*.json
```

```text
"2027-01-04","www.example.com",40,"D",
"2027-04-05","www.example.com",90,"A","X25519MLKEM768"
```

### How to use the result

| Field in the JSON output | What it tells you |
| --- | --- |
| `pqc_score`, `pqc_grade` | Readiness from 0 to 100 and the grade, for a trend over time and a comparison between hosts |
| `pqc_breakdown` | Points earned per item, which shows what to change next. Hybrid key exchange alone carries 40 points |
| `tls_groups` | Each key exchange group and whether the server accepts it, including ML-KEM on its own and the obsolete Kyber draft groups |
| `tls_preferred_group` | The group the server selects when hybrid and classical groups are offered together |
| `certificate_signature` | The signature algorithm of the certificate. It is listed for reference and is not scored |

The "Migration timeline" section of the Markdown report lists the Korean and international schedules with their sources, for the background part of a status report.

### Limits

- The score is webposture's own measure. No standard defines it, and it is not an official certification.
- When the host is behind a CDN, the score describes the CDN's edge, not the origin server. The report says so when it recognizes a CDN.
- The score covers TLS on the one address of the host that was contacted. Mail, VPN, internal services and data at rest are outside the scope.
- The two output lines above are an illustration of the format, not the result of scanning a real site.
