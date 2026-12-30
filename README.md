# Email DNS Check: SPF, DKIM, DMARC

[![Tests](https://github.com/mailvetted/email-dns-check/actions/workflows/test.yml/badge.svg)](https://github.com/mailvetted/email-dns-check/actions/workflows/test.yml)

A GitHub Action that checks the email DNS records of your domains every day and tells you, before your
customers do, when something breaks: a new tool pushed SPF over its 10-lookup limit, someone deleted the DMARC
record, a DKIM key disappeared, or your domain landed on a blocklist.

- **No account, no API key.** It only reads public DNS. Nothing about your domains is sent anywhere.
- **Opens one issue when something breaks**, updates it when the problems change, closes it when they're fixed.
- **Real SPF evaluation:** follows every include and redirect like a mail server does and counts the DNS lookups
  (limit 10) and void lookups (limit 2). It also names the services it finds (Google Workspace, Microsoft 365,
  SendGrid, Mailchimp and others: 65 services in total).
- **Clear fixes:** every problem links to a step-by-step guide.

## Quick start

`.github/workflows/email-dns.yml`:

```yaml
name: Email DNS
on:
  schedule:
    - cron: "17 6 * * *"   # every day
  workflow_dispatch:

permissions:
  issues: write             # only needed for create-issue

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: mailvetted/email-dns-check@v1
        with:
          domains: example.com, example.org
          create-issue: true
```

That's all. The run page shows a table per domain:

| | Check | Result |
|---|---|---|
| ✅ | SPF | SPF is valid (7/10 lookups) |
| ⚠️ | DMARC | **DMARC policy is p=none.** Monitoring only: spoofed mail is still delivered. |
| ⚠️ | DKIM | **1024-bit DKIM key: "selector1".** 2048 bits is the current recommendation. |
| ✅ | Blocklists | Not listed on SURBL, Barracuda, SpamCop, UCEPROTECT L1 (domain + 2 sending IPs) |

## What it checks

| Check | Error | Warning |
|---|---|---|
| **SPF** | missing, more than one record, `+all`, over 10 DNS lookups, include without SPF, invalid syntax | `?all` or no `all`, 9-10 lookups, `ptr`, very long record |
| **DMARC** | missing, more than one record, no valid `p=` | `p=none`, `pct` under 100, no `rua` report address |
| **DKIM** | key under 1024 bits; no key on the selectors you listed | 1024-bit key, test mode (`t=y`), no key on common selectors |
| **MX** | | no MX record |
| **Blocklists** | domain on Spamhaus DBL or SURBL; a sending IP on Spamhaus ZEN, Barracuda, SpamCop or UCEPROTECT L1 | |
| **Extras** (notices) | | MTA-STS, TLS-RPT |

It also understands the common edge cases: subdomains that inherit the parent's DMARC policy, domains that
send no mail (`v=spf1 -all` and a null MX), wildcard DKIM records, and blocklists that refuse to answer
(reported as "not checked", never as clean).

## Inputs

| Input | Default | |
|---|---|---|
| `domains` | (required) | Comma, space or newline separated. Up to 50. |
| `dkim-selectors` | | Your selectors, e.g. `google, selector1`. Empty = try the selectors of common email services. |
| `fail-on` | `error` | Fail the job on `error`, `warning` or `never`. |
| `create-issue` | `false` | Open/update/close a tracking issue. Needs `permissions: issues: write`. |
| `issue-on` | same as `fail-on` | What opens the issue: `error` or `warning`. |
| `blocklists` | `true` | Check the domain and the sending IPs found in SPF on blocklists. |
| `dns-server` | | A DNS server IP to use instead of the runner's. |

## Outputs

`errors`, `warnings`, `issue` (number of the tracking issue) and `report` (path to a JSON file with every
finding and the raw records), for example to post to Slack:

```yaml
      - uses: mailvetted/email-dns-check@v1
        id: dns
        with:
          domains: example.com
          fail-on: never
      - if: steps.dns.outputs.errors != '0'
        run: echo "Email DNS has ${{ steps.dns.outputs.errors }} errors"
```

## About blocklists

Each blocklist is first asked for its own test entry. If it doesn't answer (some lists refuse queries from large
public DNS resolvers), the action reports it as "not checked" instead of a false "clean". On GitHub-hosted
runners all six lists answered in our tests; if one doesn't on your runner, set `dns-server` to a resolver of
your own.

## Checking the inbox side too

This action looks at DNS. To see what really happens to your mail (inbox or spam at Gmail and Outlook), whether
the addresses on your list exist, or who sends mail as your domain (DMARC reports), see
[Mailvetted](https://mailvetted.com/?utm_source=github-action&utm_medium=integration). The free
[domain grader](https://mailvetted.com/tools/email-domain-grader?utm_source=github-action&utm_medium=integration)
gives the same checks as a shareable report.

Service names and DKIM selectors come from Mailvetted's [open data](https://github.com/mailvetted/email-service-dns-records)
(CC BY 4.0), refreshed weekly.

## License

MIT
