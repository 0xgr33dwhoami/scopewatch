# ScopeWatch

ScopeWatch is an authorized attack-surface mapper that turns basic recon into a clean local dashboard.

It discovers subdomains, resolves IP addresses, checks selected TCP ports, probes live web services, and generates:

- An interactive HTML report
- A JSON dataset
- A CSV list of web services

Use ScopeWatch only on domains and hosts you own or have explicit permission to test.

## Quick Start

```powershell
python .\scopewatch.py example.com
```

Open the generated report:

```text
reports/example.com/index.html
```

## Examples

Scan a smaller custom scope:

```powershell
python .\scopewatch.py example.com --subdomains www,api,dev --ports 80,443,8080
```

Use a wordlist:

```powershell
python .\scopewatch.py example.com --wordlist .\subdomains.txt --ports 80,443,8080,8443
```

JSON-only mode:

```powershell
python .\scopewatch.py example.com --json-only
```

## What The Dashboard Shows

- Resolved hosts
- Open ports
- Live HTTP/HTTPS services
- Page titles
- Server and technology headers
- Admin/login-like surfaces
- Risk-style findings

## Safety Defaults

- Small default subdomain list
- Small default port list
- Refuses more than 1000 ports unless `--allow-large-scan` is set
- Worker limit capped at 100
- Optional `--delay` to slow down port checks

## Options

```text
domain                  Domain to map, such as example.com
--wordlist FILE         Subdomain wordlist, one label per line
--subdomains LIST       Comma-separated subdomain labels
--ports LIST            Ports/ranges to scan, such as 80,443,8000-8010
--no-root               Do not include the root domain
--timeout SECONDS       Socket timeout in seconds
--workers COUNT         Concurrent workers, max 100
--delay SECONDS         Delay before each port check
--allow-large-scan      Allow scanning more than 1000 ports
--out DIR               Output directory, default reports
--json-only             Skip HTML/CSV and print JSON
```

## Portfolio Screenshot Idea

Run ScopeWatch against a domain you own, open the generated `index.html`, then add a screenshot to your GitHub README. The dashboard is the "wow" part: it looks like a small security platform instead of just another terminal script.
