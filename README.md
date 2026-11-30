# sec-header-audit

**Built by [@Cyber39glt](https://github.com/cyber39glt)**. [Follow for updates](#author-and-follow).

Check how well a website protects its visitors, right from your terminal.

When your browser loads a website, the server sends hidden settings called
**security headers**. They tell the browser how to keep you safe.
`sec-header-audit` reads those settings, gives each site a grade from **A+** to
**F**, and shows you what to fix.

- Check one website, or a whole list at once
- Easy-to-read, color-coded table
- Save results as JSON or CSV
- Can stop your CI/CD pipeline if a site's grade is too low

You need **Python 3.9 or newer** and **Git**.

## Install in 3 steps

Pick your system, then copy and paste the commands.

### Windows (PowerShell)

**1. Clone** (download the code)

```powershell
git clone https://github.com/cyber39glt/sec-header-audit.git
cd sec-header-audit
```

**2. Install**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
```

**3. Run**

```powershell
sec-header-audit -u example.com
```

> If PowerShell says that running scripts is disabled, run
> `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`
> and try again. This only changes the current window.

### Mac (Terminal)

**1. Clone**

```bash
git clone https://github.com/cyber39glt/sec-header-audit.git
cd sec-header-audit
```

**2. Install**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

**3. Run**

```bash
sec-header-audit -u example.com
```

### Linux (Terminal)

**1. Clone**

```bash
git clone https://github.com/cyber39glt/sec-header-audit.git
cd sec-header-audit
```

**2. Install**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

**3. Run**

```bash
sec-header-audit -u example.com
```

> On Ubuntu or Debian, if creating `.venv` fails, first run
> `sudo apt install python3-venv`.

**Coming back later?** The commands live inside the `.venv` folder. Open the
project folder and turn it on again: `.venv\Scripts\Activate.ps1` on Windows,
or `source .venv/bin/activate` on Mac and Linux.

## How to use it

**Check one website.** You can leave out `https://`. It is added for you.

```bash
sec-header-audit -u example.com
```

**Check many websites.** Make a text file, for example `domains.txt`, with one
website per line. Empty lines, repeated lines, and lines starting with `#` are
skipped.

```text
# My websites
example.com
https://example.org
example.net:8443
```

```bash
sec-header-audit -f domains.txt
```

**Save the results.**

```bash
sec-header-audit -f domains.txt --json report.json --csv report.csv
```

**Fail if any site is below grade B.**

```bash
sec-header-audit -f domains.txt --fail-under B
```

**Scan slow sites, or many sites at once.**

```bash
sec-header-audit -f domains.txt --timeout 10 --threads 20
```

### All options

| Option | What it does | Default |
|---|---|---|
| `-u`, `--url` | Check one website | |
| `-f`, `--file` | Check every website in a text file | |
| `--timeout SECONDS` | How long to wait for a server to respond | `5` |
| `--threads N` | How many sites to check at once (1 to 100) | `10` |
| `--json FILE` | Save results as JSON | |
| `--csv FILE` | Save results as CSV (opens in Excel or Google Sheets) | |
| `--fail-under GRADE` | Exit with code 1 if any site is below this grade | |
| `--silent` | Hide the startup banner and progress spinner | |
| `--version` | Show the version | |
| `-h`, `--help` | Show help | |

You must use either `-u` or `-f`, but not both.

## Startup banner

Every run starts with this banner:

```text
                         __                   __                                ___ __
   ________  _____      / /_  ___  ____ _____/ /__  _____      ____ ___  ______/ (_) /_
  / ___/ _ \/ ___/_____/ __ \/ _ \/ __ `/ __  / _ \/ ___/_____/ __ `/ / / / __  / / __/
 (__  )  __/ /__/_____/ / / /  __/ /_/ / /_/ /  __/ /  /_____/ /_/ / /_/ / /_/ / / /_
/____/\___/\___/     /_/ /_/\___/\__,_/\__,_/\___/_/         \__,_/\__,_/\__,_/_/\__/  v1.0.0

                                 Built by @Cyber39glt
```

In a color terminal, the version is magenta and the credit line is cyan and
purple. In windows narrower than 93 characters, the name is split over two
rows so it still fits. Very narrow windows show it as plain text.

To hide the banner and the progress spinner, add `--silent`:

```bash
sec-header-audit -u example.com --silent
```

Results, errors, and pass/fail messages still show. The banner is sent to the
error stream (stderr), so it does not get mixed into output you save with `>`.

## Sample output

This example uses made-up websites, with the banner left out. In your terminal,
the table is in color.

```text
                                       Security Header Audit
┌────────────────────┬───────┬───────────────────────────┬─────────────────────────────────────────┐
│ Domain             │ Grade │ Present Headers           │ Missing/Weak Headers                    │
├────────────────────┼───────┼───────────────────────────┼─────────────────────────────────────────┤
│ secure.example.com │  A+   │ Strict-Transport-Security │ Nothing to fix                          │
│                    │       │ Content-Security-Policy   │                                         │
│                    │       │ X-Frame-Options           │                                         │
│                    │       │ X-Content-Type-Options    │                                         │
│                    │       │ Referrer-Policy           │                                         │
│                    │       │ Permissions-Policy        │                                         │
├────────────────────┼───────┼───────────────────────────┼─────────────────────────────────────────┤
│ shop.example.com   │   D   │ Strict-Transport-Security │ Weak     Strict-Transport-Security:     │
│                    │       │ Content-Security-Policy   │ max-age is under 180 days               │
│                    │       │ X-Frame-Options           │ Weak     Content-Security-Policy:       │
│                    │       │ X-Content-Type-Options    │ allows 'unsafe-inline' scripts          │
│                    │       │ Referrer-Policy           │ Missing  Permissions-Policy             │
│                    │       │                           │ Leaks    Server: nginx/1.18.0           │
├────────────────────┼───────┼───────────────────────────┼─────────────────────────────────────────┤
│ old.example.com    │  ERR  │ -                         │ SSL error: certificate could not be     │
│                    │       │                           │ verified                                │
└────────────────────┴───────┴───────────────────────────┴─────────────────────────────────────────┘
```

**How to read it:**

- **Present Headers:** headers the site has. Some may still be weak, so check
  the last column. `(via CSP)` means the Content-Security-Policy does that job.
- **Missing:** the protection is not there.
- **Weak:** the header is there, but its settings do not protect well.
- **Leaks:** the server is telling strangers what software it uses.
- **ERR:** the site could not be checked. The reason is shown.

Under a website's name you may also see `-> other-site.com` (the site sent us
somewhere else, and **that** page was graded), `plain HTTP` (no encryption), or
`HTTP 404` (an error page was graded, so check the address).

## What each header protects you from

| Header | In everyday terms | A good setting |
|---|---|---|
| **Strict-Transport-Security** (HSTS) | Tells the browser to always use the locked, encrypted connection. This helps stop someone on public Wi-Fi from pushing you onto an unsafe one. | `max-age=31536000; includeSubDomains` |
| **Content-Security-Policy** (CSP) | A guest list for code. It says where scripts may come from, so code sneaked in by an attacker is much less likely to run. | `default-src 'self'` |
| **X-Frame-Options** | Stops other websites from hiding your page inside theirs to trick people into clicking things (called "clickjacking"). | `DENY` or `SAMEORIGIN` |
| **X-Content-Type-Options** | Tells the browser not to guess what a file is. This stops a harmless-looking file from being run as code. | `nosniff` |
| **Referrer-Policy** | Controls how much of your page address other sites see when someone clicks a link. Addresses can contain private details. | `strict-origin-when-cross-origin` |
| **Permissions-Policy** | Controls which features, such as camera, microphone, and location, the page and anything inside it may use. | `camera=(), microphone=(), geolocation=()` |

> Test new settings before you use them on a live site. A strict CSP or HSTS
> setting can break pages. For example, `includeSubDomains` also forces HTTPS on
> every subdomain.

**Headers that give away too much:**

| Header | Why it matters |
|---|---|
| **Server** | Can show your web server software and version, such as `nginx/1.18.0`. Attackers can look up known flaws in that version. |
| **X-Powered-By** | Shows the tools behind your site, such as `Express` or `PHP`. It is safe to remove. |

## How grades work

Each header is worth some points. A site with everything set well gets 100.

| Header | Points |
|---|---|
| Content-Security-Policy | 30 |
| Strict-Transport-Security | 25 |
| X-Frame-Options | 15 |
| X-Content-Type-Options | 10 |
| Referrer-Policy | 10 |
| Permissions-Policy | 10 |

- A **weak** header usually earns half its points. It earns **zero** if the
  browser would ignore it or if it gives no protection.
- You lose **5 points** for `X-Powered-By`.
- You lose **5 points** if `Server` shows a version number. A name without a
  version, such as `cloudflare`, is listed but costs nothing.

| Grade | A+ | A | B | C | D | F |
|---|---|---|---|---|---|---|
| Score | 100 | 90–99 | 75–89 | 60–74 | 40–59 | 0–39 |

A site that ends up on **plain HTTP** (no encryption) can never score higher
than **D**.

<details>
<summary>What counts as "weak"? (details)</summary>

- **HSTS:** `max-age` is under 180 days (zero points if it is `0`, missing, or
  not a number).
- **CSP:** scripts are not limited, or the policy allows `'unsafe-inline'`,
  `'unsafe-eval'`, or very broad sources (`*`, `http:`, `https:`, `data:`).
  The tool understands that nonces, hashes, and `'strict-dynamic'` make some
  of these harmless. A "report-only" policy does not count.
- **X-Frame-Options:** anything other than `DENY` or `SAMEORIGIN`. A CSP
  `frame-ancestors` rule that limits framing also earns full points.
- **X-Content-Type-Options:** anything other than `nosniff`.
- **Referrer-Policy:** a setting that shares more than needed, such as
  `unsafe-url` (zero points).
- **Permissions-Policy:** camera, microphone, location, payment, or USB is
  open to every site (`*`), or the header is written incorrectly.

</details>

## Use it in CI/CD

With `--fail-under`, the command returns an **exit code** that your pipeline
understands:

| Exit code | Meaning |
|---|---|
| `0` | The scan finished. With `--fail-under`, every site passed. |
| `1` | A site is below your grade, **or it could not be checked**. |
| `2` | Something is wrong with the command or a file. |
| `130` | You stopped the scan with Ctrl+C. |

Without `--fail-under`, a site that cannot be reached shows as `ERR`, but the
exit code stays `0`.

Example for GitHub Actions. Save it as `.github/workflows/headers.yml`:

```yaml
name: Security headers
on:
  schedule:
    - cron: "0 6 * * 1"   # every Monday at 06:00 UTC
  workflow_dispatch:

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install git+https://github.com/cyber39glt/sec-header-audit.git
      - run: sec-header-audit -u example.com --fail-under B --silent
```

## Good to know

- **Only one page is checked:** the address you give (after any redirects).
  Other pages on the same site may use different headers.
- **Certificates are always checked.** A site with a broken certificate shows
  as `ERR`.
- **The timeout** applies to each connection and each wait for data. It is not a
  limit on the whole scan, so redirects can make a check take longer.
- **Passwords in a URL** (`user:password@site`) are removed from the results.
  Anything else in the address, such as `?token=...`, is saved in reports.
- **A good grade does not mean a site is fully secure.** This tool only checks
  headers, using simple rules. Other scanners may grade differently.
- **Be polite:** scan websites you own or are allowed to check.

## Run the tests

With your `.venv` turned on:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

The tests do not need an internet connection.

## Author and follow

### Built by [@Cyber39glt](https://github.com/cyber39glt) 👋

**[➡️ Follow @Cyber39glt on GitHub](https://github.com/cyber39glt)** to hear
about updates and new tools.

## License

Free to use under the [MIT License](LICENSE).

## Support this project 💖

If this tool saved you some time, you can help keep it going:

- ⭐ **Star the repo.** It is free and helps others find it.
- ❤️ **[Show some love on Selar](https://selar.com/showlove/cyber39glt)**
- 💳 **[Support me on Paystack](https://paystack.shop/pay/cyber39glt)**
- 🐛 **Found a bug or have an idea?** Open an issue. That helps too!

Thank you! 🙏
