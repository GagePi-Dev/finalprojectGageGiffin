# Attack Surface Monitor

**INF601 - Advanced Programming in Python | Final Project | Gage Giffin**

Attack Surface Monitor is a Django web app that shows what the public internet can see about servers you own: open ports, detected software, known CVEs, and which of those CVEs attackers are actively exploiting. The app is passive: it never scans anything itself and only reads data that public sources have already collected.

It is for people who run their own servers, such as homelabs, small businesses and students with a VPS. They can expose a service by accident without knowing it.

## Features

- **Accounts:** register, log in and log out. Every asset is visible only to its owner.
- **Assets:** add a public IPv4 address or a domain, with a label and notes.
- **Proof of control:** an asset must be verified before it can be checked. A domain uses a DNS TXT record. An IP uses a one-time command run from that address and stays verified for 30 days.
- **Check now:** looks the asset up in public data and saves a snapshot. A check under an hour old is reused.
- **Change detection:** shows what is new or gone between the last two checks.
- **Risk ratings:** Critical, High, Medium, Low, None seen or Not checked, each with a reason. Common ports show their usual service name.
- **Actively exploited CVEs:** a CVE on CISA's KEV list is highlighted with its due date.
- **REST API and MCP server:** the same data for scripts and for Claude Code, with a token for each user.
- **Public demo:** seven made-up assets, one or more for each rating, that anyone can view and nobody can change.
- **Pages built for scanning:** a summary card for each rating, search and filters, an asset page with tabs (Findings, Changes, History, Details), findings grouped by address, copy buttons for verification commands and tokens, dark mode, and pages that work on a phone.

## Data Sources and Design

| Source | What it gives | How it is used |
|---|---|---|
| [Shodan InternetDB](https://internetdb.shodan.io) | Open ports, software and CVEs for an IP | Asked when you press **Check now**. No key needed. |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CVEs known to be exploited | Loaded by `python manage.py update_kev` |

Shodan works out CVEs from software versions, so a reported CVE may already be patched. If the same CVE ID is in the KEV list, the app calls it actively exploited. A domain is looked up in DNS first, and each of its IPv4 addresses (up to 10) is checked.

| Model | What it holds |
|---|---|
| `Asset` | An IP or domain, its owner, and its verification |
| `Snapshot` | One check of an asset at one moment |
| `Finding` | One port, software name or CVE seen in a snapshot |
| `CVE` | What the KEV list says about a CVE |

Users and API tokens use Django's and Django REST Framework's own tables. The database is SQLite.

| Rating | Rule (the worst one that applies) |
|---|---|
| Critical | A CVE is on the KEV list |
| High | Any CVE is reported |
| Medium | A risky port is open, such as 23 (Telnet) or 3389 (RDP) |
| Low | Only other ports or software |
| None seen | Nothing is known, which doesn't mean safe |
| Not checked | No check yet |

### Why these choices

- **Shodan InternetDB:** it is free, needs no key, and gives an IP's open ports, software and CVEs in one request. It is also passive: Shodan has already collected the data, so the app never scans anyone's server, which matters for a security tool.
- **CISA KEV:** a long list of CVEs doesn't say which to fix first. KEV is the U.S. government's free list of CVEs that attackers are actually exploiting, so it separates Critical from High.
- **Django:** accounts, login, forms, the database layer and migrations come built in, so my time went into verification, change detection and the MCP server. Django REST Framework adds the token-protected API that the MCP server uses.
- **SQLite:** one file with no database server to install, which is enough for one user's assets and keeps setup from a fresh clone short.

## Project Structure

```text
attacksurface/   settings and main URLs
accounts/        register, login, API token page
exposure/        models, forms, pages, checks, ratings, REST API, demo
mcp_server/      the MCP server
templates/       base page, login page, 404 and 500 pages, shared parts
static/          the theme (css/theme.css) and a small script (js/app.js)
design/          specimen.html, the design specimen the pages were built from
manage.py
requirements.txt
.env.example
```

| Page | Address | Who |
|---|---|---|
| Home | `/` | Everyone |
| Demo | `/demo/`, `/demo/assets/<id>/` | Everyone, after pressing **View demo** |
| API help | `/api/docs/` | Everyone |
| Register, Login | `/accounts/register/`, `/accounts/login/` | Everyone |
| My Assets | `/assets/` | Logged in |
| Add, view, edit, delete, verify and check an asset | `/assets/...` | The asset's owner |
| API Token | `/accounts/token/` | Logged in |
| Admin | `/admin/` | Staff |

## Requirements

- Python 3.13
- The packages in `requirements.txt` (main ones: Django 6.1.2, djangorestframework 3.18.3, httpx 0.29.0, dnspython 2.9.2, mcp 1.30.0, python-dotenv 1.2.4, whitenoise 6.12.0)
- Internet access for **Check now** and `update_kev`
- [Claude Code](https://docs.claude.com/en/docs/claude-code), only for the MCP server

## Getting Started

The commands are for Linux and macOS. On Windows, use `.venv\Scripts\python` where they say `.venv/bin/python`, and `py -3.13` instead of `python3.13`.

### 1. Get the code

```bash
git clone https://github.com/GagePi-Dev/finalprojectGageGiffin.git
cd finalprojectGageGiffin
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### 2. Settings

```bash
cp .env.example .env
```

Open `.env` and set:

- `DJANGO_SECRET_KEY`: a long random value. This makes one: `.venv/bin/python -c "import secrets; print(secrets.token_urlsafe(50))"`
- `DJANGO_DEBUG=True` for a copy on your own computer, which shows detailed error pages. Leave it `False` on a public server.

| Setting in `.env` | What it is |
|---|---|
| `DJANGO_SECRET_KEY` | Required. The app won't start without it. |
| `DJANGO_DEBUG` | `True` only for local use. Anything else means off. |
| `DJANGO_ALLOWED_HOSTS` | Host names the app answers to, separated by commas |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | Full `https://` addresses to trust, separated by commas |
| `ATTACKSURFACE_API_URL` | Where the MCP server finds the app. Leave it blank for `http://127.0.0.1:8000`. |
| `ATTACKSURFACE_API_TOKEN` | The MCP server's API token (step 7) |

### 3. Database and data

```bash
.venv/bin/python manage.py migrate
.venv/bin/python manage.py update_kev
.venv/bin/python manage.py createsuperuser
```

`update_kev` loads CISA's list of exploited CVEs. Run it again now and then to refresh it.

With debug off, also run this, and again after any change to the files in `static/`:

```bash
.venv/bin/python manage.py collectstatic --noinput
```

It copies the theme's CSS and script into `staticfiles/`, where [WhiteNoise](https://whitenoise.readthedocs.io) serves them. With debug on, Django serves them straight from `static/` instead. If the pages load without the theme (no navy bar, plain badges), debug is off and `collectstatic` hasn't been run.

### 4. Run it

```bash
.venv/bin/python manage.py runserver
```

Open http://127.0.0.1:8000/. Press **View demo** to look around without an account, then **Register** (or log in with the admin account) and press **Add Asset**.

To run the tests: `.venv/bin/python manage.py test`

### 5. Verify and check an asset

An asset must be verified before **Check now** works. Open the asset's page:

- **A domain:** add the TXT record the page shows (both values have a **Copy** button) at your DNS provider, wait for it to publish, then press **Verify**.
- **An IP address:** press **Start verification** and run the `curl` command from a computer on that network within 15 minutes. This only works when the app runs on a public server, because the app must see your real address.
- **On a copy on your own computer:** an admin can verify an asset by hand. Open `/admin/`, choose the asset and set **Verified at**.

Then press **Check now**. A check under an hour old is reused.

To fill your own account with the demo's seven made-up assets, for example to try the API or MCP server: `.venv/bin/python manage.py add_sample_data <username>`. Add `--remove` to delete them again.

### 6. Use the API

1. Log in and open **API Token** from the menu under your username.
2. Press **Create token** and copy it. It is shown only once. **Replace token** makes a new one and stops the old one from working.
3. Send it with every request:

```bash
curl -H "Authorization: Token YOUR_TOKEN" http://127.0.0.1:8000/api/assets/
```

On Windows PowerShell, type `curl.exe` instead of `curl`. More examples:

```bash
# Add an asset
curl -H "Authorization: Token YOUR_TOKEN" -d value=example.com http://127.0.0.1:8000/api/assets/
# Check asset 1 now
curl -X POST -H "Authorization: Token YOUR_TOKEN" http://127.0.0.1:8000/api/assets/1/check/
# What changed on asset 1 in the last week
curl -H "Authorization: Token YOUR_TOKEN" "http://127.0.0.1:8000/api/assets/1/changes/?days=7"
```

All endpoints are listed under [Using the API](#using-the-api) and at `/api/docs/` in the app.

### 7. Connect the MCP server to Claude Code

You need Claude Code installed, and the app running (step 4).

1. Make a token (step 6) and put it in `.env`:
   ```
   ATTACKSURFACE_API_TOKEN=your-token
   ```
   Leave `ATTACKSURFACE_API_URL` blank unless the app runs somewhere other than http://127.0.0.1:8000.
2. From the project folder, add the server:
   ```bash
   claude mcp add attack-surface-monitor -- "$PWD/.venv/bin/python" "$PWD/mcp_server/server.py"
   ```
   On Windows, use the full path to `.venv\Scripts\python.exe` and `mcp_server\server.py`.
3. Start Claude Code and type `/mcp`. **attack-surface-monitor** should show as connected.
4. Ask it something:
   - "List my assets"
   - "What changed on my servers this week, and is anything actively exploited?"
   - "Check example.com now" (only works for a verified asset)
   - "Show me asset 9999" (an asset that doesn't exist, or isn't yours, gives a clear error)

| Problem | Cause and fix |
|---|---|
| `/mcp` shows the server failed to connect | `ATTACKSURFACE_API_TOKEN` is missing from `.env`. Add it, then reconnect in `/mcp`. |
| "could not reach the API" | The app isn't running, or `ATTACKSURFACE_API_URL` is wrong. Start the app. |
| "the API rejected the token" | The token was replaced or deleted. Make a new one and update `.env`. |
| A change to `.env` doesn't take effect | The server reads `.env` when it starts. Reconnect in `/mcp`. |

## Using the API

The API answers in JSON and shows only your own assets. Every request needs a token (see [step 6](#6-use-the-api)).

| Method | Address | What it does |
|---|---|---|
| GET | `/api/assets/` | Lists your assets |
| POST | `/api/assets/` | Adds an asset (`value`, and optionally `label` and `notes`) |
| GET | `/api/assets/<id>/` | Shows an asset and its latest findings |
| PUT | `/api/assets/<id>/` | Replaces the label and notes; nothing else can be changed |
| DELETE | `/api/assets/<id>/` | Deletes an asset and its checks |
| GET | `/api/assets/<id>/snapshots/` | Lists past checks |
| GET | `/api/assets/<id>/changes/?days=7` | Shows what changed (1 to 365 days) |
| POST | `/api/assets/<id>/check/` | Checks a verified asset now; a check under an hour old is reused |
| GET | `/api/findings/?kev=true` | Lists findings from your latest checks, or only exploited CVEs |

| Answer | Meaning |
|---|---|
| 400 | Something in the request is wrong, or the check was refused. The answer says why. |
| 401 | The token is missing or wrong. |
| 404 | There is no such asset, or it isn't yours. |

All values you send must be text. On a public site, only use the API over HTTPS. A request that is too large, or an address that doesn't exist, gets a plain HTML error page.

## MCP Server

The MCP server lets Claude Code answer questions such as "What changed on my servers this week, and is anything actively exploited?" It only calls the REST API, so it sees only your own assets and follows the same rules as the website. Setup is [step 7](#7-connect-the-mcp-server-to-claude-code).

| Tool | What it does |
|---|---|
| `list_assets` | Lists your assets with their risk ratings |
| `get_exposure` | Shows the ports, software and CVEs seen on one asset |
| `get_changes` | Shows what is new or gone, for one asset or all of them |
| `list_exploited_vulns` | Lists your CVEs that attackers are actively exploiting |
| `check_asset` | Checks a verified asset now (the only tool that changes anything) |

## Demo and Sample Data

Visitors who aren't logged in can press **View demo** on the home page. It shows seven made-up assets, one or more for each rating, on public pages where nothing can be changed. The filters and summary work as they do on My Assets. Its owner is a special account, made with no usable password. The demo reloads its data when someone presses **View demo** and the data is over a day old.

To show sample data in your own account, such as for the MCP server, `python manage.py add_sample_data <username>` adds the same seven assets, each labelled "SAMPLE DATA (made up)". Run `python manage.py update_kev` first. Their findings are invented, their addresses are reserved for documentation (and `.example` domains), and they can't be checked. An asset only counts as sample data if it has both a sample address and the label, so the command never touches anything else. Run it again for fresh dates, or add `--remove` to delete them.

## Why an MCP Server

I chose an MCP server instead of an Agent Skill because of what I saw in my Hermes lab. A skill is instructions that the model must turn into correct commands each time. In one run there, only the two checks with tested commands out of six came out right. An MCP tool is tested code, so the model only chooses which tool to call and with which values.

### Claude Code as the harness

I used Claude Code to build the project, and it is also the program that will run the MCP server. While building:

- **Approval first:** Claude proposed each step and waited for my approval before building and before committing. These rules, and notes about my course, were kept in Claude Code's memory so they carried over.
- **Checking its own tests:** Claude removed protections in a scratch copy to see whether a test failed.
- **Independent review:** for the riskier steps I asked for a review by Codex, through an `xreview` skill in Claude Code. From step 3a on, a separate Claude agent checked each finding before I decided what to fix.

**Tested through Claude Code (5 December 2026):** I registered the server in Claude Code and asked it to list my assets, what changed this week and whether anything was actively exploited, to check one of my real domains, and to show an asset that doesn't exist. Each answer was compared with the database and matched; the check was saved, and the missing asset gave a clear error. The first two tries failed because my `.env` lacked the token, and then because a blank API address was used instead of the default. That second one was a bug, and it was fixed.

## Instructor Feedback

| Feedback | How it was applied |
|---|---|
| Scope-guard **Check now** so it can't be aimed at assets the user doesn't own | One function, `check_asset` in `exposure/checks.py`, makes every check for the website, API and MCP server. It refuses an asset that isn't verified, and any address that isn't public. The pages and the API only find the user's own assets. |
| The schedule is tight, so protect time for the MCP server and change detection | Both were built before any stretch goal. No stretch goal has been built. |

## Security

- Pages that show or change an asset need a login and return 404 for someone else's asset. The only exception is the demo, which shows only its made-up assets.
- An asset's owner, type and address can't be changed after it is added, not even through the API.
- The secret key and API token are read from `.env`, which is git-ignored. The app won't start without a secret key.
- IP verification codes are stored as a hash, work once and expire after 15 minutes.
- Each user has one API token. It is shown once, when it is made. Deleting it stops it working.
- The MCP server ignores proxy settings so the token isn't sent through one.

## Limitations

- **Passive data isn't complete.** The app only knows what Shodan has recorded. My homelab runs WireGuard on an open port, but Shodan shows nothing, because WireGuard doesn't answer strangers. "None seen" doesn't mean safe.
- Changes between two checks can be missed, and "gone" means no longer reported, not fixed.
- Ratings are simple rules, not severity scores. Service names are the usual ones for a port, not what is really running.
- The KEV list only updates when `update_kev` is run.
- A domain stays verified, and it can point to any IP. A domain behind Cloudflare shows Cloudflare's servers.
- Only IPv4 is supported.
- There is no password reset, email, login rate limit or API rate limit.
- API tokens are stored as plain text in the database and don't expire.
- An admin can skip the forms' checks and can verify an asset by hand.
- The demo trusts its account's name, and anyone with shell or database access could change that account.
- Two identical submissions at the same instant can give a server error.
- The app hasn't been set up behind a reverse proxy or with HTTPS. That needs a trusted-proxy setting first.

## AI Usage

This project was built with help from **Claude Code** (Anthropic's AI coding assistant), using the **Claude Opus 5.5** model, running in the terminal. I set the requirements and approved each step. Claude proposed what it would build, I approved or adjusted it, and then Claude wrote and tested the code. Every commit was made at my direction.

### What the AI Did

- **Planning:** read my outline, the course notes and my earlier mini projects, checked the InternetDB and KEV data, and proposed a build order.
- **Code:** wrote the Django project, models, forms, pages, verification, data clients, change detection, ratings, REST API, MCP server, sample data and demo.
- **Port list:** wrote the 49 usual service names and the risky-port list from general knowledge. They weren't checked against the official IANA list.
- **Testing:** wrote the 250 automated tests, and removed protections in scratch copies to check that tests failed. It ran the MCP server end to end on made-up data, and compared its answers through Claude Code with the database.
- **Design:** took screenshots of every page with a headless browser, built a design specimen (`design/specimen.html`) with recommendations, then rebuilt the pages in five steps, checking screenshots after each one.
- **Reviews:** Codex, a separate AI, reviewed eleven steps at my request and reported 60 findings. Claude checked each one: 53 were fixed, 3 were invalid, and 4 were left as they are. The last review found that sample data was recognised by its label alone, so the sample command could delete a real asset with a similar label.
- **Mistakes:** a migration check left an empty database file after Claude had said none would be made. Code reloaded in the running server before its migration was applied, which caused two server errors. One fix missed a crash that a later review found. Cloudflare header code was built for a setup I don't have and was removed. The demo caught the wrong database error, which the review found. A blank setting in `.env` broke the MCP server's default address. The new theme was tested with debug on, so it didn't load on my copy, which had debug off. Its own checks caught three more slips before they were committed: a change count that always showed 0, a test class with a duplicate name that hid 8 tests, and a test that passed for the wrong reason.
- **Documentation:** drafted this README.

### What I Did Myself

- Wrote the project outline, and set the rule that I approve everything before it is built.
- Chose Python 3.13, the project and app names, IPv4 only, and to verify IP addresses as well as domains.
- Decided the app would run without Cloudflare, and dropped Swagger after seeing the API help page.
- Had the ideas for showing usual service names on ports and for a demo built into the app.
- Asked about how the ratings and CVE matching work, which led to the Medium rating and the reasons.
- Created my `.env` file, so my secret key was never shown to the AI.
- Verified my own domain and ran **Check now** on it, before the fixes from those steps' reviews. I haven't repeated them since.
- Looked up my homelab IP in Shodan.
- Tested the MCP server through Claude Code on my real assets.
- Asked for a design specimen covering every page, then chose which recommendations to build, and asked for a bigger demo to show off the filters.

### What I Changed In AI Code

- I made no manual edits to AI code. All changes were made by explaining what I wanted to Claude Code and approving the result.
