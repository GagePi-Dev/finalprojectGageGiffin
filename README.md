# Attack Surface Monitor

**INF601 - Advanced Programming in Python | Final Project | Gage Giffin**

Attack Surface Monitor is a Django web app that shows what the public internet can see about servers you own: open ports, detected software, known CVEs, and which of those CVEs attackers are actively exploiting. The app is passive: it never scans anything itself and only reads data that public sources have already collected.

## Using the API

The API answers in JSON and shows only your own assets. Make a token on the app's **API Token** page, then send it with every request:

```bash
curl -H "Authorization: Token YOUR_TOKEN" http://127.0.0.1:8000/api/assets/
```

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

All values you send must be text. On a public site, only use the API over HTTPS. A request that is too large, or an address that doesn't exist, gets a plain HTML error page.

The same information is in the app at `/api/docs/`.

## MCP Server

The MCP server lets Claude Code answer questions such as "What changed on my servers this week, and is anything actively exploited?" It only calls the REST API, so it sees only your own assets and follows the same rules as the website.

| Tool | What it does |
|---|---|
| `list_assets` | Lists your assets with their risk ratings |
| `get_exposure` | Shows the ports, software and CVEs seen on one asset |
| `get_changes` | Shows what is new or gone, for one asset or all of them |
| `list_exploited_vulns` | Lists your CVEs that attackers are actively exploiting |
| `check_asset` | Checks a verified asset now (the only tool that changes anything) |

To set it up:

1. From the project folder, install the requirements: `.venv/bin/pip install -r requirements.txt`
2. Start the app and make a token on its **API Token** page.
3. Put the token in `.env` as `ATTACKSURFACE_API_TOKEN`. Keep it private.
4. From the project folder, add the server to Claude Code:

```bash
claude mcp add attack-surface-monitor -- "$PWD/.venv/bin/python" "$PWD/mcp_server/server.py"
```

The app must be running while you use the tools.

## Demo and Sample Data

Visitors who aren't logged in can press **View demo** on the home page. It shows made-up data on public pages where nothing can be changed. Its owner is a special account, made with no usable password.

To show sample data in your own account, such as for the MCP server, `python manage.py add_sample_data <username>` adds an asset labelled "SAMPLE DATA (made up)" with two checks a week apart. Run `python manage.py update_kev` first. Its findings are invented, its address (203.0.113.10) is reserved for documentation, and it can't be checked. Run the command again for fresh dates, or add `--remove` to delete it.

## AI Usage

### What the AI Did

### What I Did Myself

### What I Changed In AI Code
