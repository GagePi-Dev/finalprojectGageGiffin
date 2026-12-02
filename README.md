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

## AI Usage

### What the AI Did

### What I Did Myself

### What I Changed In AI Code
