# phishlink_rt01 — authorised phishing-simulation link builder

Generates **unique, per-recipient tokenised links** for an approved phishing
simulation, serves the lures, and attributes every click and credential
submission back to the recipient who received the link.

Two files:

| file | role |
|---|---|
| `phishlink.sh` | campaign setup, link generation, reporting (CLI) |
| `collector.py` | lure web server, click/download/credential logger |

---

## Requirements

- `bash`, `python3` (3.9+), `openssl`, `sha256sum` (coreutils)
- optional: `qrencode` for QR mode, `column` for `list`

No external Python packages. No internet access required.

---

## Quick start

```bash
chmod +x phishlink.sh collector.py

# 1. create a campaign (secret signs the tokens; keep it outside the campaign)
./phishlink.sh init --campaign ./camp --secret "$(openssl rand -hex 16)"

# 2. build the recipient list
cat > users.txt <<'EOF'
alice@example.com
bob@example.com,Bob Smith
# comments and blank lines are ignored
carol@example.com
EOF

# 3. generate one unique link per recipient
./phishlink.sh gen --campaign ./camp --users users.txt \
    --mode cred --base-url http://127.0.0.1:8080 \
    --lure-title "Microsoft 365 - Session expired"

# 4. serve the lures + collector
./phishlink.sh serve --campaign ./camp --port 8080

# 5. read the results
./phishlink.sh report --campaign ./camp
```

`--base-url` must be the address the *recipient* can reach — a lab IP, a
tunnel you control (e.g. `ssh -R`), or a reverse proxy hostname.

---

## Modes

| mode | what the recipient sees | what gets logged |
|---|---|---|
| `cred` | branded login form | click + submitted email/password |
| `redirect` | "document ready" page → forwards to `--target-url` | click |
| `download` | download button for a staged file | click + download |
| `qr` | same as redirect, also prints a terminal QR code | click |

Use **one mode per campaign**. Re-running `gen` with a different mode reuses
the same tokens and overwrites the lure files.

### Why unique links

Each token is `sha256(email | secret | index)[0:16]`. That gives you:

- **attribution** — a submission maps to exactly one recipient
- **no enumeration** — unknown tokens return 404 and are logged as
  `invalid_token`, so you can see probing without confirming valid links
- **revocability** — delete the row from `links.csv` and restart the
  collector; that link stops working

---

## Commands

```
init    --campaign DIR --secret STR
gen     --campaign DIR --users FILE --mode MODE --base-url URL [options]
serve   --campaign DIR [--port 8080]
report  --campaign DIR
list    --campaign DIR
```

`gen` options: `--target-url`, `--payload`, `--lure-title`, `--display-name`.

---

## Output layout

```
camp/
├── campaign.json          # metadata, sha256 of the secret (not the secret)
├── links.csv              # user,token,url,mode,created_utc
├── lures/<token>.html     # one rendered page per recipient
├── payload/               # staged files (download mode)
└── logs/
    ├── events.jsonl       # click / submit / download / invalid_token
    └── credentials.jsonl  # captured email+password (0600)
```

`report` prints per-recipient clicks and submissions plus a click rate.

---

## Safety properties built in

- **Token check on every lure request.** Unknown tokens never serve a page.
- **Path traversal blocked** on `/payload/` — the resolved path must stay
  inside `camp/payload` (verified: `..%2f..%2fcampaign.json` → 404).
- **Log files `0600`**, created on first write.
- **Secret stored outside the campaign** at `~/.phishlink_rt01.secret`
  (override with `PHISHLINK_SECRET_FILE`), so a shared campaign folder does
  not leak the token key.
- **No exfiltration.** The collector writes to local disk only; there is no
  remote callback, no email, no third-party service.
- **`no-store` / `no-referrer`** headers on served pages.

---

## Operational notes

**Keep the campaign short-lived.** Stop the collector when the exercise
window closes. A running lure host is itself a finding if it's left exposed.

**Handling captured credentials.** In a real engagement you should not need
real passwords. Prefer `redirect` or `download` mode when the objective is
click-rate measurement, and use `cred` mode only with written authorisation.
If real passwords are captured: store them encrypted, do not reuse them,
report only counts and redacted examples, and delete `credentials.jsonl` at
the end of the engagement.

**TLS.** The built-in server is plaintext HTTP. Terminate TLS in front of it
(Caddy/nginx) if the exercise requires HTTPS, otherwise links look
suspicious and browsers may warn.

**Authorisation.** Send only to recipients on the approved target list, and
only from infrastructure you are permitted to use. Include the campaign
window in the rules of engagement.

---

## Detection opportunities (use to test your mail/proxy/EDR stack)

- inbound mail containing a URL whose path is `/<16 hex>.html`
- a single host serving many near-identical credential pages
- POST to `/c` with form fields `token`, `user`, `email`, `password`
- clustered clicks from one IP across many distinct tokens (internal
  scanning of the campaign) or one token from many IPs (link forwarded)

---

## Extending

- **Add a mode:** extend the `case` in `render_lure()` and the validation in
  `cmd_gen()`.
- **Attach the token to a real mail send:** read `links.csv` and map
  `user → url` into your approved mail-delivery tool.
- **Export results:** `credentials.jsonl` and `events.jsonl` are newline-
  delimited JSON, ready for `jq`, pandas, or Splunk.

---

## Verified in this build

Tested end-to-end on the lab host:

- `bash -n` and `py_compile` clean
- 3 recipient list → 3 distinct tokens
- `GET /lures/<token>.html` → 200, unknown token → 404 + `invalid_token` event
- `POST /c` → 200, credential written to `credentials.jsonl` at `0600`
- `GET /payload/<file>?t=<token>` → 200, traversal attempt → 404
- `report` correctly attributed: alice 1 click / 1 submit, bob 1 click / 0 submits
