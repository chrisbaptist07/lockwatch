# lockwatch

**Authorized Brute-Force & Password-Policy Tester** — a controlled CLI tool
that probes a *lab* login form to demonstrate the real-world impact of a
weak password policy, and to measure whether the target has any
rate-limiting or account-lockout defenses.

Built for Track A, Mini-Project #6 of the BreaktroughF1 / ARDC Junior
Industrial Mini-Project Track ("Authorized Brute-Force & Password Policy
Tester" — *for use strictly against self-hosted/lab targets such as DVWA or
WebGoat*).

> ⚠️ **Authorized use only.** This tool is for testing systems you own or
> have explicit written permission to test — your own self-hosted DVWA /
> WebGoat / bWAPP instance, a CTF box you've been authorized to attack, or
> similar. It refuses to run at all unless you pass `--i-have-authorization`,
> and it refuses to target anything that doesn't resolve to a private /
> loopback address unless you explicitly override that with
> `--allow-public-target`. Running this against systems you do not own or
> do not have permission to test is illegal in most jurisdictions.

## What it actually does

Unlike a raw credential-stuffing script, lockwatch is built to *observe a
policy*, not just find a password:

- Submits username/password pairs to a login form **one at a time**, at a
  controlled pace (configurable delay + jitter) — this is a measurement
  tool, not a flood tool.
- **Rate-limit detection**: flags a response as rate-limited when the
  server returns `429`, sends a `Retry-After` header, or responds
  unusually slowly compared to the rolling baseline (mean + 3σ by
  default).
- **Lockout detection**: flags a response as a suspected account lockout
  when the body contains a lockout phrase (e.g. "account locked", "too
  many attempts") or when the status code for that username changes
  (e.g. `200` → `403`) partway through the run.
- Stops automatically on a genuine success or a confirmed lockout (with a
  small configurable "grace" window to keep probing briefly, so you can
  see whether lockout is permanent or temporary).
- Produces a structured **JSON + CSV report**, plus a plain-English
  summary of what was observed — ready to paste into a mini-project
  write-up.

## Installation

```bash
git clone https://github.com/chrisbaptist07/lockwatch.git
cd lockwatch
pip install -e .
```

Requires Python 3.9+. Only dependency is `requests`.

## Quick start against DVWA

1. Stand up DVWA locally (e.g. via the official Docker image) with
   security level set to **low**, and note its login URL — typically
   `http://127.0.0.1:<port>/login.php`.
2. Prepare wordlists (samples provided in `wordlists/`).
3. Run:

```bash
lockwatch \
  --url http://127.0.0.1:8080/login.php \
  --username-field username --password-field password \
  --usernames wordlists/sample_users.txt \
  --passwords wordlists/sample_passwords.txt \
  --failure-indicator "Login failed" \
  --delay 1.0 --jitter 0.25 \
  --i-have-authorization \
  --out-prefix reports/dvwa-run1
```

DVWA's login form also needs a hidden `Login` submit field and a CSRF
token in some versions — pass static extras with `--extra-field`, e.g.
`--extra-field Login=Login`. If the form requires a session cookie
obtained beforehand (e.g. to pick up a CSRF token), fetch it manually and
pass it with `--cookie PHPSESSID=<value>`.

### Try it instantly against the included demo app

No DVWA install needed to see it work — `tests/demo_lab_app.py` is a tiny
Flask login form with a 3-strikes lockout policy, used to validate the
tool end-to-end:

```bash
pip install flask
python tests/demo_lab_app.py &            # serves http://127.0.0.1:8080/login.php

lockwatch \
  --url http://127.0.0.1:8080/login.php \
  --usernames wordlists/sample_users.txt \
  --passwords wordlists/sample_passwords.txt \
  --failure-indicator "Login failed" \
  --delay 0.1 --jitter 0.05 \
  --i-have-authorization \
  --out-prefix reports/demo-run
```

Example output:

```
[lockwatch] starting controlled run against http://127.0.0.1:8080/login.php
  #0001 admin:password -> 200 (5.0ms)
  #0002 admin:password123 -> 200 (4.2ms)
  #0003 admin:admin -> 200 (4.3ms)
  #0004 admin:letmein -> 403 (4.1ms) [LOCKOUT?]
  #0005 admin:qwerty123 -> 403 (2.9ms) [LOCKOUT?]
  #0006 admin:changeme -> 403 (3.7ms) [LOCKOUT?]
  #0007 admin:welcome1 -> 403 (3.5ms) [LOCKOUT?]

[lockwatch] --- summary ---
  - No rate-limiting was observed across the attempted requests. This is a
    weak-policy indicator: the endpoint did not appear to slow down or
    reject rapid repeated login attempts.
  - Lockout behavior was first suspected around attempt #4.
```

## How success/failure is decided

lockwatch needs to know what a *failed* login looks like for your target:

- `--failure-indicator "<text>"` (default `"incorrect"`): any response
  **not** containing this text is treated as a candidate success. This is
  the simplest and most robust option for lab apps like DVWA/WebGoat,
  which show a stable "incorrect password" message on failure.
- `--success-indicator "<text>"`: if set, this takes priority — only
  responses containing this exact text are treated as success.

A response that trips the lockout or rate-limit detector is **never**
reported as a success, even if it happens not to contain the configured
failure text (verified by the test suite in `tests/test_core.py`).

## CLI reference

Run `lockwatch --help` for the full option list. Key flags:

| Flag | Purpose |
|---|---|
| `--url` | Login form submission endpoint |
| `--usernames` / `--passwords` | Wordlist file paths (one entry per line) |
| `--failure-indicator` / `--success-indicator` | How to classify a response |
| `--delay` / `--jitter` | Pacing between attempts (seconds) |
| `--max-attempts` | Hard cap on total attempts |
| `--no-stop-on-lockout` | Keep going past a detected lockout to map its duration |
| `--extra-field NAME=VALUE` | Static extra form fields (CSRF token, submit button name, repeatable) |
| `--cookie NAME=VALUE` | Cookie to send with every request (repeatable) |
| `--i-have-authorization` | **Required.** Confirms you have permission to test this target |
| `--allow-public-target` | **Required** if the target doesn't resolve to a private/loopback address |
| `--out-prefix` | Path prefix for the `.json` and `.csv` report files |

## Project layout

```
lockwatch/
  lockwatch/
    cli.py        # argparse CLI entry point
    core.py       # attack engine: pacing, submission, classification
    detectors.py  # rate-limit & lockout detection logic
    report.py     # JSON/CSV report + plain-English summary
    safety.py     # authorization + lab-target safety gate
  tests/           # pytest unit tests + a local demo lab app
  wordlists/       # small sample username/password lists
```

## Running the tests

```bash
pip install -e . pytest
pytest -q
```

## Scope & limitations

- HTTP(S) form-based login only (no SSH, RDP, or other protocols) — in
  scope for the Track A brief, which targets web login forms.
- Sequential by design, not multithreaded — deliberately slower so it
  behaves like a human/attacker testing weak policies, not a stress test.
- Detection heuristics (lockout phrases, status-code shift, latency
  outliers) are intentionally simple and documented in `detectors.py` so
  they can be explained and justified in a write-up, rather than being a
  black box.

## Mentor write-up notes (Week 4 deliverable)

The generated JSON report's `summary.observations` field is written to be
pasted directly into a mini-project report: it states plainly whether
rate-limiting and lockout were observed, and at what attempt number each
was first suspected — the core evidence for assessing a target's password
policy strength.
