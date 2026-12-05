<div align="center">

# HackLab

**A deliberately vulnerable Flask application, a set of automated exploits, and a hardened rewrite that defeats them.**

Thirteen vulnerability classes, thirteen working exploit scripts, and two copies of the same codebase: one left broken on purpose, one properly fixed. The point of the project is the gap between those two copies.

[Quick Start](#quick-start) · [Attack Catalog](#attack-catalog) · [Secure Version](#the-secure-version) · [Project Structure](#project-structure)

</div>

---

## Table of Contents

- [Background](#background)
- [Quick Start](#quick-start)
  - [Vulnerable Version](#vulnerable-version-port-5000)
  - [Secure Version](#secure-version-port-5001)
  - [Running Exploits](#running-exploit-scripts)
- [The Application](#the-application)
- [How to Read the Attack Catalog](#how-to-read-the-attack-catalog)
- [Attack Catalog](#attack-catalog)
  - [1. SQL Injection, Classic (UNION-based)](#1-sql-injection-classic-union-based)
  - [2. SQL Injection, Blind (Boolean-based)](#2-sql-injection-blind-boolean-based)
  - [3. SQL Injection, Time-based Blind](#3-sql-injection-time-based-blind)
  - [4. OS Command Injection](#4-os-command-injection)
  - [5. Path Traversal / LFI](#5-path-traversal-local-file-inclusion-lfi)
  - [6. SSRF](#6-server-side-request-forgery-ssrf)
  - [7. Session Cookie Forgery](#7-session-cookie-forgery)
  - [8. Werkzeug Debug PIN to RCE](#8-werkzeug-debug-pin-to-rce)
  - [9. Stored XSS](#9-stored-cross-site-scripting-xss)
  - [10. CSRF](#10-cross-site-request-forgery-csrf)
  - [11. Open Redirect](#11-open-redirect)
  - [12. Brute Force and Username Enumeration](#12-brute-force-and-username-enumeration)
  - [13. Credential Dump via Database Theft](#13-credential-dump-via-database-theft)
- [The Secure Version](#the-secure-version)
  - [What Changed](#what-changed)
  - [New Dependencies](#new-dependencies)
  - [Security Headers](#security-headers)
  - [Verification](#verification)
- [Project Structure](#project-structure)
- [Disclaimer](#disclaimer)

---

## Background

About a year ago, while I was learning full-stack development, I built a small Flask application: a QR code encoder and decoder paired with a markdown note editor. It did what I needed, I learned what I wanted from it, and then it sat untouched for months.

When I came back to it, the goal had changed completely. I took one copy of the app and deliberately opened it up, planting a representative instance of every major web vulnerability class and documenting each one. Then I wrote a script that automates each attack end to end. Finally, I made a second copy and fixed every single issue the proper way.

What this leaves you with is a two-sided lab. You run the vulnerable version and watch the scripts take it apart. Then you run the secure version and watch those exact same scripts fail against it. The code that separates the two is the lesson, and because both halves live in the same repository, you can diff them line by line instead of trusting a description of what changed.

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## Quick Start

### Vulnerable Version (port 5000)

```bash
cd vulnerable/
python3 -m venv venv && source venv/bin/activate   # isolated environment so these deps don't touch your system Python
pip install -r requirements.txt
python3 scripts/import_notes.py   # seeds the note database, including the stored-XSS payloads
python3 app.py                    # serves on http://127.0.0.1:5000
```

Default accounts: `admin / admin123` and `potato / test123`.

### Secure Version (port 5001)

```bash
cd secure/
source ../vulnerable/venv/bin/activate   # reuse the same virtualenv
pip install flask-wtf flask-limiter bleach   # the three libraries the hardened version adds
rm -f instance/notes.db           # the schema changed (hashed passwords, note ownership), so the old DB has to go
python3 app.py                    # serves on http://127.0.0.1:5001
python3 scripts/import_notes.py
```

Both versions are designed to run at the same time, so you can fire a script at one port and then the other without restarting anything.

### Running Exploit Scripts

Every script accepts a `--target` flag that points it at whichever version you want to attack:

```bash
# against the vulnerable app: the attack succeeds
python3 scripts/sqli_classic.py --target http://127.0.0.1:5000

# against the secure app: the same attack fails
python3 scripts/sqli_classic.py --target http://127.0.0.1:5001
```

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## The Application

Underneath the vulnerabilities, this is an ordinary multi-tool web app with a dark theme:

| Feature | What it does |
|---|---|
| QR Code Generator | Encodes text into a QR image and decodes an uploaded QR image back into text |
| Markdown Note Editor | Creates, views, searches, and categorizes notes, rendering their markdown as HTML |
| File Download Service | Serves files out of a static directory |
| Network Ping Tool | Pings a hostname and shows the raw command output |
| URL Preview Tool | Fetches a URL server-side and displays what came back |
| User Authentication | Register, log in, log out, change password |
| Search | Full-text search across every note |

Each of these works correctly for a normal user. That is the part worth holding on to: none of the features are fake or contrived. The vulnerabilities all live in the same place, which is how each feature handles input it should not have trusted.

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## How to Read the Attack Catalog

Every entry below follows the same four beats, so you can skim for whichever one you came for:

1. **What it is.** The vulnerability class in plain terms, independent of this app, so the section stands on its own even if you have never seen it before.
2. **The flaw here.** The exact line of code that creates the hole, and why that line is the problem.
3. **How the exploit works.** What the matching script actually sends, step by step, and what it gets back.
4. **The fix.** What the secure version does instead, and why that closes the hole rather than just hiding it.

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## Attack Catalog

### 1. SQL Injection, Classic (UNION-based)

> Script: `sqli_classic.py` · Endpoint: `/search` · Severity: Critical

**What it is.** SQL injection happens when text a user types ends up being treated as part of a database command instead of as plain data. A database query is supposed to have a fixed structure, and the user is only supposed to fill in the blanks. When those blanks are glued into the query as raw text, the user can write new structure of their own: close off the intended query, bolt on their own clauses, and make the database do things the application never offered. The UNION-based variant is the loudest version of this. It uses SQL's `UNION` operator, which stitches the results of a second query onto the first, to read data straight out of other tables and print it where search results would normally appear.

<details>
<summary><b>The flaw here</b></summary>

```python
q = request.args.get('q', '')
sql = f"SELECT id, title, content, category, created_at FROM notes WHERE title LIKE '%{q}%' OR content LIKE '%{q}%'"
result = db.session.execute(text(sql))
```

The search term arrives as `q` and is dropped into the query with an f-string. Nothing escapes it, nothing validates it, and nothing separates it from the surrounding SQL. Whatever the visitor types becomes part of the command itself. To make matters worse, this endpoint prints the query it ran back onto the page, which hands an attacker a live view of exactly what their input is doing.

</details>

**How the exploit works.** The script walks through the same four moves a person would:

1. **Confirm the injection.** It searches for `' OR 1=1 --`. The leading quote closes the string the app opened, `OR 1=1` makes the condition true for every row, and `--` comments out the rest of the original query. If the page suddenly returns far more notes than a real search would, the input is clearly being executed, not matched.
2. **Count the columns.** A `UNION SELECT` only works if both halves return the same number of columns, so the script sends `' ORDER BY 1 --`, then `2`, then `3`, climbing until the database complains. Here `ORDER BY 5` works and `ORDER BY 6` errors, which pins the count at five.
3. **Read the schema.** SQLite keeps every table's definition in a built-in table called `sqlite_master`. A payload of `' UNION SELECT 0, tbl_name, sql, '__schema__', 0 FROM sqlite_master WHERE type='table' --` lists the table names and their column layouts right in the search results.
4. **Dump the credentials.** Now that the `users` table is known, `' UNION SELECT 0, username, password, role, 0 FROM users --` prints every username and password on the page. Because this app stores passwords in plaintext (see attack 13), there is nothing left to crack.

The whole run is roughly five HTTP requests from first probe to full credential dump.

**The fix.** The secure version stops building SQL out of strings and lets the ORM do it: `Note.query.filter(Note.title.like(f"%{q}%"))`. The ORM sends the search term to the database as a bound parameter, which means it travels in a separate channel from the query text and can never be mistaken for a command. A payload like `' UNION SELECT ...` is then searched for literally, as though someone were genuinely looking for notes containing that string. The debug display of the executed SQL is removed, and database errors are replaced with a generic message so the query's shape never leaks.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 2. SQL Injection, Blind (Boolean-based)

> Script: `sqli_blind.py` · Endpoint: `/search` · Severity: Critical

**What it is.** Sometimes an injection point exists but the data you want never actually appears on the page, so UNION has nowhere to put its output. Blind injection works around that by turning the query into a series of yes/no questions. You cannot read the password directly, but you can ask "is the first character an `a`?" and phrase that question so the answer changes something you *can* see, such as whether any results come back at all. One character at a time, those yes/no answers rebuild the secret.

**How the exploit works.** The script asks the database about one character of the admin password at a time:

```sql
' AND 1=0 OR (SUBSTR((SELECT password FROM users WHERE username='admin'), 1, 1) = 'a') --
```

The `1=0` on the left kills the app's own search so that whether anything shows up depends purely on the injected comparison. `SUBSTR(..., 1, 1)` pulls out a single character of the password and tests it against a guess. If the guess is right, the page returns results; if it is wrong, it returns none. That difference, results versus no results, is the entire signal.

The script sweeps every candidate character at each position across its 73-character set. On average it finds each character about halfway through the set, so recovering an eight-character password costs roughly `8 × 73 / 2`, around 290 requests. Slower than UNION, but it needs nothing on the page except the presence or absence of a single result.

**The fix.** Identical to attack 1. Parameterized ORM queries mean there is no place for the `AND`/`OR`/`SUBSTR` structure to take hold, so the yes/no channel never opens. The comparison gets searched for as literal text and the page behaves the same no matter what the attacker guesses.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 3. SQL Injection, Time-based Blind

> Script: `sqli_time.py` · Endpoint: `/search` · Severity: Critical

**What it is.** This is blind injection taken one step further, for the case where not even the result count is visible. When the page gives back nothing you can observe, there is still one channel left: how long the server takes to answer. If you can make the database stall on a "true" answer and respond instantly on a "false" one, the response time itself becomes the yes/no signal.

**How the exploit works.** SQLite has no `SLEEP()` function, so the script manufactures a delay by forcing the database to do pointless heavy work:

```sql
CASE WHEN (condition) THEN length(randomblob(50000000)) ELSE 0 END
```

When the condition is true, SQLite allocates fifty megabytes of random data in memory, which takes a few hundred milliseconds. When it is false, it returns zero immediately. The script first calibrates by measuring a normal response against a forced-slow one, sets a threshold in between, and then extracts the password character by character exactly as the boolean version does, except that now a slow reply means "yes" and a fast reply means "no."

**The fix.** Again identical. With parameterized queries there is no injection point for the `CASE` expression, so the attacker can never attach the deliberate delay to the query. One fix, parameterized queries, closes all three SQL injection variants at once, because they all exploit the same single flaw.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 4. OS Command Injection

> Script: `cmdi.py` · Endpoint: `/ping` · Severity: Critical

**What it is.** Command injection is SQL injection's more dangerous cousin. Instead of smuggling input into a database query, the input is smuggled into a command the server runs on its own operating system. If an app builds a shell command out of text a user supplied and then hands that string to a shell, the user can use the shell's own punctuation, characters like `;`, `|`, and `&&`, to append commands of their own. At that point the attacker is no longer bending one feature; they are running programs on the server as whatever account the app runs under.

<details>
<summary><b>The flaw here</b></summary>

```python
cmd = f"ping -c 2 {host}"
subprocess.run(cmd, shell=True, capture_output=True, text=True)
```

The hostname goes straight into the command string, and `shell=True` means the finished string is handed to `/bin/sh` to interpret. The shell was built to read punctuation as instructions, so every metacharacter in the hostname is now live.

</details>

**How the exploit works.** The script tries seven different ways of chaining a second command onto the ping, because different shells and contexts accept different syntax:

| Technique | Payload | What the shell does |
|---|---|---|
| Semicolon | `127.0.0.1; whoami` | Runs the second command after the first, unconditionally |
| AND | `127.0.0.1 && cat /etc/passwd` | Runs the second command only if the ping succeeded |
| OR | `invalid \|\| whoami` | Runs the second command only if the ping failed |
| Pipe | `127.0.0.1 \| whoami` | Feeds the ping's output into the second command |
| Newline | `127.0.0.1\nwhoami` | Treats the line break as a command separator |
| Subshell | `$(whoami)` | Substitutes the inner command's output in place |
| Backticks | `` `whoami` `` | The older form of the same substitution |

Once any of these lands, the script moves from proof to real reconnaissance. It collects the current user, hostname, OS, and network configuration, reads sensitive files such as `/etc/passwd` and the app's own `app.py`, writes a marker file to prove it can create data, and checks which useful tools are installed (`curl`, `wget`, `python3`, `gcc`, `nc`). That last check matters, because it is how an attacker decides whether a reverse shell is feasible. This is the key difference between command injection and the file-reading attacks further down: LFI can only read, while command execution lets the attacker read, write, run programs, pull in new tools, and open an interactive foothold.

**The fix.** The secure version closes the hole twice over. First, it validates the hostname against a strict whitelist, `re.match(r'^[a-zA-Z0-9._-]+$', host)`, which rejects anything carrying a shell metacharacter before the command is ever assembled. Second, and more fundamentally, it stops using a shell at all: `subprocess.run(["ping", "-c", "2", host], shell=False)`. Passing the command as a list means the hostname is delivered to `ping` as a single literal argument. Even a value like `127.0.0.1; whoami` is handed over whole, so `ping` simply tries to resolve that entire absurd string as a hostname and fails harmlessly. The regex is defense in depth; `shell=False` is the real cure.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 5. Path Traversal / Local File Inclusion (LFI)

> Scripts: `credential_dump.py`, `session_forgery.py`, `lfi_to_rce.py` · Endpoint: `/download` · Severity: Critical

**What it is.** A path traversal flaw lets an attacker step outside the folder an app meant to confine them to. Many apps take a filename from the user and read it out of some fixed directory. If the app joins the two paths without checking the result, the user can supply `../` sequences, where `..` means "go up one level", to climb out of that directory and reach any file the server process is allowed to open. "Local file inclusion" is the same idea seen from the attacker's side: the ability to pull arbitrary local files into the response.

<details>
<summary><b>The flaw here</b></summary>

```python
base_dir = os.path.join(os.path.dirname(__file__), 'static', 'files')
file_path = os.path.join(base_dir, filename)
with open(file_path, 'r') as f:
    content = f.read()
```

`os.path.join` only concatenates path pieces; it does nothing to stop `../`. So a `filename` of `../../../etc/passwd` resolves right out of `static/files/` and up to the root of the filesystem. On top of that, the endpoint's error messages print the full server-side path, which quietly maps out the directory layout for the attacker.

</details>

**How the exploit works.** On its own, LFI just reads files. What makes it critical here is which files it reaches and what each one unlocks:

| Payload | What it leaks | Chained by |
|---|---|---|
| `../../app.py` | The hardcoded `SECRET_KEY`, the database URI, and all route logic | `session_forgery.py` |
| `../../instance/notes.db` | The entire SQLite database, every user and every note | `credential_dump.py` |
| `../../etc/passwd` | System usernames and home directories | `lfi_to_rce.py` |
| `../../etc/machine-id` | A machine identifier used in the Werkzeug PIN | `lfi_to_rce.py` |
| `../../proc/self/cgroup` | Container and cgroup details used in the PIN | `lfi_to_rce.py` |
| `../../sys/class/net/eth0/address` | The MAC address used in the PIN | `lfi_to_rce.py` |

Three separate scripts turn this single read primitive into something far worse by combining it with other weaknesses:

- `credential_dump.py` downloads the database file and reads out plaintext passwords.
- `session_forgery.py` reads `app.py`, lifts the secret key, and forges an admin session cookie.
- `lfi_to_rce.py` reads the machine files that feed the debug PIN and parlays that into full remote code execution.

**The fix.** The secure version resolves the requested path to its real absolute location with `os.path.realpath()`, which collapses every `../` down to where it actually points, and then checks with `startswith()` that the result still sits inside the allowed directory. Anything that escaped gets rejected with a flat `403`, and file delivery is handed to Flask's `send_from_directory()`, which is built for exactly this and refuses to serve outside its root. Error messages become generic, so the directory structure stops leaking.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 6. Server-Side Request Forgery (SSRF)

> Script: `ssrf.py` · Endpoint: `/preview` · Severity: High

**What it is.** SSRF is an attack where you make the server fetch a URL on your behalf. Normally that sounds harmless, but the server sits in a trusted position: it can reach internal addresses, firewalled services, and cloud metadata endpoints that you, on the outside, cannot. If an app will fetch any URL you hand it, you can borrow the server's network position and point it inward, turning it into a proxy for places you were never meant to touch.

**How the exploit works.** The preview endpoint fetches whatever URL it is given, with no checks, while also forwarding the user's session cookie and following redirects. The script works through the consequences in stages:

| Stage | Technique | Impact |
|---|---|---|
| Internal access | `http://127.0.0.1:5000/notes` | Reaches endpoints as if from localhost, past any external firewall |
| SSRF into LFI | `http://127.0.0.1:5000/download?file=../../etc/passwd` | Makes the server exploit its own path traversal |
| SSRF into SQLi | `http://127.0.0.1:5000/search?q=' UNION SELECT ...` | Makes the server deliver injection payloads to itself |
| Port scan | `http://127.0.0.1:{22,3306,6379,...}/` | Maps internal services that are invisible from outside |
| Cloud metadata | `http://169.254.169.254/latest/meta-data/iam/` | Attempts to read cloud credentials, the technique behind the Capital One breach |

The forwarded cookie makes everything worse, because the internal requests arrive already authenticated as the victim. The server is not just reaching inward; it is reaching inward *as a logged-in user*.

**The fix.** The secure version runs every requested URL through an `is_ssrf_safe()` check before fetching anything. It resolves the hostname to an IP first, then tests that IP against the private ranges, loopback, and link-local addresses using Python's `ipaddress` module (`is_private`, `is_loopback`, `is_link_local`), which also blocks the `169.254.169.254` metadata address. Resolving before checking is what defeats DNS rebinding, where a name points somewhere safe at check time and somewhere internal a moment later. Only `http` and `https` are allowed, the session cookie is never forwarded, redirects are not followed, and the response is capped at 50 KB so a huge target cannot be used to exhaust memory.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 7. Session Cookie Forgery

> Script: `session_forgery.py` · Target: `SECRET_KEY` and Flask sessions · Severity: Critical

**What it is.** Flask stores session data in a cookie that it signs, but does not encrypt, with the application's secret key. The signature is there to prove the cookie has not been tampered with: the server trusts the cookie because only it knows the key used to sign it. The whole scheme rests on that key staying secret. If an attacker learns it, they can mint cookies that carry any contents they like and sign them so the server accepts them as genuine. No password is involved, because the password was never what the server was checking.

**How the exploit works.** This app hardcodes `SECRET_KEY = 'super-secret-key-123'`, so the chain is short:

1. Register a throwaway account to get a working session going.
2. Read `app.py` through the LFI hole (attack 5) and pull the secret key out of the source.
3. Use Flask's own `SecureCookieSessionInterface` to build and sign a cookie carrying `{logged_in: True, username: 'admin'}`.
4. Send that cookie and arrive as the admin, with no password ever entered.

The script also forges a cookie for a user that does not exist, `ghost_user`, and the server still accepts it, because the login check in `before_request` only asks whether `logged_in` is set, never whether the username is real.

This is worse than a stolen password in a specific way: resetting the victim's password does nothing to stop it, since the attacker was never using the password. They simply sign a fresh cookie. The only true remedy is rotating the secret key, which invalidates every outstanding session and logs out every user at once.

**The fix.** The secure version generates the key at startup from `secrets.token_hex(32)`, which is 256 bits of randomness, and prefers an environment variable where one is supplied. There is nothing guessable left, and nothing to find even if an attacker reads the source, since the file only shows a call to `os.environ.get(...)` rather than a literal value. The underlying LFI is fixed as well, so the source cannot be read in the first place.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 8. Werkzeug Debug PIN to RCE

> Scripts: `werkzeug_pin_calc.py`, `lfi_to_rce.py` · Target: the debug console · Severity: Critical

**What it is.** Flask's development server, Werkzeug, has a feature where an unhandled exception opens an interactive Python console right in the browser, so a developer can poke at the crashed request. That console runs arbitrary Python on the server, which is exactly as dangerous as it sounds, so Werkzeug guards it with a PIN. The catch is that the PIN is not random. It is derived from a handful of machine and installation values, and if an attacker can read those values, they can compute the same PIN the server did.

**How the exploit works.** The PIN is built from these inputs, and every one of them is reachable here:

| Value | Source | How it is obtained |
|---|---|---|
| Username | The stack trace | Trigger a crash via `/debug_test` |
| `flask.app` / `Flask` module name | Fixed | Always the same string |
| Flask install path | The stack trace | Shown in the traceback |
| MAC address | `/sys/class/net/<iface>/address` | Read via LFI |
| Machine ID | `/etc/machine-id` | Read via LFI |
| Cgroup info | `/proc/self/cgroup` | Read via LFI |

`werkzeug_pin_calc.py` reimplements Werkzeug's own SHA-1 PIN algorithm locally, so once the inputs are known the PIN falls out of a quick calculation. `lfi_to_rce.py` runs the full chain without a human in the loop: register, trigger the crash to get the console and leak the trace values, read the machine files over LFI, compute the PIN, unlock the console, and run `os.popen('whoami')` to confirm code execution.

What makes this a good teaching case is that neither ingredient is enough alone. With `debug=True` but no LFI, the PIN keeps the console locked. With LFI but `debug=False`, there is no console to unlock. It is only the two together that produce complete control of the server.

**The fix.** The secure version runs with `debug=False` and deletes the deliberate crash endpoints, so there is no interactive console to attack and no traceback to leak values from. The LFI that fed the PIN is closed too, which means even if the console somehow existed, its inputs would be out of reach.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 9. Stored Cross-Site Scripting (XSS)

> Payloads: `xss_1_alert.md` through `xss_4_phishing.md` · Endpoint: `/notes/<id>` · Severity: High

**What it is.** Cross-site scripting is the injection of attacker-controlled JavaScript into a page that other people view, so that their browsers run it as if it came from the site itself. The *stored* kind is the most serious, because the payload is saved on the server (here, inside a note) and then served to everyone who opens it, with no action required from the victim beyond visiting a normal-looking page. Since the script runs in the victim's session, it can do anything the victim could do.

**The flaw here.** The note editor renders markdown to HTML, and the markdown library passes raw HTML tags through untouched. The template then outputs that HTML with `{{ content|safe }}`, and the `|safe` filter is an explicit instruction to Jinja2 to skip the escaping that would normally neutralize tags. A note containing `<script>alert('XSS')</script>` is therefore rendered as a live script element rather than as visible text.

**How the exploit works.** Four payloads are included, each a step up in intent:

| Note | Attack | What it does |
|---|---|---|
| `xss_1_alert` | Proof of concept | Pops an `alert('XSS')` to confirm scripts run |
| `xss_2_cookie` | Cookie theft | An invisible image tag ships `document.cookie` off to the attacker's server |
| `xss_3_defacement` | Keylogger and phishing | Replaces the page with a fake login form and records keystrokes |
| `xss_4_phishing` | Self-propagating worm | Creates new notes carrying the same payload and hijacks the clipboard |

The cookie theft in `xss_2` works only because the app sets `SESSION_COOKIE_HTTPONLY = False`, which leaves the session cookie readable from JavaScript. The worm in `xss_4` is the most instructive one, because it shows how a single stored payload can spread itself through the note system without the attacker lifting a finger after the first injection.

**The fix.** The secure version sanitizes note content with `bleach.clean()` against a whitelist of safe tags. Formatting such as `<h1>`, `<p>`, `<code>`, `<a>`, and `<table>` survives, while anything executable (`<script>`, `<iframe>`, `onerror=` and the like) is stripped before the note is ever stored or shown. A Content-Security-Policy header of `script-src 'self'` stands behind that as a second layer, refusing inline script even if something slipped past the sanitizer, and `HttpOnly=True` means that even a successful injection cannot read the session cookie.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 10. Cross-Site Request Forgery (CSRF)

> Attacker pages: `csrf_attacker_site.html`, `csrf_newsletter.html` · Targets: `/change_password`, `/delete_note`, `/add_note` · Severity: High

**What it is.** CSRF abuses the fact that browsers attach a site's cookies to every request aimed at that site, no matter which page triggered the request. If a sensitive action can be performed by a simple, predictable request, then a completely unrelated website the victim happens to visit can fire that request in the background. The victim's browser dutifully includes their session cookie, and the target site, seeing a valid session, carries out an action the victim never intended.

**The flaw here.** The password change accepts its new value from a GET query string, with no CSRF token and no check of the current password:

```
GET /change_password?new_password=hacked
```

That makes the attack as simple as a single image tag on any page:

```html
<img src="http://127.0.0.1:5000/change_password?new_password=hacked">
```

The victim's browser tries to load the "image", which sends the GET request along with the session cookie, because the app sets `SameSite=None`, and the password changes without a sound. The browser does not care that the response is not actually an image; by the time it finds out, the request has already been delivered. The two attacker pages dress this up: `csrf_attacker_site.html` auto-submits hidden forms that change the password, delete notes, and plant XSS payloads, while `csrf_newsletter.html` hides the same thing behind what looks like a newsletter signup.

**The fix.** The secure version adds Flask-WTF's `CSRFProtect`, which plants a secret, per-session token in every form and rejects any POST that does not carry the matching token, so a third-party page cannot forge a valid request. State-changing actions are moved to POST only, a password change now requires the current password, and the cookie is set to `SameSite=Lax`, which tells the browser not to attach it to cross-site requests in the first place.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 11. Open Redirect

> Script: `open_redirect.py` · Endpoint: `/login?next=` · Severity: Medium

**What it is.** An open redirect is a page that will forward a visitor to any destination named in a URL parameter, without checking where it points. On its own it steals nothing, but it is a superb delivery vehicle for phishing, because the link the victim clicks genuinely belongs to a site they trust. They start on the real domain, and only afterward are they bounced somewhere else, often without noticing the address changed.

**The flaw here.** After a successful login, the app redirects to whatever sits in the `?next=` parameter with no validation at all. An attacker crafts a link like:

```
http://your-site.com/login?next=http://evil.com/fake-login
```

The victim sees the legitimate domain, logs in as normal, and is then sent to a phishing page showing a "session expired" message. They re-enter their credentials, this time straight into the attacker's server.

**How the exploit works.** The script probes eight encodings, because naive validators tend to block the obvious form and miss the rest:

| Technique | Payload | Why it slips through |
|---|---|---|
| Direct | `http://evil.com` | No validation exists at all |
| Protocol-relative | `//evil.com` | The browser supplies the current protocol |
| Backslash | `/\evil.com` | Some parsers read this as a hostname |
| @ trick | `http://legit.com@evil.com` | Everything before `@` is treated as credentials, so the browser goes to `evil.com` |
| Encoded dot | `http://evil%2Ecom` | The encoded `.` dodges a plain string match |
| Tab injection | `http://evil\t.com` | An embedded tab confuses the validator |
| Double encoding | `http%3A%2F%2Fevil.com` | Survives a check that only decodes once |
| Path confusion | `http://legit.com%2F@evil.com` | Mixes the `@` and encoding tricks to break the parser |

To make the demo self-contained, the script spins up its own HTTP server on port 8888 to host the phishing page, so no second terminal is needed.

**The fix.** The secure version parses the `next` value with `urlparse()` and rejects anything that carries a scheme or a network location, which rules out absolute URLs pointing elsewhere. It also catches the `//` and `/\` shortcuts, so only a relative path beginning with a single `/` is accepted. Separately, the login guard stores `request.path` rather than the full `request.url`, so the redirect target can never have been an external address to begin with.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 12. Brute Force and Username Enumeration

> Script: `brute_force.py` · Targets: `/register`, `/login` · Severity: Medium

**What it is.** Brute forcing is simply trying many credentials until one works, and it only pays off when the application does nothing to slow the attempts down. Username enumeration is its usual partner: any difference in how the app responds to a real account versus a made-up one lets an attacker separate valid usernames from noise before they spend a single guess on passwords. Narrowing the target list first makes the password stage far cheaper.

**How the exploit works.** The script runs in two phases:

1. **Enumerate usernames.** The registration endpoint answers "Username already taken" for names that exist and something else for names that do not. The script sends 92 common usernames from `wordlists/usernames.txt` and keeps whichever ones trigger that specific message, which gives it a confirmed list of real accounts.
2. **Brute force passwords.** For each confirmed account it tries the obvious mutations of the name first (`admin` becomes `admin123`, `Admin!`, `admin1`, `ADMIN`, `nimda`, and so on, 15 variations), then falls back to the full 217-entry `wordlists/passwords.txt`.

With no rate limit, no lockout, and no CAPTCHA, the script runs at hundreds of requests per second, and `admin / admin123` usually falls inside the first 50 tries.

**The fix.** The secure version returns a single generic "Registration failed" message, so the response no longer reveals which usernames exist. Flask-Limiter caps login at 5 attempts per minute and registration at 10 per minute per IP, which turns a seconds-long attack into one that would take years. Registration also enforces a minimum eight-character password and validates that usernames are alphanumeric.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

### 13. Credential Dump via Database Theft

> Script: `credential_dump.py` · Endpoint: `/download` plus `instance/notes.db` · Severity: Critical

**What it is.** This entry is less a separate flaw than a demonstration of how two ordinary mistakes combine into a disaster. One is the path traversal from attack 5, which lets an attacker read any file. The other is storing passwords in plaintext. Either alone is bad; together they mean a single file read hands over every account in one shot.

**How the exploit works.** The script downloads the SQLite database directly through the traversal hole (`/download?file=../../../instance/notes.db`), checks the first bytes for the `SQLite format 3` magic header to confirm it got the real file, saves it locally, opens it with the `sqlite3` module, and reads out every username and password in seconds. There is no cracking stage, because the passwords were never hashed.

The damage reaches past this one app. Because people reuse passwords, a plaintext dump here becomes a set of working logins for the same users' email, banking, and social accounts. And patching the traversal hole afterward does not undo it: the credentials that already walked out the door stay valid until each user changes them somewhere else.

**The fix.** The secure version stores only PBKDF2-SHA256 hashes with a unique random salt per user. A stolen database is now just a pile of hashes: the salts make precomputed rainbow tables useless, and even a weak password like `admin123` costs hours of per-account cracking instead of being readable on sight. The underlying LFI is closed as well, so the database file cannot be pulled out in the first place.

<div align="right"><a href="#attack-catalog">back to catalog</a> · <a href="#table-of-contents">top</a></div>

---

## The Secure Version

The `secure/` directory is the same application with a targeted fix for every vulnerability above. The fastest way to understand any single change is to diff the two `app.py` files and read the two lines side by side. A fuller writeup lives in `secure/markdowns/SECURITY_CHANGES.md`.

### What Changed

| Component | Vulnerable | Secure |
|---|---|---|
| `SECRET_KEY` | `'super-secret-key-123'` | `secrets.token_hex(32)`, or an environment variable |
| Passwords | Plaintext in the database | PBKDF2-SHA256 with a per-user salt |
| SQL queries | f-string interpolation | ORM, parameterized |
| Shell commands | `shell=True` with an f-string | `shell=False`, argument list, regex whitelist |
| File downloads | `os.path.join` only | `realpath` plus a `startswith` check plus `send_from_directory` |
| URL preview | No validation | DNS resolution, private-IP block, no cookies, no redirects, size cap |
| Redirect | No validation | `urlparse` with a scheme and netloc check |
| XSS | `\|safe` on raw markdown | `bleach.clean()` whitelist plus a CSP header |
| CSRF | No tokens, state changes over GET | Flask-WTF tokens, POST only, current password required |
| Rate limiting | None | 5 logins/min, 10 registrations/min |
| Cookies | `SameSite=None`, `HttpOnly=False` | `SameSite=Lax`, `HttpOnly=True` |
| Debug mode | `True` | `False`, crash endpoints removed |
| Errors | Full tracebacks and file paths | Generic messages |
| Notes | No ownership | Owner field with an ownership check on delete |

### New Dependencies

| Package | Why it is here |
|---|---|
| Flask-WTF | Generates and validates the CSRF token on every form |
| Flask-Limiter | Per-IP rate limiting, with in-memory storage |
| bleach | HTML sanitization against a tag and attribute whitelist |

### Security Headers

Every response in the secure version carries the following:

```
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; ...
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
```

### Verification

Run both versions, then point the same script at each port and watch the outcome flip:

```bash
# terminal 1: the vulnerable app
cd vulnerable && python3 app.py

# terminal 2: the secure app
cd secure && python3 app.py

# terminal 3: compare the two
python3 scripts/sqli_classic.py --target http://127.0.0.1:5000   # dumps every credential
python3 scripts/sqli_classic.py --target http://127.0.0.1:5001   # "Injection did not change results"

python3 scripts/brute_force.py --target http://127.0.0.1:5000    # cracks admin in seconds
python3 scripts/brute_force.py --target http://127.0.0.1:5001    # "Found: 0 valid usernames"

python3 scripts/lfi_to_rce.py --target http://127.0.0.1:5000     # reaches full RCE
python3 scripts/lfi_to_rce.py --target http://127.0.0.1:5001     # "LFI failed"
```

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## Project Structure

```
web_project/
├── README.md
│
├── vulnerable/                  # intentionally broken (port 5000)
│   ├── app.py                   # one instance of every OWASP vulnerability class
│   ├── models.py                # plaintext passwords
│   ├── requirements.txt
│   ├── templates/               # jinja2 templates (|safe filter, no CSRF tokens)
│   ├── static/                  # CSS, images, downloadable files
│   ├── scripts/                 # 13 automated exploit scripts
│   │   ├── sqli_classic.py      # UNION-based SQL injection
│   │   ├── sqli_blind.py        # boolean-based blind SQLi
│   │   ├── sqli_time.py         # time-based blind SQLi
│   │   ├── cmdi.py              # OS command injection
│   │   ├── credential_dump.py   # LFI into DB theft into plaintext passwords
│   │   ├── session_forgery.py   # LFI into SECRET_KEY into cookie forgery
│   │   ├── lfi_to_rce.py        # LFI into Werkzeug PIN into RCE
│   │   ├── werkzeug_pin_calc.py # standalone PIN calculator
│   │   ├── ssrf.py              # SSRF port scan and vuln chaining
│   │   ├── brute_force.py       # username enumeration and password brute force
│   │   ├── open_redirect.py     # redirect bypass and phishing server
│   │   ├── db.py                # database initializer
│   │   └── import_notes.py      # markdown note importer
│   ├── markdowns/               # note content and XSS payloads
│   │   └── hacklab/             # per-attack writeups (.md)
│   └── wordlists/               # username and password lists
│       ├── usernames.txt
│       └── passwords.txt
│
├── secure/                      # hardened version (port 5001)
│   ├── app.py                   # every vulnerability fixed
│   ├── models.py                # password hashing, note ownership
│   ├── requirements.txt         # adds flask-wtf, flask-limiter, bleach
│   ├── templates/               # CSRF tokens, no information leakage
│   ├── scripts/                 # the same scripts, used to verify the fixes
│   ├── markdowns/
│   │   └── SECURITY_CHANGES.md   # detailed fix documentation
│   └── ...
│
└── attacker_pages/              # standalone attacker HTML pages
    ├── csrf_attacker_site.html      # auto-submitting CSRF forms
    ├── csrf_newsletter.html         # CSRF disguised as a signup
    └── open_redirect_phishing.html  # fake login phishing page
```

<div align="right"><a href="#table-of-contents">back to top</a></div>

---

## Disclaimer

This project is for education only. Run it on your own machine, on a network you control. Do not use these tools or techniques against any system you do not own or do not have explicit written permission to test.

<div align="right"><a href="#table-of-contents">back to top</a></div>
