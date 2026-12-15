# F5 BIG-IP iRule: SSO cookie for the RD Web Access HTML5 web client

An iRule for F5 BIG-IP that gives users single sign-on to the **Remote Desktop Web Access HTML5 web client** (`/RDWeb/webclient/`) after they have authenticated to **APM** (for example with OAuth/OIDC, SAML or any other APM method).

APM never learns the user's Active Directory password when the user logs in with OAuth or SAML, so APM's own SSO features cannot fill in the RD Web login form. This iRule solves that by remembering the credentials the user typed **once**, in an encrypted, browser-bound cookie, and replaying them on later visits by filling in the login form of the web client automatically.

> **This iRule only works in combination with an APM access policy.** It needs an allowed APM session and a secret that the access policy puts in the session (see [Requirements](#requirements)). Without APM it does nothing.

---

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [How it works](#how-it-works)
  - [Overview](#overview)
  - [First login: capturing the credentials](#first-login-capturing-the-credentials)
  - [Later visits: automatic login](#later-visits-automatic-login)
  - [Decision flow for a request to the web client](#decision-flow-for-a-request-to-the-web-client)
  - [Sign out](#sign-out)
  - [Cookie format and key derivation](#cookie-format-and-key-derivation)
- [Installation](#installation)
- [Configuration](#configuration)
- [Security considerations](#security-considerations)
- [Log messages and troubleshooting](#log-messages-and-troubleshooting)
- [Limitations](#limitations)
- [Why the real password must be injected](#why-the-real-password-must-be-injected)

---

## What it does

- Captures the login POST (`/RDWeb/Pages/en-US/login.aspx`) when a user logs in manually and stores it in a cookie (`SSOCRED`) that is **encrypted and authenticated**, and **bound to a fingerprint of the browser**.
- On later visits to `/RDWeb/webclient/`, and only when the user has an allowed APM session, it decrypts the cookie on the BIG-IP and injects a small script into the web client page. The script fills in the login fields and clicks **Sign in**, exactly like a user would.
- When the automatic login is rejected (for example after a password change) the cookie is removed, so the BIG-IP does not keep retrying an old password (which could lock the account).
- When the user clicks **Sign out** in the web client, the RD Web session is closed normally and the APM session is ended by redirecting the browser to `/vdesk/hangup.php3`.

## Requirements

| Requirement | Why |
|---|---|
| Virtual server with an **APM access profile** | The iRule uses `ACCESS::session` commands and only acts for a session that is in the *allowed* state. |
| An access policy that sets a **secure session variable** `session.custom.master_key` to a fixed **64 character hex string** (32 bytes) | Root secret for all keys. It has to be the same value for every session, because the cookie must stay usable in later APM sessions. See [Installation](#installation). |
| HTTP profile and **client SSL profile** on the virtual server | The iRule reads and rewrites HTTP, and the cookie is set with the `Secure` flag. |
| RD Web Access with the HTML5 web client, login form posting `DomainUserName` and `UserPass` to `/RDWeb/Pages/en-US/login.aspx` | The iRule parses and replays this POST. A successful login is recognised by a `302` response that sets `TSWAAuthHttpOnlyCookie`. |
| Browsers with JavaScript enabled | The login form is filled in by an injected script. |

## How it works

### Overview

```mermaid
flowchart LR
    U["Browser"] -->|"1. HTTPS"| V["BIG-IP virtual server<br/>APM access profile + this iRule"]
    V -->|"2. authenticate"| A["APM auth<br/>OAuth / SAML / ..."]
    V -->|"3. proxied traffic"| R["RD Web Access<br/>/RDWeb/webclient/"]
    V -. "secure session variable<br/>session.custom.master_key" .-> V
    U -. "SSOCRED cookie<br/>encrypted + fingerprint-bound" .-> V
```

The iRule has four jobs:

1. **Capture**: store a manual login in the `SSOCRED` cookie.
2. **Replay**: inject the auto-login script into the web client page.
3. **Protect**: stop retrying credentials that no longer work.
4. **Sign out**: end the APM session after the RD Web sign out.

### First login: capturing the credentials

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant R as RD Web Access

    B->>F: GET /RDWeb/webclient/ (APM session allowed, no SSOCRED cookie)
    F->>R: GET /RDWeb/webclient/
    R-->>B: Web client with login screen
    Note over B: User types username and password
    B->>F: POST /RDWeb/Pages/en-US/login.aspx (DomainUserName, UserPass)
    Note over F: iRule reads the body, derives the key from the<br/>master key and the browser fingerprint,<br/>and seals the body into a cookie value
    F->>R: POST /RDWeb/Pages/en-US/login.aspx (unchanged)
    R-->>F: 302 + TSWAAuthHttpOnlyCookie
    F-->>B: 302 + Set-Cookie: SSOCRED=iv.ciphertext.mac
```

The cookie is only set when RD Web accepted the login (`302` with `TSWAAuthHttpOnlyCookie`). A manual login always refreshes the cookie, so a changed password is picked up automatically.

### Later visits: automatic login

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant R as RD Web Access

    B->>F: GET /RDWeb/webclient/ (Cookie: SSOCRED, Sec-Fetch-Mode: navigate)
    Note over F: Unseal cookie (fingerprint, MAC, age).<br/>Loop guard: not twice within 15 s per APM session.
    F->>R: GET /RDWeb/webclient/ (Accept-Encoding removed)
    R-->>F: HTML of the web client
    Note over F: Insert auto-login script before the closing body tag
    F-->>B: HTML + script (Cache-Control: no-store)
    Note over B: Script finds the username and password fields,<br/>fills them in and clicks Sign in
    B->>F: POST /RDWeb/Pages/en-US/login.aspx (real credentials)
    F->>R: POST /RDWeb/Pages/en-US/login.aspx
    R-->>F: 302 + TSWAAuthHttpOnlyCookie
    F-->>B: 302 (web client continues as for a manual login)
```

The login POST is sent by the web client itself, so the web client has the same internal state as after a manual login. This matters for starting apps and desktops, see [Why the real password must be injected](#why-the-real-password-must-be-injected).

### Decision flow for a request to the web client

```mermaid
flowchart TD
    S["GET /RDWeb/webclient/<br/>(browser navigation)"] --> C1{"SSOCRED cookie<br/>present?"}
    C1 -- no --> N["Normal login screen"]
    C1 -- yes --> C2{"APM session allowed<br/>and master key available?"}
    C2 -- no --> N
    C2 -- yes --> C3{"Cookie valid?<br/>fingerprint, MAC, age,<br/>username and password present"}
    C3 -- no --> N
    C3 -- yes --> C4{"Auto-login already done<br/>in the last 15 s<br/>for this APM session?"}
    C4 -- yes --> N
    C4 -- no --> I["Inject auto-login script<br/>and mark next login POST as automatic"]
    I --> P["Browser POSTs the login"]
    P --> OK{"RD Web answers<br/>302 + auth cookie?"}
    OK -- yes --> D["Logged in"]
    OK -- no --> X["Delete SSOCRED cookie<br/>user logs in manually"]
```

The 15 second guard prevents loops: if the web client shows its login screen again right after an automatic login, the iRule leaves it alone.

### Sign out

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant R as RD Web Access

    B->>F: AJAX /RDWeb/Pages/en-US/logoff.aspx
    Note over F: Remember "signed out" for this APM session (60 s)
    F->>R: /RDWeb/Pages/en-US/logoff.aspx
    R-->>F: RD Web session closed
    F-->>B: Response (optionally also deletes SSOCRED)
    B->>F: GET /RDWeb/webclient/ (page navigation)
    Note over F: "Signed out" mark found, so no auto-login
    F-->>B: 302 /vdesk/hangup.php3
    B->>F: GET /vdesk/hangup.php3
    Note over F: APM ends the session
```

By default the `SSOCRED` cookie is kept, so the next APM login signs the user in to RD Web again without typing a password. Set `static::ssoc_logoff_clear_cookie` to `1` to remove the cookie on sign out as well. What the user sees after the hangup depends on your APM configuration, and on whether the identity provider still has an active session.

### Cookie format and key derivation

```mermaid
flowchart TD
    M["master key<br/>session.custom.master_key<br/>(32 bytes, from the access policy)"] --> K
    FP["Browser fingerprint<br/>User-Agent without digits and dots<br/>+ Accept-Language<br/>+ sec-ch-ua-platform"] --> H["SHA-256"] --> K["HMAC-SHA256<br/>derived key"]
    B["Original login POST body<br/>base64 + timestamp"] --> E["AES-256-CBC<br/>random 16 byte IV"]
    K --> E
    E --> MAC["HMAC-SHA256 over iv.ciphertext"]
    K --> MAC
    E --> OUT["SSOCRED = base64(iv) . base64(ciphertext) . base64(mac)"]
    MAC --> OUT
```

- The MAC is verified **before** anything is decrypted.
- The cookie is rejected when the fingerprint differs, the MAC does not match, the format is unexpected or the cookie is older than `static::ssoc_maxage`.
- The cookie is set with `Secure; HttpOnly; SameSite=Lax; Path=/` and `Max-Age` equal to `static::ssoc_maxage`.
- The whole login body is stored (and not only the username and password), so any extra form fields stay intact. Bodies larger than `static::ssoc_max_body` bytes are not stored, to stay under the 4 KB cookie limit.

## Installation

1. **Create the master key.** Generate 32 random bytes as hex, for example:

   ```
   openssl rand -hex 32
   ```

2. **Set it in the access policy.** After the authentication steps and before the *Allow* ending, add a **Variable Assign** that assigns the 64 character hex string to the **secure** session variable `session.custom.master_key`. The value must be identical for all sessions and all BIG-IP devices that serve the same users (an HA pair, for example). Treat it as a secret. Changing it invalidates every existing `SSOCRED` cookie, so users log in manually once.

3. **Create the iRule** with the contents of the iRule file in this repository and attach it to the virtual server that publishes RD Web Access. The virtual server needs the APM access profile, an HTTP profile and a client SSL profile.

4. **Adjust the configuration** in `RULE_INIT` if your URLs differ (see below). Keep `static::ssoc_debug` at `1` while testing and set it to `0` when everything works.

5. **Test**: open `/RDWeb/webclient/` in a fresh APM session, log in manually once, close the browser, then open the web client again in a new APM session. The login should happen automatically.

## Configuration

All settings are in the `RULE_INIT` event.

| Variable | Default | Meaning |
|---|---|---|
| `static::ssoc_cname` | `SSOCRED` | Name of the SSO cookie. |
| `static::ssoc_maxage` | `2592000` | Cookie lifetime in seconds (30 days). Counted from the last manual login. |
| `static::ssoc_login_uri` | `/RDWeb/Pages/en-US/login.aspx` | URI the web client posts its credentials to. |
| `static::ssoc_logoff_uri` | `/RDWeb/Pages/en-US/logoff.aspx` | URI called by the **Sign out** button. |
| `static::ssoc_hangup_uri` | `/vdesk/hangup.php3` | APM URI that ends the session. |
| `static::ssoc_start_paths` | `/rdweb/webclient/`, `/rdweb/webclient/index.html` | Lower-case paths that trigger the auto-login. |
| `static::ssoc_auth_cookie` | `TSWAAuthHttpOnlyCookie` | Cookie that RD Web sets after a successful login. |
| `static::ssoc_user_field` | `DomainUserName` | Name of the username field in the login POST. |
| `static::ssoc_pass_field` | `UserPass` | Name of the password field in the login POST. |
| `static::ssoc_auto_ttl` | `30` | Seconds the "next login POST is automatic" mark stays valid. |
| `static::ssoc_loop_ttl` | `15` | Minimum seconds between two auto-logins per APM session (loop guard). |
| `static::ssoc_logoff_ttl` | `60` | Seconds after the RD Web sign out in which the next page navigation redirects to the APM hangup. |
| `static::ssoc_logoff_clear_cookie` | `0` | `1` also deletes the SSO cookie on sign out. |
| `static::ssoc_max_body` | `1500` | Maximum size of a login body that is stored in the cookie. |
| `static::ssoc_debug` | `1` | `1` logs to `/var/log/ltm` (facility `local0`). No passwords are logged, only field names and lengths. |

The iRule also uses these `table` subtables, all with short timeouts and keyed by APM session ID: `ssoc_recent`, `ssoc_auto` and `ssoc_logoff`.

## Security considerations

Read this before you use it. The design trades some convenience against risk, and you should decide whether that suits your environment.

- **The user's password is stored in a cookie** on the user's computer. It is encrypted with AES-256-CBC and authenticated with HMAC-SHA256, and it can only be decrypted on the BIG-IP, using the master key from the access policy. The cookie is useless without that key.
- **The browser fingerprint is not a secret.** User-Agent, language and platform can be copied by an attacker. The fingerprint stops casual reuse of a stolen cookie in another browser, but the real protection is that decryption needs an **allowed APM session** (the user has authenticated to your identity provider) *and* the master key.
- **The real password is sent to the browser in the injected script.** The web client needs the real password in its login form (see below), so the page contains it in clear text for a moment, and it is visible in the browser's developer tools. It is delivered only to a browser with a valid APM session, a valid cookie and a matching fingerprint, over TLS, with `Cache-Control: no-store`, and at most once per 15 seconds per APM session. A user can read their own password this way, just as they could when typing it. Any script injection (XSS) in the published site would be more serious than usual, so keep the site patched.
- **Protect the master key.** Everyone who has it, together with a cookie, can decrypt the stored login. Limit who can read the access policy and the BIG-IP configuration. Rotate it to invalidate all cookies.
- **Shared or public computers.** Do not use this on computers that several people use with the same browser profile. Everyone who can start that browser with the same fingerprint and pass your APM authentication gets the same RD Web login. Set `static::ssoc_maxage` lower, or disable the iRule for such users.
- **The same derived key is used for encryption and for the MAC.** That is acceptable for this purpose, but separate keys for each would be cleaner.
- **Account lockout.** A rejected automatic login deletes the cookie, so the BIG-IP does not repeat a wrong password on every visit.
- **Use HTTPS only.** The cookie has the `Secure` flag. Do not publish the site over plain HTTP.
- **Sensitive data in logs.** Debug logs contain no credentials, but they do contain paths, cookie names and field names. Switch debug logging off in production.

## Log messages and troubleshooting

With `static::ssoc_debug 1` the iRule logs to `/var/log/ltm`. All lines start with `ssoc:`.

| Log message | Meaning |
|---|---|
| `GET webclient: had_cookie=... tswa=...` | A request for the web client was seen, and whether the SSO cookie and the RD Web auth cookie were present. |
| `GET webclient: no master key / no allowed session` | The APM session is not allowed, or `session.custom.master_key` is missing or not 64 hex characters. Check the access policy. |
| `GET webclient: cookie not usable` | The fingerprint, MAC, age or format is wrong. The cookie is replaced at the next manual login. |
| `GET webclient: auto-login already done in the last 15 s` | The loop guard triggered. This is normal if you reload quickly. |
| `GET webclient: will inject auto-login script` | The auto-login starts. |
| `webclient response: CSP present=1` | The page has a Content-Security-Policy that may block the inline script. |
| `webclient response: no injection (...)` | The page was not plain HTML (status, content type or encoding). |
| `webclient response: auto-login script injected (body marker found=1)` | The script was added to the page. |
| `POST login: ... auto=1` | The login POST that follows was sent by the injected script. |
| `POST login: cookie prepared, fields=...` | A manual login was captured and the cookie will be set once RD Web accepts it. |
| `login response: status=302 ok=1 auto=...` | RD Web accepted the login. |
| `login response: ... ok=0 auto=1` | The automatic login was rejected. The SSO cookie is removed and the user has to log in manually. |
| `logoff: RDWeb sign out seen` | The **Sign out** call was seen. |
| `logoff: page navigation after sign out ..., redirecting to /vdesk/hangup.php3` | The APM session is being ended. |

In the **browser console** the script logs lines that start with `ssoc:`: the input fields it found, whether the values were accepted, and which button it clicked.

Typical problems:

- **The login screen stays visible and nothing is logged on the BIG-IP.** Check that the path of the web client is in `static::ssoc_start_paths` and that the cookie is present (`had_cookie=1`).
- **The script runs but the fields stay empty.** The web client UI has changed. Look at the `candidates:` line in the browser console and adjust the field detection in `static::ssoc_js`.
- **Starting an app or desktop fails with `WebSocket closed with code: 1006`.** The web client did not get the real password in its login form. Make sure the script fills in the real password.
- **Sign out shows the login screen and logs in again.** The `logoff:` lines are missing. Check `static::ssoc_logoff_uri` and whether the sign out request passes through this virtual server.

## Limitations

- The auto-login depends on the **structure of the web client page**. The script picks the first visible password field, the visible text field just before it (preferring names that look like a username), and the **Sign in** button (`type=submit` first, then by text such as `sign`, `log`, `aanmeld` and `inlog`). A major UI change by Microsoft can require changes.
- The iRule removes `Accept-Encoding` from the request for the web client page so that it can edit the HTML. This costs some compression for that one page.
- Only pages up to 1 MB are edited.
- The cookie holds one set of credentials per browser. A second user in the same browser profile overwrites it at the next manual login.
- The loop guard blocks a second automatic login for 15 seconds per APM session. After a sign out and quick re-login you may have to type the password once.
- A user who signs in to RD Web while the RD Web auth cookie is still valid is not handled specially. The web client shows its normal login screen when it wants one, and the iRule logs in automatically when it can.
- Tested against the RD Web Access HTML5 web client with the field names `DomainUserName` and `UserPass`. Other versions or customisations may differ.

## Why the real password must be injected

An earlier design kept the real password away from the browser. The script put a random **placeholder** in the password field and the BIG-IP swapped it for the real password inside the login POST. RD Web accepted that login, but starting an application or desktop failed with `WebSocket closed with code: 1006`.

The explanation that fits what was observed: the web client keeps the credentials from the login form in its own memory and uses them again when it opens the connection to the session host (through RD Gateway). The BIG-IP could only replace the password in the single login POST, so the web client kept the placeholder and the later connection was rejected. With the real password in the form, the web client has the correct credentials and applications start normally.

This is a conclusion from observed behaviour and not from the source code of the web client.
