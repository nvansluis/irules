# F5 APM Credential-Cookie SSO (iRule)

An iRule for F5 BIG-IP APM that gives users single sign-on to a web application whose login form still asks for a username and password **after** the user has already authenticated through OAuth (or any other method that does not give APM the password).

The first time a user logs in to the application manually, the iRule stores the credentials in an **encrypted, device-bound cookie**. On later visits the iRule logs the user in automatically. The browser only ever sees one-time placeholders, never the real username and password.

> **Tailored to PHP applications.** This iRule is written for a web page that handles its login with a classic PHP form and `session_start()`. It decides whether a login succeeded by looking for the PHP session cookie (`PHPSESSID`) in a `302` response. For any other authentication mechanism the iRule has to be changed before it will work. See [Other authentication mechanisms](#other-authentication-mechanisms).

> **Read the security section before using this in production.** Storing credentials in a cookie, even an encrypted one, is a trade-off. See [Security model and limitations](#security-model-and-limitations).

---

## Why this exists

With OAuth/OIDC in front of an application, APM never sees the user's password, so APM's own SSO methods (Forms, Basic, NTLM, Kerberos delegation, credential mapping) have no password to replay. If the backend application insists on its own username/password login page, users have to type their credentials on every new session.

This iRule closes that gap:

1. The user logs in once, manually, on the application's own login page.
2. The F5 captures the credentials from that login POST and stores them in an encrypted cookie.
3. Next time, the F5 replays them for the user, without the plaintext ever reaching the browser.

If your application supports a better mechanism (SAML, OIDC directly, Kerberos constrained delegation, header-based authentication, a proper SSO integration), use that instead.

---

## How it works

### First login (no cookie yet)

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant A as Application

    B->>F: GET /sso/
    F->>A: GET /sso/
    A-->>F: login form
    F-->>B: login form
    B->>F: POST username + password
    Note over F: Capture credentials,<br/>encrypt (AES-256-CBC + HMAC)
    F->>A: POST username + password
    A-->>F: 302 + PHPSESSID (success)
    Note over F: Cookie is only set after a successful login
    F-->>B: 302 + Set-Cookie SSOCRED
```

### Later visits (cookie present, APM session allowed)

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant A as Application

    B->>F: GET /sso/ + SSOCRED cookie
    Note over F: Decrypt cookie, fingerprint check,<br/>store one-time nonce (30 s)
    F-->>B: Auto-submit form with SSOC-U-nonce and SSOC-P-nonce
    B->>F: POST placeholders
    Note over F: Check nonce, decrypt cookie again,<br/>swap in real credentials
    F->>A: POST real username + password
    A-->>F: 302 + PHPSESSID
    F-->>B: 302 (logged in)
```

### Cookie format

The `SSOCRED` cookie value consists of three base64 parts separated by dots:

```
<iv> . <ciphertext> . <mac>
```

| Part | What it is |
|------|------------|
| `iv` | 16 random bytes, new for every encryption, so identical credentials never produce identical cookies |
| `ciphertext` | AES-256-CBC encryption of `base64(username):base64(password):timestamp` |
| `mac` | HMAC-SHA256 over `iv.ciphertext` (encrypt-then-MAC). Detects tampering before anything is decrypted |

### Device binding (fingerprint)

The fingerprint is **not stored in the cookie**. It is used to *derive the encryption key*:

```
key = HMAC-SHA256(master_key, SHA256(fingerprint))
```

The fingerprint is built from request headers: the User-Agent with all digits and dots removed (so browser auto-updates do not invalidate cookies), `Accept-Language` and `sec-ch-ua-platform`. The client IP is deliberately **not** used, so users can roam between networks.

A cookie copied to a different browser, OS or language setting derives a different key, fails the HMAC check and is rejected. The server does not need to "compare" anything.

### Placeholders instead of real credentials

During replay the F5 answers `GET /sso/` itself with a tiny auto-submitting form that contains:

- `SSOC-U-<nonce>` as the username
- `SSOC-P-<nonce>` as the password

The nonce is random, stored in a BIG-IP `table` for 30 seconds, bound to the APM session ID and **single use**. When the browser submits the form, the iRule verifies the nonce, decrypts the cookie again (including the fingerprint check) and swaps the real credentials into the request body before it is forwarded to the pool member. The browser's developer tools, history and extensions never see the real values.

### Failure handling

| Situation | Behaviour |
|-----------|-----------|
| Cookie cannot be decrypted (other browser, tampered, expired) | Ignored; the normal login page is shown and a new cookie is created after the next successful manual login |
| Replayed login fails (for example the password was changed) | The cookie is deleted; the user logs in manually and a new cookie is created |
| Placeholder form is stale or the nonce is unknown | The placeholders are never forwarded; the cookie is cleared and the user is sent to the real login page |
| No APM session, or the master key is unavailable | No capture and no replay; the existing cookie is left alone |

The iRule never responds to a POST with a new form, so it cannot loop.

---

## Requirements

- F5 BIG-IP with **LTM and APM**, TMOS 17.x or comparable (see [Compatibility](#compatibility))
- A virtual server with:
  - an **HTTP profile**
  - a **client-SSL profile**, so the login POST is readable by the iRule (the application is reached over TLS from the browser)
  - an **access profile** (APM) attached
- An access policy that results in an *allowed* session before the application is reached
- An application whose login:
  - is a normal **HTML form POST** with `application/x-www-form-urlencoded`
  - is handled by **PHP with `session_start()`**: a successful login makes PHP send a session cookie (by default `PHPSESSID`) together with an HTTP 302, and a failed login returns something else (HTTP 200) without that cookie
  - has **no CSRF token or other per-page-load hidden field** that must be echoed (static hidden fields are fine, see [Adapting to your application](#adapting-to-your-application))

---

## Installation

### 1. Generate a master key

Generate 32 random bytes as 64 hexadecimal characters, on any machine:

```sh
openssl rand -hex 32
```

Keep this value secret. Anyone who has it and a user's cookie can decrypt that cookie.

### 2. Store the key in the access policy

In the access policy that handles the application, add a **Variable Assign** agent **before** the *Allow* ending (and after the authentication step):

| Setting | Value |
|---------|-------|
| Variable | `session.custom.master_key` |
| Value | the 64-character hex string from step 1 |
| Secure | **enabled** |

The iRule reads the key from this session variable (`ACCESS::session data get -secure`). It exists only inside an APM session, so the iRule only captures or replays for users who already have an allowed session. The iRule rejects any value that is not exactly 64 hex characters.

Apply the access policy.

### 3. Create the iRule

In *Local Traffic > iRules*, create a new iRule and paste the content of `irule_sso_cookie.tcl`. Check the `RULE_INIT` section and adjust it for your application (see [Configuration](#configuration)).

### 4. Attach the iRule to the virtual server

Add the iRule to the virtual server that has the access profile attached. If you have more than one iRule on that virtual server, order does not matter for this one, but see [Notes on other iRules](#notes-on-other-irules).

### 5. Test

See [Testing](#testing).

---

## Configuration

All settings live in the `RULE_INIT` event:

| Variable | Default | Meaning |
|----------|---------|---------|
| `static::ssoc_cname` | `SSOCRED` | Name of the cookie in the browser |
| `static::ssoc_maxage` | `2592000` | Cookie lifetime in seconds (30 days). Enforced twice: by the browser (`Max-Age`) and by the server, which stores the creation time inside the encrypted payload and rejects older cookies. Lifetime counts from the manual login; using the cookie does not extend it |
| `static::ssoc_login_uri` | `/sso/` | Path of the application's login form and its POST target |
| `static::ssoc_user_field` | `username` | Name of the username field in the login POST |
| `static::ssoc_pass_field` | `password` | Name of the password field in the login POST |
| `static::ssoc_nonce_ttl` | `30` | Lifetime in seconds of the one-time placeholder nonce |
| `static::ssoc_debug` | `1` | `1` logs state messages to `/var/log/ltm`; set to `0` for production |

All `static::` variables carry the `ssoc_` prefix because `static::` variables are global across all iRules on the BIG-IP. Keep the prefix to avoid collisions with other iRules.

---

## Adapting to your application

The iRule was written for an application with these characteristics. Check each against yours:

| Assumption | Where to change it |
|------------|--------------------|
| Login page and POST target are the same path (`/sso/`) | `static::ssoc_login_uri`. For several paths, change the `eq` comparisons on `HTTP::path` to `string match` |
| Form fields are `username` and `password` | `static::ssoc_user_field`, `static::ssoc_pass_field` |
| The form also posts an extra static field `login=` (empty) | The `<input name="login" ...>` line in the replay form in `HTTP_REQUEST`. Add, remove or change static fields here |
| Success is a 302 plus a `PHPSESSID` cookie | The `set ok [expr {...}]` line in `HTTP_RESPONSE`. Adjust the status code and cookie name |
| Failure returns something other than a 302 with that cookie | Same line. The iRule only stores a cookie after a success and only deletes one after a failure |

If your login form contains a hidden CSRF token or other per-page-load value, this iRule cannot replay it as written, because the F5 builds the form itself without fetching the real page first.

### Other authentication mechanisms

The iRule assumes a PHP application that starts a session with `session_start()`. In `HTTP_RESPONSE` it treats a login as successful when the response is a `302` **and** the response sets `PHPSESSID`:

```tcl
set ok [expr { [HTTP::status] == 302 && [HTTP::cookie exists PHPSESSID] }]
```

That line is the one place where the iRule "knows" what a successful login looks like. It is also what decides when a cookie is created and when it is deleted. If your application authenticates differently, this check and possibly more must change:

| If your application... | What to change |
|------------------------|----------------|
| Uses PHP but a different session cookie name (`session_name()` or `session.name` in `php.ini`) | Replace `PHPSESSID` in the success check |
| Uses another framework or language (ASP.NET, Java, Django, Node.js, ...) | Replace the success check with whatever that application does on success: a different cookie, a different status code or a redirect target (`Location` header). Success and failure must be distinguishable |
| Also sends a session cookie on failed logins, or on the login page itself | Do not rely on the cookie alone. Check the redirect target (`HTTP::header value Location`) or another response property instead |
| Returns `200` and signals success in the body | The iRule would need to collect and inspect the response (`HTTP::collect` in `HTTP_RESPONSE`) |
| Posts the login as JSON (`application/json`) or as `multipart/form-data` | The body parsing in `HTTP_REQUEST_DATA`, the replacement of the real credentials, and the auto-submit form in `HTTP_REQUEST` all assume `application/x-www-form-urlencoded`. They would need to be rewritten |
| Uses a CSRF token or another per-page-load value | Not supported as written. The iRule would have to fetch the login page first and copy the token |
| Uses HTTP Basic authentication, NTLM, Kerberos, SAML, OIDC or client certificates | This iRule is not the right tool. Use APM's own SSO methods or the application's native integration instead |
| Has a login URL that is different from the page that shows the form | Adjust the paths and methods in `HTTP_REQUEST` (and the form `action` of the replay form) |

When you adapt the iRule, test the success check first. A wrong check makes the iRule either never create a cookie or delete it after every login.

---

## Testing

Enable `static::ssoc_debug` and follow the log:

```sh
tail -f /var/log/ltm | grep ssoc
```

1. **First login.** Clear any `SSOCRED` cookie, authenticate, and log in manually to the application. Expected log: `POST login: key available=1 had_cookie=0`, `POST login: cookie prepared`, `login response: status=302 ok=1`. In the browser's developer tools you should now see an `SSOCRED` cookie (`HttpOnly`, `Secure`).
2. **Replay.** Start a new session. Expected log: `GET login: serving placeholder form`, `POST login: key available=1 had_cookie=1`, `POST placeholders: replaced with real credentials`, `login response: status=302 ok=1`. In the Network tab the POST to the login URL must show `SSOC-U-...` and `SSOC-P-...`, not the real values.
3. **Other browser or device.** The cookie must not work; you get the normal login page.
4. **Changed password.** After changing the password in the application, replay fails, the cookie is deleted, and the next manual login creates a new one.
5. **No APM session.** Request the login URL without an APM session. You must be redirected to the authentication step, not served the auto-submit form.
6. **Special characters.** Use an account whose password contains `& = + % ;`, a space, and a non-ASCII character if relevant.
7. **Several requests across TMMs.** Repeat the replay several times. If it only fails when the GET and the POST are handled by different TMMs, the nonce table is not shared on your version (see [Troubleshooting](#troubleshooting)).

Set `static::ssoc_debug` to `0` when you are done. The log lines contain states only and never the password, the key or the cookie value, but they add noise.

---

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `key available=0` in the log | The access policy does not set `session.custom.master_key` before the application is reached, the value is not exactly 64 hex characters, or the session is not in the allowed state yet |
| `nonce/session check failed` | The nonce expired (more than `ssoc_nonce_ttl` seconds), was already used, or belongs to a different APM session. If it happens only when GET and POST land on different TMMs, the table is not shared on your version |
| `cookie not usable` | The browser, OS or language changed (fingerprint mismatch), the cookie is older than `ssoc_maxage`, it was tampered with, or the master key was changed |
| A save error `undefined procedure: lassign` | The iRule Tcl is based on an older Tcl version without `lassign`. The published iRule already uses `lindex` instead |
| A runtime error `wrong # args: should be "URI::encode <uri>"` | `URI::encode` has no `-noplus` option on this version. The published iRule uses its own `urlenc` proc |
| Endless GET/POST loop on the login URL | Usually the nonce check failing, combined with an earlier version that generated a new form after a failed POST. The published iRule clears the cookie and goes to the real login page instead. Delete the `SSOCRED` cookie and check the logs |
| Application rejects the replayed POST | The application may expect a field or header the iRule does not send. Compare the manual login POST with the replayed one in the developer tools |
| Users are logged straight back in after logging out | The application's logout lands on the login URL without a query string. Add an exclusion or a "forget" URL (see [Ideas](#ideas)) |

The `CRYPTO::` commands (`keygen`, `sign`, `hash`, `encrypt`, `decrypt`) differ slightly between TMOS versions. If a save or runtime error points at one of them, check the argument names and order against the iRules reference for your version.

---

## Security model and limitations

**What this protects against**

- **Reading the cookie.** The payload is AES-256 encrypted and authenticated with an HMAC.
- **Tampering.** The MAC is verified before decryption.
- **Cookie theft to another machine.** A different browser family, OS platform or language derives a different key and fails the check.
- **Stolen cookie without an APM session.** Replay only happens for requests that carry an allowed APM session, so the attacker would also need to authenticate through your OAuth flow.
- **Credential exposure in the browser.** The browser only sees one-time placeholders; the real values exist on the F5 and on the way to the pool member.
- **Cross-site requests for the form.** Replay only answers top-level navigations (`Sec-Fetch-Mode` is `navigate` or absent), and the cookie uses `SameSite=Lax`.

**What it does not protect against**

- **A weak fingerprint.** The fingerprint consists of request headers the client controls. An attacker who has both the cookie and a valid APM session and who copies those headers can still use the cookie. Raising the bar further needs client-side device binding, for example a non-extractable WebCrypto key.
- **Key exposure.** Anyone who can read the master key can decrypt every cookie. The key lives in the access policy's Variable Assign agent, so whoever can read the policy can read the key. Restrict policy and iRule access accordingly, and rotate the key if you suspect a leak.
- **Compromised endpoints.** Malware or a malicious extension running in the user's browser session can act as the user.
- **Password policy.** A cookie containing a password is a long-lived credential store. A shorter `ssoc_maxage` limits exposure.
- **The initial manual login.** The user still types the password into the application's login form once per cookie lifetime.

**Cookie attributes:** `Secure; HttpOnly; SameSite=Lax; Path=/`. `Lax` instead of `Strict` is needed because the user arrives from another site after the OAuth redirect and `Strict` cookies are not sent on that navigation.

**Key rotation:** change the value of `session.custom.master_key` and apply the policy. Existing cookies stop working and users log in manually once more. Sessions that started before the change keep the old value until they end, so a cookie written during such a session may need a second manual login.

**Logging:** with `ssoc_debug` enabled, the iRule logs states only. Do not add logging of the payload, the cookie or the session variables.

---

## Compatibility

Developed and tested on a standalone BIG-IP with LTM and APM, TMOS 17.x, with a PHP application that uses `session_start()` and the default `PHPSESSID` cookie. Other authentication mechanisms have not been tested and require changes (see [Other authentication mechanisms](#other-authentication-mechanisms)).

The iRule targets the Tcl version that iRules are based on: no `lassign`, no `URI::encode -noplus`. Use of `CRYPTO::` commands requires a TMOS version that supports them (they appeared in the 13.x line). Behaviour of `table` across TMMs and of `ACCESS::session data get -secure` should be verified on your own version.

---

## Notes on other iRules

- **Global variables.** `static::` variables are global across all iRules. This iRule uses the prefix `ssoc_` for all of them. Do not reuse that prefix.
- **Procs.** The procs (`dbg`, `urlenc`, `get_master`, `fp_key`, `seal`, `unseal`) are local to this iRule.
- **Events.** The iRule uses `RULE_INIT`, `HTTP_REQUEST`, `HTTP_REQUEST_DATA` and `HTTP_RESPONSE`. It uses `HTTP::collect` on the login POST and `HTTP::respond` for the replay form, so other iRules that also collect or respond on the same requests can interfere.

---

## Uninstall

1. Detach the iRule from the virtual server.
2. Remove the Variable Assign agent for `session.custom.master_key` from the access policy and apply it.
3. Existing `SSOCRED` cookies are harmless without the iRule and expire on their own. Users can delete them in their browser.

---

## Ideas

- A `/sso/?forget` URL that clears the cookie, for logout flows and for users who want to remove the stored credentials.
- A per-user opt-in, for example by an extra APM branch, so that only selected users get the cookie.
- Client-side device binding with a non-extractable WebCrypto key for a stronger guarantee than header-based fingerprints.
- Moving the master key out of the access policy and into a separate secret store.
- Support for applications with CSRF tokens, by fetching the login page on the server first.

---

## Disclaimer

This software is provided as is, without warranty. It handles user credentials. Review the code, test it in a non-production environment, and decide for yourself whether the security trade-offs are acceptable for your situation.
