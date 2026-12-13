# TOTP authenticator iRules for F5 BIG-IP

Two iRules that add time-based one-time passwords (TOTP, RFC 6238) to a BIG-IP login, compatible with Google Authenticator, Microsoft Authenticator and other standard authenticator apps.

| iRule | Purpose | Needs |
|---|---|---|
| `irule_generate_ga_code.tcl` | Web page that creates a random shared key and shows it as a QR code and as text | LTM, a virtual server with an HTTP profile |
| `irule_ga_code_verify.tcl` | Checks the 6-digit code a user types on the APM logon page | APM |

The two are independent. The generator creates keys, the verifier checks codes against keys you have stored. They are linked only by the key format: a 16-character Base32 key (80 bits).

---

## 1. Key generator (`ga_secret_generator.tcl`)

### What it does

- `GET /ga_create` shows a form with an account name (username and optional domain).
- `GET /ga_secret_generator?account=...&domain=...` generates a random key and shows:
  - a QR code (an `otpauth://` URI, issuer `F5 Networks`), and
  - the key as text, for apps that need manual entry (type: time-based).
- The account stored in the authenticator app is `account@domain`.
- The QR code and key are hidden until the user clicks **Show key**, and are hidden again after 60 seconds.
- Everything is served by the iRule itself. There are no external files, no iFile and no external JavaScript. The QR code is calculated in Tcl and returned as an inline SVG.
- Responses are sent with `Cache-Control: no-store`, `Referrer-Policy: no-referrer` and `noindex`.

The generator **does not store anything**. After generating a key you must put it where the verifier looks for it (see [Key storage](#key-storage)).

### Install

1. In the BIG-IP GUI go to **Local Traffic > iRules > iRule List > Create**, name it (for example `irule_generate_ga_code`) and paste the contents of `irule_generate_ga_code.tcl`.
2. Attach the iRule to a virtual server that has an **HTTP** profile and a **client SSL** profile. The key is shown on the page, so only serve it over HTTPS.
3. Restrict access to that virtual server (internal network, source address restriction, or put it behind an APM access policy). The page itself has no authentication.

### Use

1. Browse to `https://<virtual server>/ga_create`.
2. Enter the username and, optionally, the domain. Leave **Provide my own secret** off to get a random key (recommended).
3. Click **Generate key**, then **Show key**.
4. Scan the QR code with the authenticator app, or enter the key manually.
5. Store the key for that user in your key storage.

### Settings

Set in `RULE_INIT`:

| Variable | Default | Meaning |
|---|---|---|
| `static::ga_issuer` | `F5 Networks` | Issuer name shown in the authenticator app |
| `static::ga_secret_len` | `10` | Key length in bytes. Keep this at `10`: the verifier expects 16 Base32 characters |

### Limitations

- The QR encoder supports byte mode, error correction level M, versions 1 to 10 and a fixed mask. The whole `otpauth://` URI may be at most 213 bytes (roughly 139 characters for the account name after URL-encoding). Longer input returns HTTP 400.
- The QR output was checked off-box with a standard Tcl interpreter against reference QR encoders and decoders, not on a BIG-IP. Check CPU usage of the rule under your own load.
- A user-supplied secret (optional) uses only its first 10 characters.

---

## 2. Code verification (`irule_ga_code_verify.tcl`)

### What it does

An APM iRule that runs from an **iRule Event** item in a per-session access policy. It:

1. reads the username from `session.logon.last.username`,
2. applies a lockout counter,
3. looks up the user's key,
4. calculates the current TOTP code (HMAC-SHA1, 6 digits, 30-second step, RFC 4226/6238) and compares it with the code the user typed,
5. writes the result to `session.custom.ga_result`.

Result codes:

| Value | Meaning |
|---|---|
| `0` | Successful |
| `1` | Failed (wrong code) |
| `2` | No key found for the user (or no username) |
| `3` | Invalid key (not 16 Base32 characters) |
| `4` | User locked out |

### Settings

Set in `RULE_INIT`:

| Variable | Default | Meaning |
|---|---|---|
| `static::ga_lockout_attempts` | `3` | Attempts allowed before the user is locked out |
| `static::ga_lockout_period` | `30` | Seconds a user's attempt counter is kept. The timer restarts on every attempt, and a successful login clears the counter |
| `static::ga_code_form_field` | `ga_code_attempt` | Name of the logon page field that holds the code |
| `static::ga_key_storage` | `datagroup` | Where keys are stored: `datagroup`, `ldap` or `ad` |
| `static::ga_key_ldap_attr` | `google_auth_key` | LDAP attribute holding the key (when storage is `ldap`) |
| `static::ga_key_ad_attr` | `google_auth_key` | Active Directory attribute holding the key (when storage is `ad`) |
| `static::ga_key_dg` | `google_auth_keys` | Name of the data group (when storage is `datagroup`) |

### Key storage

The key is the Base32 string shown by the generator (16 characters, `A-Z` and `2-7`).

**Data group** (default): create an internal data group of type **String**, named `google_auth_keys`. The record key is the username and the value is the Base32 key. The lookup uses the username exactly as typed, so the case must match.

```
tmsh create ltm data-group internal google_auth_keys type string \
    records add { niels { data ABCDEFGHIJKLMNOP } }
```

**LDAP / Active Directory**: store the key in a user attribute and set `ga_key_storage` to `ldap` or `ad`. The access policy must fetch that attribute before the iRule Event item runs, using an LDAP Query or AD Query item that returns it. The iRule reads `session.ldap.last.attr.<attribute>` or `session.ad.last.attr.<attribute>`.

### Install

1. Create the iRule (**Local Traffic > iRules**) and paste `ga_code_verify.tcl`.
2. Attach it to the **virtual server that has the APM access profile**.
3. Store a key for each user (see above).
4. Edit the access policy in the Visual Policy Editor:
   1. **Logon Page**: add an extra text field. Set its post variable name and session variable name to `ga_code_attempt` (or whatever you set in `static::ga_code_form_field`) and give it a label such as "Authenticator code".
   2. Add your normal authentication (AD Auth, LDAP Auth and so on) after the logon page. If you use LDAP or AD storage, also add the Query item here.
   3. Add an **iRule Event** item with the ID `ga_code_verify`.
   4. After it, add a branch rule on `session.custom.ga_result`, for example using the expression `expr { [mcget {session.custom.ga_result}] == 0 }` for the success branch. Send the success branch to **Allow** and the fallback to **Deny**.
   5. Optional: add more branches (for example for `== 4`) to show a specific message for locked-out users.
5. Apply the access policy.

### Limitations

- Only the current 30-second code is accepted. There is no tolerance for clock drift, so keep the BIG-IP on NTP and expect an occasional failure if a code is entered at a step boundary.
- Only 16-character Base32 keys are accepted. Keys that are longer (for example 32 characters from other tools) are reported as invalid (result `3`).
- The lockout counter is per username (case-insensitive) and per virtual server. It is kept in the BIG-IP session table.

---

## How the two fit together

1. An administrator opens the generator and creates a key for `user@domain`.
2. The key is stored in the data group (or the directory attribute).
3. The user scans the QR code with an authenticator app.
4. At login the user enters username, password and the 6-digit code. The access policy runs the iRule Event `ga_code_verify` and allows the session only if `session.custom.ga_result` is `0`.

## Security notes

- The shared key is a secret. Treat the generator page like a password reset tool: HTTPS only, restricted access.
- Anyone who can read the data group (or the LDAP/AD attribute) can generate valid codes for those users.
- The generator logs nothing and stores nothing. If you add logging to your own copy, never log the key.
