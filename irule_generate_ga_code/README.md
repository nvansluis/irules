# Google Authenticator (TOTP) for F5 BIG-IP APM

This package adds TOTP two-factor authentication (Google Authenticator, Microsoft Authenticator, Authy, etc.) to a BIG-IP APM access policy. It consists of three parts:

| Part | File | Purpose |
|------|------|---------|
| Key generator iRule | `irule_generate_ga_code.tcl` | Web page that generates a shared secret and shows a QR code to scan |
| Verification iRule | `irule_ga_code_verify.tcl` | Runs inside the APM policy and checks the 6-digit code a user types in |
| iFile installer | `install_qrcode_ifile.sh` | Installs the QR code JavaScript library as an iFile so the generator iRule can serve it |

> **Status:** these iRules and the script were not tested on a live BIG-IP while writing this. Test everything in a lab or on a non-production partition first, using a real authenticator app.

---

## How it fits together

```
 Admin / user                         BIG-IP
 ------------                         ------
 1. open /ga_create        --->  Generator iRule (any HTTP virtual server)
 2. get secret + QR code   <---  uses iFile qrcode.js for the QR code
 3. scan QR in the app
 4. admin stores the key in datagroup (or LDAP/AD attribute)

 Later, at logon:
 5. user enters username, password, 6-digit code
 6. APM iRule Event (ID: ga_code_verify) --> Verification iRule
 7. result stored in session.custom.ga_result  (0 = OK)
 8. access policy branch allows or denies the user
```

---

## Requirements

- BIG-IP with LTM, and APM for the verification iRule
- Shell (bash) access to the BIG-IP with rights to run `tmsh` (Administrator role)
- A virtual server for the generator page (HTTP or HTTPS)
- An APM access policy with a logon page
- Accurate time on the BIG-IP (NTP). TOTP codes are time-based; clock drift causes failed logins

---

## Step 1: Install the QR code library (iFile)

The generator page needs the minified `qrcode.js` library (davidshimjs/qrcodejs, MIT license). The script creates the iFile and the LTM iFile object that iRules can read with `ifile get`.

1. Copy `install_qrcode_ifile.sh` to the BIG-IP (for example to `/var/tmp/`) and make it executable:

   ```bash
   chmod +x install_qrcode_ifile.sh
   ```

2. Provide the library content in one of three ways:

   - **From a local file** (recommended): save the minified library as `qrcode.js` next to the script and run:

     ```bash
     ./install_qrcode_ifile.sh -f qrcode.js
     ```

   - **Embedded**: paste the library over the line `PASTE_QRCODE_JS_HERE` in the script (keep the heredoc markers intact) and run it without arguments:

     ```bash
     ./install_qrcode_ifile.sh
     ```

   - **Download** (only if the BIG-IP has internet access):

     ```bash
     ./install_qrcode_ifile.sh -u <url-to-qrcode.js>
     ```

3. Options:

   | Option | Meaning | Default |
   |--------|---------|---------|
   | `-f <file>` | Use a local file as source | |
   | `-u <url>` | Download the source | |
   | `-n <name>` | iFile name | `qrcode.js` |
   | `-p <partition>` | Partition | `Common` |

4. The script checks the content (size and the string `QRCode`), creates `sys file ifile` and `ltm ifile`, and saves the configuration. Verify:

   ```bash
   tmsh list sys file ifile /Common/qrcode.js
   tmsh list ltm ifile /Common/qrcode.js
   ```

**Order matters:** run the script before saving or attaching the generator iRule. If the iFile does not exist when the iRule loads, `RULE_INIT` errors.

---

## Step 2: Install the key generator iRule

1. Create a new iRule (Local Traffic > iRules > iRule List) named `ga_key_generator` and paste the optimized generator code.
2. In its `RULE_INIT` event, load the library from the iFile instead of embedding it:

   ```tcl
   set static::ga_qrcode_js [ifile get /Common/qrcode.js]
   ```

   If you used a different partition or name in Step 1, use that path here.

3. Check the settings at the top of `RULE_INIT`:

   | Variable | Meaning | Default |
   |----------|---------|---------|
   | `static::ga_issuer` | Issuer name shown in the authenticator app | `F5 Networks` |
   | `static::ga_secret_len` | Secret length in characters | `10` |

   > Keep `ga_secret_len` at `10`. That produces a 16-character Base32 key, which is exactly what the verification iRule expects. Other lengths will be rejected with result code 3 unless you also change the verification iRule.

4. Attach the iRule to a virtual server. **Restrict access** to trusted source IPs (see Security notes below).

### Using the generator

- Browse to `https://<virtual-server>/ga_create`
- Enter an account name and a domain, optionally a 10-character secret (leave empty for a random secret)
- The result page shows a QR code, the account, and the Base32 key
- The user scans the QR code with their authenticator app
- The admin copies the Base32 key into the key store (Step 3)

The generator does not store anything. If the key is not saved in your key store, verification will fail.

---

## Step 3: Store the keys

The verification iRule supports three key stores, selected with `static::ga_key_storage`.

### Option A: datagroup (default)

Create a string datagroup named `google_auth_keys` with the username as key and the Base32 key as value:

```bash
tmsh create ltm data-group internal google_auth_keys type string \
    records add { jdoe { data ABCDEFGHIJ234567 } asmith { data KLMNOPQRST234567 } }
tmsh save sys config
```

Add a user later:

```bash
tmsh modify ltm data-group internal google_auth_keys records add { newuser { data ABCDEFGHIJ234567 } }
```

The username lookup is case-sensitive.

### Option B: LDAP attribute

Set `static::ga_key_storage "ldap"` and `static::ga_key_ldap_attr` to the attribute name. Your access policy must contain an LDAP Query that retrieves this attribute before the iRule Event runs.

### Option C: Active Directory attribute

Set `static::ga_key_storage "ad"` and `static::ga_key_ad_attr` to the attribute name. Your access policy must contain an AD Query that retrieves this attribute before the iRule Event runs.

Keys must be exactly 16 characters from `A-Z` and `2-7` (Base32). Lowercase is accepted and converted.

---

## Step 4: Install the verification iRule

1. Create a new iRule named `ga_code_verify` and paste the optimized verification code. It contains a `RULE_INIT` event (settings), a `ga_totp` procedure (the TOTP calculation) and the `ACCESS_POLICY_AGENT_EVENT` handler.
2. Review the settings in `RULE_INIT`:

   | Variable | Meaning | Default |
   |----------|---------|---------|
   | `static::ga_lockout_attempts` | Failed attempts allowed before lockout | `3` |
   | `static::ga_lockout_period` | Lockout window in seconds | `30` |
   | `static::ga_code_form_field` | Logon page field name for the code | `ga_code_attempt` |
   | `static::ga_key_storage` | `datagroup`, `ldap` or `ad` | `datagroup` |
   | `static::ga_key_ldap_attr` | LDAP attribute (if used) | `google_auth_key` |
   | `static::ga_key_ad_attr` | AD attribute (if used) | `google_auth_key` |
   | `static::ga_key_dg` | Datagroup name (if used) | `google_auth_keys` |

   Settings are read when the iRule loads. After changing them, **re-save the iRule** for the change to take effect.

3. Attach the iRule to the **APM virtual server** that uses your access policy.

---

## Step 5: Configure the access policy (Visual Policy Editor)

1. **Logon Page**: add an extra field for the code.
   - Type: text (or password)
   - Post variable name: `ga_code_attempt`
   - Session variable name: `ga_code_attempt`
   - Give it a clear label, such as "Authenticator code"

   The name must match `static::ga_code_form_field`.

2. **Authentication**: add your normal AD/LDAP/RADIUS authentication after the logon page. If you use LDAP or AD key storage, add the attribute query here as well.

3. **iRule Event**: add an iRule Event agent after authentication.
   - **ID:** `ga_code_verify` (exactly this value, the iRule ignores other IDs)

4. **Branch rule** after the iRule Event: add a branch for success with this expression:

   ```
   expr { [mcget {session.custom.ga_result}] == 0 }
   ```

   Route this branch to Allow. Route the fallback branch to Deny, or back to the logon page.

5. Optional: add extra branches to show a specific message for each result code.

### Result codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Wrong code |
| `2` | No key found for the user (or empty username) |
| `3` | Key is invalid (not 16 Base32 characters) |
| `4` | User locked out (too many attempts) |

Apply the policy after saving it.

---

## Testing

1. Generate a key via `/ga_create` and scan the QR code with an authenticator app.
2. Add the Base32 key to the datagroup (or LDAP/AD attribute).
3. Log in through the APM virtual server with username, password and the current 6-digit code. Expect a successful logon.
4. Test the failure cases: wrong code (result 1), a user without a key (result 2), repeated wrong codes (result 4).
5. Check the APM session variables with `sessiondump` or the APM logs if something fails:

   ```bash
   sessiondump -list
   sessiondump -sid <session-id> -dump | grep ga_result
   ```

---

## Maintenance

- **Update the QR library:** re-run the install script with the new file, then re-save the generator iRule so `RULE_INIT` reloads it.
- **HA pairs:** iFiles, iRules and datagroups are part of the configuration. Run a config sync after changes.
- **Change settings:** edit `RULE_INIT`, then re-save the iRule.
- **Reset a user's lockout:**

  ```bash
  tmsh show ltm virtual   # to find the virtual server name
  ```

  Lockouts expire automatically after `ga_lockout_period` seconds. They are kept in a session table named `<virtual-server-name>_lockout_status`.

---

## Security notes

- **Restrict the generator.** `/ga_create` and `/ga_secret_generator` have no authentication. Only expose them on an internal virtual server, limit them by source IP, or remove the generator iRule once everyone is enrolled.
- **Secrets in the URL.** The form uses GET, so secrets can end up in logs and browser history. Do not use a user-chosen secret on a shared system; let the generator create a random one.
- **Protect the key store.** Anyone who can read the datagroup or the LDAP/AD attribute can produce valid codes. Limit administrative access accordingly.
- **Use HTTPS** for all pages that show or accept secrets and codes.
- **Secret strength.** The 10-character (80-bit) secret matches the original design. RFC 4226 recommends 160 bits. Increasing it means changing the key length check in the verification iRule as well.
- **Lockout behavior.** The lockout window restarts on every attempt, so an attacker who keeps guessing keeps a username locked. Counters are case-insensitive on the username.

---

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| QR code does not appear | iFile missing or empty; check `tmsh list ltm ifile`, re-save the generator iRule, check the browser console for a failing `/ga_qrcode.js` request |
| iRule error about `ifile get` | iFile was not created before the iRule loaded, or the path/partition is wrong |
| Every code is rejected (result 1) | Clock drift on the BIG-IP or the phone; check NTP. Confirm the key in the key store matches the one scanned |
| Result 2 | No key for this username (datagroup is case-sensitive) or LDAP/AD attribute not fetched before the iRule Event |
| Result 3 | Stored key is not exactly 16 characters of `A-Z`/`2-7` |
| Result 4 | User exceeded `ga_lockout_attempts`; wait for `ga_lockout_period` seconds |
| Nothing happens at the iRule Event | The ID is not exactly `ga_code_verify`, or the iRule is not attached to the APM virtual server |
| Setting changes have no effect | The iRule was not re-saved after editing `RULE_INIT` |

---

## Credits

- QR code generation uses [qrcodejs](https://github.com/davidshimjs/qrcodejs) by @davidshimjs (MIT license).
- The Google Authenticator iRules are based on the F5 DevCentral community examples, modified and optimized here.
