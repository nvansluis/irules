when RULE_INIT {
    set static::ga_issuer     "F5 Networks"
    set static::ga_b32        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    set static::ga_secret_len 10

    # Minified qrcode.js (davidshimjs/qrcodejs, MIT).
    set static::ga_qrcode_js [ifile get /Common/qrcode.js]

    # ---------------------------------------------------------------
    # Shared dark theme
    # ---------------------------------------------------------------
    set css {
:root {
  color-scheme: dark;
  --bg: #0d1117;
  --card: #161b22;
  --field: #0d1117;
  --border: #30363d;
  --text: #e6edf3;
  --muted: #8b949e;
  --accent: #2f81f7;
  --accent-hover: #1f6feb;
  --ok: #3fb950;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body {
  margin: 0;
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
  background: radial-gradient(circle at top, #161b22 0%, var(--bg) 60%);
  color: var(--text);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
.card {
  width: 100%;
  max-width: 440px;
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 14px;
  padding: 28px;
  box-shadow: 0 10px 40px rgba(0, 0, 0, 0.45);
}
h1 { margin: 0 0 4px; font-size: 20px; font-weight: 600; }
.sub { margin: 0 0 22px; color: var(--muted); font-size: 14px; }
label.field { display: block; margin: 0 0 6px; font-size: 13px; font-weight: 600; color: var(--muted); }
.row { display: flex; align-items: center; gap: 8px; margin-bottom: 18px; }
.row .at { color: var(--muted); }
input[type=text], input[type=password] {
  width: 100%;
  padding: 10px 12px;
  background: var(--field);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  font-size: 15px;
  outline: none;
}
input[type=text]:focus, input[type=password]:focus {
  border-color: var(--accent);
  box-shadow: 0 0 0 3px rgba(47, 129, 247, 0.25);
}
input::placeholder { color: #565f6b; }
.check {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 2px 0 14px;
  color: var(--muted);
  font-size: 14px;
  cursor: pointer;
  user-select: none;
}
.check input { accent-color: var(--accent); width: 16px; height: 16px; margin: 0; }
#own-wrap { margin-bottom: 18px; }
.hint { margin: 8px 0 0; color: var(--muted); font-size: 12.5px; }
button, .btn {
  display: inline-block;
  width: 100%;
  padding: 11px 14px;
  background: var(--accent);
  color: #fff;
  border: 0;
  border-radius: 8px;
  font-size: 15px;
  font-weight: 600;
  text-align: center;
  text-decoration: none;
  cursor: pointer;
}
button:hover, .btn:hover { background: var(--accent-hover); }
button.secondary, .btn.secondary {
  background: transparent;
  color: var(--text);
  border: 1px solid var(--border);
}
button.secondary:hover, .btn.secondary:hover { background: #21262d; }
.stack { display: grid; gap: 10px; margin-top: 16px; }
.account {
  margin: 0 0 18px;
  padding: 10px 12px;
  background: var(--field);
  border: 1px solid var(--border);
  border-radius: 8px;
  word-break: break-all;
}
.account span { display: block; color: var(--muted); font-size: 12px; }
.locked {
  text-align: center;
  padding: 26px 12px;
  background: var(--field);
  border: 1px dashed var(--border);
  border-radius: 10px;
}
.locked .mask { font: 22px/1.2 ui-monospace, Menlo, Consolas, monospace; letter-spacing: 2px; color: #565f6b; }
.locked p { margin: 10px 0 0; color: var(--muted); font-size: 13px; }
.qr-wrap { display: flex; justify-content: center; margin-bottom: 16px; }
#qrcode { background: #fff; padding: 10px; border-radius: 10px; line-height: 0; }
.key {
  padding: 12px;
  background: var(--field);
  border: 1px solid var(--border);
  border-radius: 8px;
  text-align: center;
  font: 600 18px/1.3 ui-monospace, Menlo, Consolas, monospace;
  letter-spacing: 1.5px;
  color: var(--ok);
  word-break: break-all;
}
.footer { margin-top: 16px; text-align: center; font-size: 12.5px; color: var(--muted); }
}

    # ---------------------------------------------------------------
    # Form page
    # ---------------------------------------------------------------
    set form {<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Authenticator key generator</title>
<style>@@CSS@@</style>
</head>
<body>
  <div class="card">
    <h1>Authenticator key generator</h1>
    <p class="sub">Create a shared key (TOTP) for Google Authenticator or a similar app. A random key is generated automatically.</p>

    <form id="f" action="/ga_secret_generator" method="GET" autocomplete="off">
      <label class="field" for="account">Account</label>
      <div class="row">
        <input type="text" id="account" name="account" placeholder="username" required autofocus>
        <span class="at">@</span>
        <input type="text" id="domain" name="domain" placeholder="domain.com">
      </div>

      <label class="check">
        <input type="checkbox" id="own">
        Provide my own secret (optional, usually not needed)
      </label>

      <div id="own-wrap" hidden>
        <input type="password" id="secret" name="secret" placeholder="At least 10 characters" minlength="10" disabled autocomplete="off">
        <p class="hint">Only the first 10 characters are used. Leave this off to get a secure random key.</p>
      </div>

      <button type="submit">Generate key</button>
    </form>
  </div>

<script>
(function () {
  var own = document.getElementById('own');
  var wrap = document.getElementById('own-wrap');
  var secret = document.getElementById('secret');
  own.addEventListener('change', function () {
    wrap.hidden = !own.checked;
    secret.disabled = !own.checked;
    secret.required = own.checked;
    if (own.checked) { secret.focus(); } else { secret.value = ''; }
  });
})();
</script>
</body>
</html>}

    # ---------------------------------------------------------------
    # Result page (key and QR are hidden until the user asks for them)
    # ---------------------------------------------------------------
    set result {<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Authenticator key</title>
<style>@@CSS@@</style>
<script src="/ga_qrcode.js"></script>
</head>
<body>
  <div class="card">
    <h1>Authenticator key</h1>
    <p class="sub">Scan the QR code or enter the key manually (type: time-based).</p>

    <div class="account"><span>Account</span>@@LABEL@@</div>

    <div id="secret-box" data-otp="@@OTP@@" data-key="@@KEY@@">
      <div id="locked" class="locked">
        <div class="mask">&bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull;</div>
        <p>The QR code and key are hidden. Make sure nobody is looking over your shoulder before you reveal them.</p>
      </div>
      <div id="revealed" hidden>
        <div class="qr-wrap"><div id="qrcode"></div></div>
        <div class="key" id="key"></div>
      </div>
    </div>

    <div class="stack">
      <button type="button" id="toggle">Show key</button>
      <button type="button" id="copy" class="secondary" hidden>Copy key</button>
      <a class="btn secondary" href="/ga_create">Create new key</a>
    </div>

    <p class="footer">The key is hidden again automatically after 60 seconds. Close this page when you are done.</p>
  </div>

<script>
(function () {
  var box = document.getElementById('secret-box');
  var otp = box.getAttribute('data-otp');
  var key = box.getAttribute('data-key');
  var locked = document.getElementById('locked');
  var shown = document.getElementById('revealed');
  var toggle = document.getElementById('toggle');
  var copy = document.getElementById('copy');
  var qr = document.getElementById('qrcode');
  var keyEl = document.getElementById('key');
  var timer = null;

  function hide() {
    clearTimeout(timer);
    qr.innerHTML = '';
    keyEl.textContent = '';
    shown.hidden = true;
    locked.hidden = false;
    copy.hidden = true;
    copy.textContent = 'Copy key';
    toggle.textContent = 'Show key';
  }

  function show() {
    new QRCode(qr, { text: otp, width: 200, height: 200, correctLevel: QRCode.CorrectLevel.M });
    keyEl.textContent = key.match(/.{1,4}/g).join(' ');
    locked.hidden = true;
    shown.hidden = false;
    copy.hidden = false;
    toggle.textContent = 'Hide key';
    timer = setTimeout(hide, 60000);
  }

  toggle.addEventListener('click', function () {
    if (shown.hidden) { show(); } else { hide(); }
  });

  copy.addEventListener('click', function () {
    try {
      navigator.clipboard.writeText(key).then(function () { copy.textContent = 'Copied'; });
    } catch (e) {}
  });
})();
</script>
</body>
</html>}

    set static::ga_form_html   [string map [list @@CSS@@ $css] $form]
    set static::ga_result_html [string map [list @@CSS@@ $css] $result]
}

when HTTP_REQUEST {
    switch -exact -- [HTTP::path] {
        "/ga_qrcode.js" {
            HTTP::respond 200 content $static::ga_qrcode_js \
                Content-Type "application/javascript" \
                Cache-Control "public, max-age=86400"
            return
        }
        "/ga_create" {
            HTTP::respond 200 content $static::ga_form_html \
                Content-Type "text/html; charset=utf-8" \
                Cache-Control "no-store" \
                Referrer-Policy "no-referrer"
            return
        }
        "/ga_secret_generator" {
            set uri     [HTTP::uri]
            set account [URI::query $uri account]
            if { $account eq "" } {
                HTTP::respond 302 Location "/ga_create"
                return
            }
            set domain [URI::query $uri domain]
            set secret [URI::query $uri secret]
            set len    $static::ga_secret_len

            if { [string length $secret] < $len } {
                # AES::key returns "AES 128 <32 hex chars>", so take only the
                # hex part. 128 bits = 16 bytes; "H20" uses the first 20 hex
                # chars (= 10 bytes) and ignores the rest.
                set hex    [lindex [AES::key 128] end]
                set secret [binary format H[expr {$len * 2}] $hex]
            } else {
                set secret [string range $secret 0 [expr {$len - 1}]]
            }

            # Base32 (RFC 4648). 10 bytes -> 16 chars, so no padding is needed.
            set b32  ""
            set n    0
            set bits 0
            foreach ch [split $secret ""] {
                scan $ch %c code
                # keep to a single byte (guards against multibyte user input)
                set code [expr {$code & 0xFF}]
                set n [expr {(($n << 8) | $code) & 0xFFFF}]
                incr bits 8
                while { $bits >= 5 } {
                    incr bits -5
                    append b32 [string index $static::ga_b32 [expr {($n >> $bits) & 0x1F}]]
                }
            }
            if { $bits > 0 } {
                append b32 [string index $static::ga_b32 [expr {($n << (5 - $bits)) & 0x1F}]]
            }

            set issuer [URI::encode $static::ga_issuer]
            set otp    "otpauth://totp/${issuer}:[URI::encode $account]?secret=${b32}&issuer=${issuer}"
            set otp    [string map {' %27} $otp]

            # HTML-escape everything that ends up in the page
            set esc {& &amp; < &lt; > &gt; \" &quot; ' '}
            set safe_account [string map $esc $account]
            set safe_domain  [string map $esc $domain]
            set safe_otp     [string map $esc $otp]

            set label $safe_account
            if { $safe_domain ne "" } {
                append label "@${safe_domain}"
            }

            set resp [string map [list \
                @@LABEL@@ $label \
                @@OTP@@   $safe_otp \
                @@KEY@@   $b32] $static::ga_result_html]

            HTTP::respond 200 content $resp \
                Content-Type "text/html; charset=utf-8" \
                Cache-Control "no-store" \
                Referrer-Policy "no-referrer"
            return
        }
    }
}
