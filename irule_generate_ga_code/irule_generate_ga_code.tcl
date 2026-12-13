# ---------------------------------------------------------------
# Pure-iRule QR encoder: byte mode, error correction M, versions 1-10,
# fixed mask 0. Returns an inline SVG string, or "" if the text is too long
# (limit: 213 bytes, which is ~139 characters of encoded account name).
# Needs the tables that RULE_INIT builds below.
# ---------------------------------------------------------------
# --- BEGIN QR PROC ---
proc qr_svg { text } {
    set exp $static::qr_exp
    set log $static::qr_log
    set tlen [string length $text]

    # Smallest version that fits: mode (4 bits) + count (8 or 16 bits) + data
    set ver 0
    for { set v 1 } { $v <= 10 } { incr v } {
        set t   [lindex $static::qr_vt [expr { $v - 1 }]]
        set cap [expr { [lindex $t 1] * [lindex $t 2] + [lindex $t 3] * [lindex $t 4] }]
        set cc  [expr { $v < 10 ? 8 : 16 }]
        if { 4 + $cc + 8 * $tlen <= 8 * $cap } {
            set ver $v
            break
        }
    }
    if { $ver == 0 } {
        return ""
    }

    # ---- bit stream: mode 0100, character count, data, terminator, padding
    set bits "0100"
    if { $cc == 8 } {
        binary scan [binary format c $tlen] B8 lb
    } else {
        binary scan [binary format S $tlen] B16 lb
    }
    append bits $lb
    binary scan $text B* db
    append bits $db

    set n [expr { 8 * $cap - [string length $bits] }]
    if { $n > 4 } { set n 4 }
    append bits [string repeat 0 $n]
    set r [expr { [string length $bits] % 8 }]
    if { $r } {
        append bits [string repeat 0 [expr { 8 - $r }]]
    }

    set cw {}
    set blen [string length $bits]
    for { set i 0 } { $i < $blen } { incr i 8 } {
        binary scan [binary format B8 [string range $bits $i [expr { $i + 7 }]]] c b
        lappend cw [expr { $b & 0xFF }]
    }
    set pad 236
    while { [llength $cw] < $cap } {
        lappend cw $pad
        set pad [expr { $pad ^ 253 }]
    }

    # ---- split into blocks and add Reed-Solomon error correction
    set eccn [lindex $t 0]
    set n1   [lindex $t 1]
    set d1   [lindex $t 2]
    set n2   [lindex $t 3]
    set d2   [lindex $t 4]
    set gen  [lindex $static::qr_gens [lsearch -exact $static::qr_gdeg $eccn]]

    set dblocks {}
    set eblocks {}
    set pos 0
    for { set b 0 } { $b < $n1 + $n2 } { incr b } {
        set dl  [expr { $b < $n1 ? $d1 : $d2 }]
        set blk [lrange $cw $pos [expr { $pos + $dl - 1 }]]
        incr pos $dl

        set res [split [string repeat 0 $eccn] ""]
        foreach dv $blk {
            set fac [expr { $dv ^ [lindex $res 0] }]
            set res [concat [lrange $res 1 end] 0]
            if { $fac } {
                set lf [lindex $log $fac]
                for { set j 0 } { $j < $eccn } { incr j } {
                    lset res $j [expr { [lindex $res $j] ^ [lindex $exp [expr { [lindex $gen $j] + $lf }]] }]
                }
            }
        }
        lappend dblocks $blk
        lappend eblocks $res
    }

    # ---- interleave data and error-correction codewords
    set out {}
    set maxd [expr { $d2 > $d1 ? $d2 : $d1 }]
    for { set i 0 } { $i < $maxd } { incr i } {
        foreach blk $dblocks {
            if { $i < [llength $blk] } {
                lappend out [lindex $blk $i]
            }
        }
    }
    for { set i 0 } { $i < $eccn } { incr i } {
        foreach blk $eblocks {
            lappend out [lindex $blk $i]
        }
    }

    # ---- function patterns, collected as x y value triples
    set N  [expr { 4 * $ver + 17 }]
    set NN [expr { $N * $N }]
    set m  [split [string repeat 0 $NN] ""]
    set fn [split [string repeat 0 $NN] ""]
    set fp {}

    # timing patterns
    for { set i 0 } { $i < $N } { incr i } {
        set v [expr { ($i & 1) == 0 }]
        lappend fp 6 $i $v $i 6 $v
    }

    # finder patterns including their separators
    foreach { cx cy } [list 3 3 [expr { $N - 4 }] 3 3 [expr { $N - 4 }]] {
        for { set dy -4 } { $dy <= 4 } { incr dy } {
            for { set dx -4 } { $dx <= 4 } { incr dx } {
                set x [expr { $cx + $dx }]
                set y [expr { $cy + $dy }]
                if { $x < 0 || $y < 0 || $x >= $N || $y >= $N } { continue }
                set adx [expr { abs($dx) }]
                set ady [expr { abs($dy) }]
                set dist [expr { $adx > $ady ? $adx : $ady }]
                lappend fp $x $y [expr { $dist != 2 && $dist != 4 }]
            }
        }
    }

    # alignment patterns
    set ap   [lindex $static::qr_ap [expr { $ver - 1 }]]
    set na   [llength $ap]
    for { set a 0 } { $a < $na } { incr a } {
        for { set c 0 } { $c < $na } { incr c } {
            if { ($a == 0 && $c == 0) || ($a == 0 && $c == $na - 1) || ($a == $na - 1 && $c == 0) } { continue }
            set cx [lindex $ap $a]
            set cy [lindex $ap $c]
            for { set dy -2 } { $dy <= 2 } { incr dy } {
                for { set dx -2 } { $dx <= 2 } { incr dx } {
                    set adx [expr { abs($dx) }]
                    set ady [expr { abs($dy) }]
                    set dist [expr { $adx > $ady ? $adx : $ady }]
                    lappend fp [expr { $cx + $dx }] [expr { $cy + $dy }] [expr { $dist != 1 }]
                }
            }
        }
    }

    # format information: EC level M + mask 0 is always 0x5412
    set fb 0x5412
    for { set i 0 } { $i < 15 } { incr i } {
        set bit [expr { ($fb >> $i) & 1 }]
        if { $i < 6 } {
            lappend fp 8 $i $bit
        } elseif { $i == 6 } {
            lappend fp 8 7 $bit
        } elseif { $i == 7 } {
            lappend fp 8 8 $bit
        } elseif { $i == 8 } {
            lappend fp 7 8 $bit
        } else {
            lappend fp [expr { 14 - $i }] 8 $bit
        }
        if { $i < 8 } {
            lappend fp [expr { $N - 1 - $i }] 8 $bit
        } else {
            lappend fp 8 [expr { $N - 15 + $i }] $bit
        }
    }
    lappend fp 8 [expr { $N - 8 }] 1

    # version information (version 7 and up)
    if { $ver >= 7 } {
        set rem $ver
        for { set i 0 } { $i < 12 } { incr i } {
            set rem [expr { ($rem << 1) ^ (($rem >> 11) * 0x1F25) }]
        }
        set vb [expr { ($ver << 12) | $rem }]
        for { set i 0 } { $i < 18 } { incr i } {
            set bit [expr { ($vb >> $i) & 1 }]
            set a [expr { $N - 11 + $i % 3 }]
            set c [expr { $i / 3 }]
            lappend fp $a $c $bit $c $a $bit
        }
    }

    foreach { x y v } $fp {
        set i [expr { $y * $N + $x }]
        lset m  $i $v
        lset fn $i 1
    }

    # ---- place the data bits in the zigzag order, with mask 0 applied
    set total [expr { [llength $out] * 8 }]
    set k 0
    for { set right [expr { $N - 1 }] } { $right >= 1 } { incr right -2 } {
        if { $right == 6 } { set right 5 }
        set up [expr { (($right + 1) & 2) == 0 }]
        for { set vert 0 } { $vert < $N } { incr vert } {
            set y [expr { $up ? $N - 1 - $vert : $vert }]
            for { set j 0 } { $j < 2 } { incr j } {
                set x [expr { $right - $j }]
                set i [expr { $y * $N + $x }]
                if { ![lindex $fn $i] } {
                    set bit 0
                    if { $k < $total } {
                        set bit [expr { ([lindex $out [expr { $k >> 3 }]] >> (7 - ($k & 7))) & 1 }]
                        incr k
                    }
                    if { (($x + $y) & 1) == 0 } {
                        set bit [expr { $bit ^ 1 }]
                    }
                    lset m $i $bit
                }
            }
        }
    }

    # ---- SVG: one path, horizontal runs of dark modules, 4 module quiet zone
    set q  4
    set sz [expr { $N + 2 * $q }]
    set d  ""
    for { set y 0 } { $y < $N } { incr y } {
        set x 0
        while { $x < $N } {
            if { [lindex $m [expr { $y * $N + $x }]] } {
                set s $x
                while { $x < $N && [lindex $m [expr { $y * $N + $x }]] } {
                    incr x
                }
                set w [expr { $x - $s }]
                append d "M[expr { $s + $q }] [expr { $y + $q }]h${w}v1h-${w}z"
            } else {
                incr x
            }
        }
    }
    # 5 px per module keeps the edges crisp
    set px [expr { $sz * 5 }]
    return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"$px\" height=\"$px\" viewBox=\"0 0 $sz $sz\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR code\"><rect width=\"$sz\" height=\"$sz\" fill=\"#fff\"/><path fill=\"#000\" d=\"$d\"/></svg>"
}
# --- END QR PROC ---

when RULE_INIT {
    set static::ga_issuer     "F5 Networks"
    set static::ga_b32        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    set static::ga_secret_len 10

    # ---------------------------------------------------------------
    # Tables for qr_svg
    # ---------------------------------------------------------------
    # --- BEGIN QR INIT ---
    # GF(256) exp/log tables (primitive polynomial 0x11D)
    set qr_exp {}
    set qr_log [split [string repeat 0 256] ""]
    set x 1
    for { set i 0 } { $i < 255 } { incr i } {
        lappend qr_exp $x
        lset qr_log $x $i
        set x [expr { $x << 1 }]
        if { $x & 0x100 } {
            set x [expr { $x ^ 0x11D }]
        }
    }
    for { set i 255 } { $i < 512 } { incr i } {
        lappend qr_exp [lindex $qr_exp [expr { $i - 255 }]]
    }

    # Reed-Solomon generator polynomials, stored as logs of the coefficients
    # (the leading 1 is left out)
    set qr_gdeg { 10 16 18 22 24 26 }
    set qr_gens {}
    foreach deg $qr_gdeg {
        set g { 1 }
        for { set d 0 } { $d < $deg } { incr d } {
            set ng [split [string repeat 0 [expr { [llength $g] + 1 }]] ""]
            set j 0
            foreach c $g {
                lset ng $j [expr { [lindex $ng $j] ^ $c }]
                if { $c } {
                    set k [expr { $j + 1 }]
                    lset ng $k [expr { [lindex $ng $k] ^ [lindex $qr_exp [expr { [lindex $qr_log $c] + $d }]] }]
                }
                incr j
            }
            set g $ng
        }
        set lg {}
        foreach c [lrange $g 1 end] {
            lappend lg [lindex $qr_log $c]
        }
        lappend qr_gens $lg
    }

    set static::qr_exp  $qr_exp
    set static::qr_log  $qr_log
    set static::qr_gdeg $qr_gdeg
    set static::qr_gens $qr_gens

    # Level M block layout per version 1-10:
    # { ecc-per-block  blocks-1  data-per-block-1  blocks-2  data-per-block-2 }
    set static::qr_vt {
        {10 1 16 0 0}
        {16 1 28 0 0}
        {26 1 44 0 0}
        {18 2 32 0 0}
        {24 2 43 0 0}
        {16 4 27 0 0}
        {18 4 31 0 0}
        {22 2 38 2 39}
        {22 3 36 2 37}
        {26 4 43 1 44}
    }
    # Alignment pattern centre coordinates per version 1-10
    set static::qr_ap {
        {}
        {6 18}
        {6 22}
        {6 26}
        {6 30}
        {6 34}
        {6 22 38}
        {6 24 42}
        {6 26 46}
        {6 28 50}
    }
    # --- END QR INIT ---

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
#qrcode { background: #fff; border-radius: 10px; overflow: hidden; line-height: 0; max-width: 100%; }
#qrcode svg { display: block; max-width: 100%; height: auto; }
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
    # Result page (key and QR are hidden until the user asks for them).
    # The QR code is an inline SVG kept in a <template>, so it only
    # enters the DOM while the key is revealed.
    # ---------------------------------------------------------------
    set result {<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>Authenticator key</title>
<style>@@CSS@@</style>
</head>
<body>
  <div class="card">
    <h1>Authenticator key</h1>
    <p class="sub">Scan the QR code or enter the key manually (type: time-based).</p>

    <div class="account"><span>Account</span>@@LABEL@@</div>

    <div id="secret-box" data-key="@@KEY@@">
      <div id="locked" class="locked">
        <div class="mask">&bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull; &bull;&bull;&bull;&bull;</div>
        <p>The QR code and key are hidden. Make sure nobody is looking over your shoulder before you reveal them.</p>
      </div>
      <div id="revealed" hidden>
        <div class="qr-wrap"><div id="qrcode"></div></div>
        <div class="key" id="key"></div>
      </div>
    </div>
    <template id="qrtpl">@@QR@@</template>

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
  var key = box.getAttribute('data-key');
  var tpl = document.getElementById('qrtpl');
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
    qr.innerHTML = tpl.innerHTML;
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
            # the account in the QR code includes the domain (user@domain)
            set otp_account $account
            if { $domain ne "" } {
                append otp_account "@${domain}"
            }
            set otp    "otpauth://totp/${issuer}:[URI::encode $otp_account]?secret=${b32}&issuer=${issuer}"
            set otp    [string map {' %27} $otp]

            # QR code as inline SVG (raw otpauth URI, not HTML-escaped)
            set svg [call qr_svg $otp]
            if { $svg eq "" } {
                HTTP::respond 400 content "Account name is too long for a QR code." \
                    Content-Type "text/plain; charset=utf-8" \
                    Cache-Control "no-store"
                return
            }

            # HTML-escape everything that ends up in the page
            set esc {& &amp; < &lt; > &gt; \" &quot; ' '}
            set safe_account [string map $esc $account]
            set safe_domain  [string map $esc $domain]

            set label $safe_account
            if { $safe_domain ne "" } {
                append label "@${safe_domain}"
            }

            set resp [string map [list \
                @@LABEL@@ $label \
                @@KEY@@   $b32 \
                @@QR@@    $svg] $static::ga_result_html]

            HTTP::respond 200 content $resp \
                Content-Type "text/html; charset=utf-8" \
                Cache-Control "no-store" \
                Referrer-Policy "no-referrer"
            return
        }
    }
}
