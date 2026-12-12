when RULE_INIT {
    set static::ga_issuer     "F5 Networks"
    set static::ga_b32        "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    set static::ga_secret_len 10

    # Minified qrcode.js (davidshimjs/qrcodejs, MIT). Or: [ifile get qrcode.js]
    set static::ga_qrcode_js {<<PASTE THE MINIFIED qrcode.js BLOB HERE>>}

    set static::ga_form_html {<html>
  <body>
    <h2>Google Authenticator key (shared secret) generator</h2>
    <form action="/ga_secret_generator" method="GET">
      <table cellspacing="1" cellpadding="1" border="0">
        <tr>
          <th align="left">account:</th>
          <td><input name="account" type="text" size="10"> @ <input name="domain" type="text" size="20"></td>
        </tr>
        <tr>
          <th align="left">secret:</th>
          <td><input name="secret" type="text" size="10"> *optional 10 character key (additional chars truncated), random secret used if blank</td>
        </tr>
      </table>
      <input type="submit" value="Submit">
    </form>
  </body>
</html>}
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
                Content-Type "text/html" Cache-Control "no-store"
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
                # random bytes instead of md5(rand())
                set secret [binary format H[expr {$len * 2}] [AES::key 128]]
            } else {
                set secret [string range $secret 0 [expr {$len - 1}]]
            }

            # Base32 (RFC 4648). 10 bytes -> 16 chars, so no padding is needed.
            set b32  ""
            set n    0
            set bits 0
            foreach ch [split $secret ""] {
                scan $ch %c code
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

            set esc {& &amp; < &lt; > &gt; \" &quot; ' &#39;}
            set safe_account [string map $esc $account]
            set safe_domain  [string map $esc $domain]

            set resp "<html>\n<head>\n<script type=\"text/javascript\" src=\"/ga_qrcode.js\"></script>\n</head>\n<body>\n<div align=\"center\">\n"
            append resp "<div id=\"qrcode\"></div>\n"
            append resp "<script type=\"text/javascript\">new QRCode(document.getElementById('qrcode'), { text: '$otp', width: 200, height: 200 });</script>\n"
            append resp "<p>account: ${safe_account}@${safe_domain}<br>key (secret): $b32</p>\n</div>\n</body>\n</html>"

            HTTP::respond 200 content $resp \
                Content-Type "text/html" Cache-Control "no-store"
            return
        }
    }
}
