when RULE_INIT {
    set static::ssoc_cname      "SSOCRED"
    set static::ssoc_maxage     2592000
    set static::ssoc_login_uri  "/sso/"
    set static::ssoc_user_field "username"
    set static::ssoc_pass_field "password"
    set static::ssoc_nonce_ttl  30
    set static::ssoc_debug      0      ;# set to 0 when everything works
}

proc dbg {msg} {
    if { $static::ssoc_debug } { log local0. "ssoc: $msg" }
}

proc urlenc {s} {
    if { $s eq "" } { return "" }
    set out ""
    binary scan $s c* bytes
    foreach b $bytes {
        set b [expr {$b & 0xFF}]
        if { ($b >= 48 && $b <= 57) || ($b >= 65 && $b <= 90) || ($b >= 97 && $b <= 122) || $b == 45 || $b == 46 || $b == 95 || $b == 126 } {
            append out [format "%c" $b]
        } else {
            append out [format "%%%02X" $b]
        }
    }
    return $out
}

# stable, normalised identity of the authenticated user, or "" when unavailable
proc get_user {} {
    if { ![ACCESS::session exists -state_allow] } { return "" }
    return [string tolower [string trim [ACCESS::session data get session.logon.last.username]]]
}

proc get_master {} {
    if { ![ACCESS::session exists -state_allow] } { return "" }
    # no username -> no key -> no cookie created and none accepted
    if { [call get_user] eq "" } { return "" }
    set hex [ACCESS::session data get -secure session.custom.master_key]
    if { ![regexp {^[0-9a-fA-F]{64}$} $hex] } { return "" }
    return [binary format H* $hex]
}

proc fp_key {master} {
    set ua [regsub -all {[0-9._]+} [HTTP::header value User-Agent] ""]
    set fp "[call get_user]|$ua|[HTTP::header value Accept-Language]|[HTTP::header value sec-ch-ua-platform]"
    return [CRYPTO::sign -alg hmac-sha256 -key $master [CRYPTO::hash -alg sha256 $fp]]
}

proc seal {key u p} {
    set iv  [CRYPTO::keygen -alg random -len 16]
    set ct  [CRYPTO::encrypt -alg aes-256-cbc -key $key -iv $iv "[b64encode $u]:[b64encode $p]:[clock seconds]"]
    set ivb [b64encode $iv]
    set ctb [b64encode $ct]
    set mac [b64encode [CRYPTO::sign -alg hmac-sha256 -key $key "$ivb.$ctb"]]
    return "$ivb.$ctb.$mac"
}

proc unseal {key cookie} {
    set parts [split $cookie "."]
    set ivb [lindex $parts 0]
    set ctb [lindex $parts 1]
    set mac [lindex $parts 2]
    if { [b64encode [CRYPTO::sign -alg hmac-sha256 -key $key "$ivb.$ctb"]] ne $mac } { return "" }
    set plain [CRYPTO::decrypt -alg aes-256-cbc -key $key -iv [b64decode $ivb] [b64decode $ctb]]
    set f  [split $plain ":"]
    set u  [lindex $f 0]
    set p  [lindex $f 1]
    set ts [lindex $f 2]
    if { ![string is integer -strict $ts] || [clock seconds] - $ts > $static::ssoc_maxage } { return "" }
    return [list [b64decode $u] [b64decode $p]]
}

when HTTP_REQUEST {
    set login_post 0
    set new_cookie ""
    set fkey ""
    set sid ""
    set had_cookie [HTTP::cookie exists $static::ssoc_cname]

    # ---- replay: valid cookie + allowed APM session + page navigation to the login page ----
    if { $had_cookie && [HTTP::method] eq "GET" && [HTTP::path] eq $static::ssoc_login_uri
         && [HTTP::query] eq "" } {
        set master [call get_master]
        if { $master eq "" } {
            call dbg "GET login: no master key / no allowed session, showing normal login"
        } else {
            set creds [call unseal [call fp_key $master] [HTTP::cookie value $static::ssoc_cname]]
            unset master
            if { $creds eq "" } {
                call dbg "GET login: cookie not usable (fingerprint, age or tampering)"
                set had_cookie 0
            } elseif { [HTTP::header value Sec-Fetch-Mode] eq "" || [HTTP::header value Sec-Fetch-Mode] eq "navigate" } {
                unset creds
                binary scan [CRYPTO::keygen -alg random -len 16] H* nonce
                table set -subtable ssoc_nonce $nonce [ACCESS::session sid] $static::ssoc_nonce_ttl $static::ssoc_nonce_ttl
                call dbg "GET login: serving placeholder form"
                set html "<!doctype html><html><body><form method=\"post\" action=\"$static::ssoc_login_uri\">\
<input type=\"hidden\" name=\"$static::ssoc_user_field\" value=\"SSOC-U-$nonce\">\
<input type=\"hidden\" name=\"$static::ssoc_pass_field\" value=\"SSOC-P-$nonce\">\
<input type=\"hidden\" name=\"login\" value=\"\">\
<noscript><button type=\"submit\">Continue</button></noscript></form>\
<script>document.forms\[0\].submit();</script></body></html>"
                HTTP::respond 200 content $html \
                    Content-Type "text/html; charset=utf-8" \
                    Cache-Control "no-store" Pragma "no-cache" \
                    Referrer-Policy "no-referrer" \
                    Content-Security-Policy "default-src 'none'; script-src 'unsafe-inline'; form-action 'self'"
                return
            }
        }
    }

    # ---- login POST: fetch what we need NOW, while APM commands are safe to use ----
    if { [HTTP::method] eq "POST" && [HTTP::path] eq $static::ssoc_login_uri } {
        set login_post 1
        set master [call get_master]
        if { $master ne "" } {
            set fkey [call fp_key $master]
            set sid  [ACCESS::session sid]
        }
        unset -nocomplain master
        call dbg "POST login: key available=[expr {$fkey ne {}}] had_cookie=$had_cookie"
        set cl [HTTP::header value Content-Length]
        if { $cl ne "" && $cl < 4096 } { HTTP::collect $cl }
    }
}

when HTTP_REQUEST_DATA {
    set u ""
    set p ""
    set pairs [split [HTTP::payload] "&"]
    foreach pair $pairs {
        set kv [split $pair "="]
        set k  [lindex $kv 0]
        set v  [URI::decode [string map {+ { }} [lindex $kv 1]]]
        if { $k eq $static::ssoc_user_field } { set u $v }
        if { $k eq $static::ssoc_pass_field } { set p $v }
    }

    if { [string match "SSOC-U-*" $u] && [string match "SSOC-P-*" $p] } {
        # ---- placeholder POST: swap in the real credentials, or fall back to the real login ----
        set nonce [string range $u 7 end]
        unset -nocomplain u p
        set creds ""
        if { $fkey ne "" && $sid ne "" && [table lookup -subtable ssoc_nonce $nonce] eq $sid } {
            if { $had_cookie } {
                set creds [call unseal $fkey [HTTP::cookie value $static::ssoc_cname]]
            }
            if { $creds eq "" } { call dbg "POST placeholders: nonce ok but cookie not usable" }
        } else {
            call dbg "POST placeholders: nonce/session check failed"
        }
        unset -nocomplain fkey sid

        if { $creds eq "" } {
            # never forward placeholders and never create a new form here: clear the cookie, go to the real login
            HTTP::respond 302 Location $static::ssoc_login_uri Cache-Control "no-store" \
                Set-Cookie "$static::ssoc_cname=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
            return
        }
        set newpairs [list]
        foreach pair $pairs {
            set k [lindex [split $pair "="] 0]
            if { $k eq $static::ssoc_user_field } {
                lappend newpairs "$k=[call urlenc [lindex $creds 0]]"
            } elseif { $k eq $static::ssoc_pass_field } {
                lappend newpairs "$k=[call urlenc [lindex $creds 1]]"
            } else {
                lappend newpairs $pair
            }
        }
        unset creds
        set body [join $newpairs "&"]
        HTTP::payload replace 0 [HTTP::payload length] $body
        HTTP::header replace Content-Length [string length $body]
        unset body newpairs
        table delete -subtable ssoc_nonce $nonce
        call dbg "POST placeholders: replaced with real credentials"
    } elseif { $u ne "" && $p ne "" && !$had_cookie } {
        # ---- capture: the user's own manual login ----
        if { $fkey ne "" } {
            set new_cookie [call seal $fkey $u $p]
            call dbg "POST login: cookie prepared"
        } else {
            call dbg "POST login: no key, no cookie prepared"
        }
    }
    unset -nocomplain u p fkey sid
}

when HTTP_RESPONSE {
    unset -nocomplain fkey sid
    if { $login_post } {
        set ok [expr { [HTTP::status] == 302 && [HTTP::cookie exists PHPSESSID] }]
        call dbg "login response: status=[HTTP::status] ok=$ok"
        if { $ok && $new_cookie ne "" } {
            HTTP::header insert Set-Cookie "$static::ssoc_cname=$new_cookie; Max-Age=$static::ssoc_maxage; Path=/; Secure; HttpOnly; SameSite=Lax"
        } elseif { !$ok && $had_cookie } {
            HTTP::header insert Set-Cookie "$static::ssoc_cname=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
        }
    }
}
