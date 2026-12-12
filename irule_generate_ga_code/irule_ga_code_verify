when RULE_INIT {
    ### Google Authenticator verification settings ###

    # lock the user out after x attempts for a period of x seconds
    set static::ga_lockout_attempts 3
    set static::ga_lockout_period   30

    # logon page session variable name for code attempt form field
    set static::ga_code_form_field  "ga_code_attempt"

    # key (shared secret) storage method: ldap, ad, or datagroup
    set static::ga_key_storage      "datagroup"
    set static::ga_key_ldap_attr    "google_auth_key"
    set static::ga_key_ad_attr      "google_auth_key"
    set static::ga_key_dg           "google_auth_keys"

    # Base32 alphabet (RFC 4648)
    set static::ga_b32 "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
}

# Returns the 6-digit TOTP code for a Base32 key and a 30-second time step
proc ga_totp { key_b32 step } {
    # Base32 -> list of byte values (16 chars = 10 bytes)
    set kb   {}
    set n    0
    set bits 0
    foreach ch [split $key_b32 ""] {
        set n [expr {(($n << 5) | [string first $ch $static::ga_b32]) & 0xFFFF}]
        incr bits 5
        if { $bits >= 8 } {
            incr bits -8
            lappend kb [expr {($n >> $bits) & 0xFF}]
        }
    }

    # HMAC-SHA1 (block size 64, key is shorter so it is only zero-padded)
    set ipad ""
    set opad ""
    foreach b $kb {
        append ipad [format %c [expr {$b ^ 0x36}]]
        append opad [format %c [expr {$b ^ 0x5C}]]
    }
    set pad [expr {64 - [llength $kb]}]
    append ipad [string repeat "6"  $pad]   ;# 0x00 ^ 0x36
    append opad [string repeat "\\" $pad]   ;# 0x00 ^ 0x5C

    set msg [binary format W $step]
    binary scan [sha1 "${opad}[sha1 ${ipad}${msg}]"] H* token

    # dynamic truncation (RFC 4226)
    scan [string index $token end] %x nib
    set offset [expr {($nib & 0x0F) << 1}]
    scan [string range $token $offset [expr {$offset + 7}]] %x dt
    return [format %06d [expr {($dt & 0x7FFFFFFF) % 1000000}]]
}

when ACCESS_POLICY_AGENT_EVENT {
    if { [ACCESS::policy agent_id] ne "ga_code_verify" } { return }

    # verification result value:
    # 0 = successful, 1 = failed, 2 = no key found,
    # 3 = invalid key, 4 = user locked out
    set ga_result 1
    set username  [ACCESS::session data get session.logon.last.username]

    if { $username eq "" } {
        set ga_result 2
    } else {
        set tbl      "[virtual name]_lockout_status"
        set lock_key [string tolower $username]

        # attempts including this one
        set attempts [table incr -notouch -subtable $tbl $lock_key]
        table timeout -subtable $tbl $lock_key $static::ga_lockout_period

        if { $attempts > $static::ga_lockout_attempts } {
            set ga_result 4
        } else {
            # retrieve key from specified storage (only when not locked out)
            set ga_key ""
            switch -exact -- $static::ga_key_storage {
                ldap      { set ga_key [ACCESS::session data get session.ldap.last.attr.$static::ga_key_ldap_attr] }
                ad        { set ga_key [ACCESS::session data get session.ad.last.attr.$static::ga_key_ad_attr] }
                datagroup { set ga_key [class lookup $username $static::ga_key_dg] }
            }
            set ga_key [string toupper $ga_key]

            if { $ga_key eq "" } {
                set ga_result 2
            } elseif { ![regexp {^[A-Z2-7]{16}$} $ga_key] } {
                set ga_result 3
            } else {
                set attempt [ACCESS::session data get session.logon.last.$static::ga_code_form_field]
                if { [regexp {^[0-9]{6}$} $attempt]
                     && $attempt eq [call ga_totp $ga_key [expr {[clock seconds] / 30}]] } {
                    set ga_result 0
                    table delete -subtable $tbl $lock_key
                }
            }
        }
    }

    ACCESS::session data set session.custom.ga_result $ga_result
}
