when RULE_INIT {
    set static::debug 0
    set static::grace_ms 1000
    set static::js {(function(){
  if (window.top !== window || !navigator.sendBeacon) return;
  window.addEventListener('pagehide', function(){ navigator.sendBeacon('/f5/remove_session'); });
  window.addEventListener('pageshow', function(e){ if (e.persisted) location.reload(); });
})();}
}

proc end_session_if_idle {sid t0} {
    set last [table lookup -subtable apm_nav $sid]
    # a document request within the grace window around the beacon = page reload/navigation
    if { $last eq "" || $last < ($t0 - 500) } {
        if { $static::debug } { log local0. "DEBUG: terminating $sid" }
        ACCESS::session modify -sid $sid -timeout 1
    }
}

when CLIENT_ACCEPTED {
    ACCESS::restrict_irule_events enable
}

when HTTP_REQUEST {
    STREAM::disable
    
    set uri [HTTP::uri]

    set is_doc 0
    if { [HTTP::header exists "Sec-Fetch-Dest"] } {
        if { [HTTP::header "Sec-Fetch-Dest"] eq "document" } { set is_doc 1 }
    } elseif { [HTTP::header "Accept"] contains "text/html" } {
        set is_doc 1
    }

    switch -exact -- [HTTP::path] {
        "/f5/session_end.js" {
            HTTP::respond 200 content $static::js "Content-Type" "application/javascript" "Cache-Control" "max-age=3600"
            return
        }
        "/f5/remove_session" {
            if { [HTTP::method] ne "POST" ||
                 ([HTTP::header exists "Sec-Fetch-Site"] && [HTTP::header "Sec-Fetch-Site"] ne "same-origin") } {
                HTTP::respond 403
                return
            }
            set sid [ACCESS::session sid]
            set t0 [clock clicks -milliseconds]
            HTTP::respond 204
            after $static::grace_ms [list call end_session_if_idle $sid $t0]
            return
        }
    }

    if { $is_doc } {
        table set -subtable apm_nav [ACCESS::session sid] [clock clicks -milliseconds] 30
        # only needed so the stream filter can see uncompressed HTML
        HTTP::header remove "Accept-Encoding"
    }
}

when HTTP_RESPONSE {
    if { $is_doc && [HTTP::header "Content-Type"] starts_with "text/html" && not ($uri starts_with "/saml/") } {
        STREAM::expression {@</head>@<script src="/f5/session_end.js"></script></head>@}
        STREAM::enable
    }
}
