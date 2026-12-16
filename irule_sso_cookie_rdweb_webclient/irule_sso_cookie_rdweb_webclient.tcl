when RULE_INIT {
    set static::ssoc_cname        "SSOCRED"
    set static::ssoc_maxage       2592000
    set static::ssoc_login_uri    "/RDWeb/Pages/en-US/login.aspx"
    set static::ssoc_logoff_uri   "/RDWeb/Pages/en-US/logoff.aspx"
    set static::ssoc_hangup_uri   "/vdesk/hangup.php3"
    set static::ssoc_start_paths  [list "/rdweb/webclient/" "/rdweb/webclient/index.html"]
    set static::ssoc_auth_cookie  "TSWAAuthHttpOnlyCookie"
    set static::ssoc_user_field   "DomainUserName"
    set static::ssoc_pass_field   "UserPass"
    set static::ssoc_auto_ttl     30
    set static::ssoc_loop_ttl     15
    set static::ssoc_logoff_ttl   60
    set static::ssoc_logoff_clear_cookie 0  ;# 1: also delete the SSO cookie on Sign out
    set static::ssoc_max_body     1500    ;# keeps the sealed cookie well below 4 KB
    set static::ssoc_debug        0       ;# set to 0 when everything works

    # script injected into the webclient page; @U@ and @P@ are replaced by the stored username and password
    set static::ssoc_js {(function(){
var U="@U@",P="@P@",done=false,tries=0;
function log(m){try{console.log("ssoc: "+m);}catch(e){}}
function visible(el){return el.offsetParent!==null;}
function desc(el){
  return el.tagName.toLowerCase()+"[type="+(el.type||"")+",id="+el.id+",name="+el.name+",ph="+(el.placeholder||"")+",ac="+(el.getAttribute("autocomplete")||"")+"]";
}
function setv(el,v){
  el.focus();
  try{el.select();}catch(e){}
  var ok=false;
  try{ok=document.execCommand("insertText",false,v);}catch(e){}
  if(!ok||el.value!==v){
    var d=Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el),"value");
    if(d&&d.set){d.set.call(el,v);}else{el.value=v;}
    el.dispatchEvent(new Event("input",{bubbles:true}));
  }
  el.dispatchEvent(new Event("change",{bubbles:true}));
  el.blur();
}
function findUser(pw){
  var all=document.querySelectorAll("input"),c=[],i;
  for(i=0;i<all.length;i++){
    var e=all[i],ty=(e.type||"text").toLowerCase();
    if(!visible(e)||e===pw){continue;}
    if(ty==="password"||ty==="hidden"||ty==="checkbox"||ty==="radio"||ty==="submit"||ty==="button"||ty==="image"||ty==="file"){continue;}
    c.push(e);
  }
  log("candidates: "+c.map(desc).join(" | "));
  for(i=0;i<c.length;i++){
    var s=c[i].id+" "+c[i].name+" "+(c[i].placeholder||"")+" "+(c[i].getAttribute("aria-label")||"")+" "+(c[i].getAttribute("autocomplete")||"");
    if(/user|name|domain|login|account|gebruiker/i.test(s)){return c[i];}
  }
  var best=null;
  for(i=0;i<c.length;i++){
    if(c[i].compareDocumentPosition(pw)&Node.DOCUMENT_POSITION_FOLLOWING){best=c[i];}
  }
  return best||c[0]||null;
}
function findButton(){
  var btn=document.querySelector("button[type=submit],input[type=submit]");
  if(btn&&visible(btn)){return btn;}
  var bs=document.querySelectorAll("button,input[type=button]");
  for(var j=0;j<bs.length;j++){
    if(visible(bs[j])&&/sign|log|aanmeld|inlog|submit/i.test((bs[j].textContent||"")+" "+(bs[j].value||""))){return bs[j];}
  }
  return null;
}
function go(){
  if(done){return;}
  tries++;
  if(tries>100){clearInterval(t);log("gave up, login fields not found");return;}
  var pw=null,pws=document.querySelectorAll("input[type=password]");
  for(var i=0;i<pws.length;i++){if(visible(pws[i])){pw=pws[i];break;}}
  if(!pw){return;}
  var us=findUser(pw);
  if(!us){return;}
  done=true;clearInterval(t);
  log("username field: "+desc(us)+" password field: "+desc(pw));
  setv(us,U);
  setTimeout(function(){
    setv(pw,P);
    setTimeout(function(){
      var okU=(us.value===U),okP=(pw.value===P);
      log("values kept: user="+okU+" pass="+okP);
      if(!okU||!okP){
        log("fields not accepted, not submitting; clearing fields");
        setv(pw,"");setv(us,"");
        return;
      }
      var btn=findButton();
      if(btn){log("clicking button: "+(btn.textContent||btn.value||btn.id));btn.click();}
      else{log("no button found, sending Enter");pw.focus();pw.dispatchEvent(new KeyboardEvent("keydown",{key:"Enter",keyCode:13,bubbles:true}));}
    },300);
  },300);
}
var t=setInterval(go,200);
})();}
}

proc dbg {msg} {
    if { $static::ssoc_debug } { log local0. "ssoc: $msg" }
}

# APM session id, or "" when there is no usable session
proc sess_id {} {
    if { ![ACCESS::session exists -state_allow] } { return "" }
    return [ACCESS::session sid]
}

# exactly nbytes random bytes as hex, whether CRYPTO::keygen -len counts bits or bytes
proc rand_hex {nbytes} {
    set h ""
    set i 0
    while { [string length $h] < $nbytes * 2 && $i < 64 } {
        binary scan [CRYPTO::keygen -alg random -len 16] H* part
        append h $part
        incr i
    }
    return [string range $h 0 [expr {$nbytes * 2 - 1}]]
}

# base64 without the line breaks that b64encode may insert
proc b64e {s} {
    return [string map [list "\r" "" "\n" ""] [b64encode $s]]
}

# decoded value of one field of a urlencoded body
proc body_field {body field} {
    foreach pair [split $body "&"] {
        set kv [split $pair "="]
        if { [lindex $kv 0] eq $field } {
            return [URI::decode [string map {+ { }} [lindex $kv 1]]]
        }
    }
    return ""
}

# escape a value for use inside a double-quoted JavaScript string in an HTML page
proc js_esc {s} {
    return [string map [list "\\" "\\\\" "\"" "\\\"" "<" "\\u003c" ">" "\\u003e" "&" "\\u0026" "\r" "" "\n" ""] $s]
}

# field names only (never values) for debug logging
proc body_keys {body} {
    set keys [list]
    foreach pair [split $body "&"] { lappend keys [lindex [split $pair "="] 0] }
    return [join $keys ","]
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

# seals the complete original login POST body
proc seal {key body} {
    set iv  [binary format H* [call rand_hex 16]]
    set ct  [CRYPTO::encrypt -alg aes-256-cbc -key $key -iv $iv "[call b64e $body]:[clock seconds]"]
    set ivb [call b64e $iv]
    set ctb [call b64e $ct]
    set mac [call b64e [CRYPTO::sign -alg hmac-sha256 -key $key "$ivb.$ctb"]]
    return "$ivb.$ctb.$mac"
}

# returns the original login POST body, or "" when the cookie is not usable
proc unseal {key cookie} {
    set parts [split $cookie "."]
    if { [llength $parts] != 3 } { return "" }
    set ivb [lindex $parts 0]
    set ctb [lindex $parts 1]
    set mac [lindex $parts 2]
    if { [call b64e [CRYPTO::sign -alg hmac-sha256 -key $key "$ivb.$ctb"]] ne $mac } { return "" }
    set plain [CRYPTO::decrypt -alg aes-256-cbc -key $key -iv [b64decode $ivb] [b64decode $ctb]]
    set f [split $plain ":"]
    if { [llength $f] != 2 } { return "" }
    set b  [lindex $f 0]
    set ts [lindex $f 1]
    if { ![string is integer -strict $ts] || [clock seconds] - $ts > $static::ssoc_maxage } { return "" }
    return [b64decode $b]
}

when HTTP_REQUEST {
    set login_post   0
    set auto_post    0
    set logoff_req   0
    set inject       0
    set inject_u     ""
    set inject_p     ""
    set new_cookie   ""
    set fkey         ""
    set sid          ""
    set had_cookie   [HTTP::cookie exists $static::ssoc_cname]

    # ---- sign out: RDWeb closes its own session; the APM session is ended on the next page navigation ----
    set lsid [call sess_id]
    if { [string tolower [HTTP::path]] eq [string tolower $static::ssoc_logoff_uri] } {
        set logoff_req 1
        if { $lsid ne "" } {
            table set -subtable ssoc_logoff $lsid 1 $static::ssoc_logoff_ttl $static::ssoc_logoff_ttl
        }
        call dbg "logoff: RDWeb sign out seen (session found=[expr {$lsid ne {}}]), APM hangup follows on the next page navigation"
    } elseif { $lsid ne "" && [HTTP::method] eq "GET"
               && ([HTTP::header value Sec-Fetch-Mode] eq "" || [HTTP::header value Sec-Fetch-Mode] eq "navigate")
               && ![string match -nocase "/vdesk/*" [HTTP::path]]
               && [table lookup -subtable ssoc_logoff $lsid] ne "" } {
        table delete -subtable ssoc_logoff $lsid
        call dbg "logoff: page navigation after sign out ([HTTP::path]), redirecting to $static::ssoc_hangup_uri"
        HTTP::respond 302 Location $static::ssoc_hangup_uri Cache-Control "no-store"
        return
    }
    unset lsid

    if { [HTTP::method] eq "GET" && [lsearch -exact $static::ssoc_start_paths [string tolower [HTTP::path]]] >= 0 } {
        call dbg "GET webclient: had_cookie=$had_cookie tswa=[HTTP::cookie exists $static::ssoc_auth_cookie] sfm=[HTTP::header value Sec-Fetch-Mode] path=[HTTP::path]"
    }

    # ---- SSO: SSO cookie + allowed APM session + page navigation to the webclient -> inject auto-login script ----
    if { $had_cookie && [HTTP::method] eq "GET"
         && [lsearch -exact $static::ssoc_start_paths [string tolower [HTTP::path]]] >= 0
         && ([HTTP::header value Sec-Fetch-Mode] eq "" || [HTTP::header value Sec-Fetch-Mode] eq "navigate") } {
        set master [call get_master]
        if { $master eq "" } {
            call dbg "GET webclient: no master key / no allowed session, showing normal login"
        } else {
            set body [call unseal [call fp_key $master] [HTTP::cookie value $static::ssoc_cname]]
            unset master
            if { $body eq "" } {
                call dbg "GET webclient: cookie not usable (fingerprint, age, format or tampering)"
                set had_cookie 0
            } else {
                set gsid [ACCESS::session sid]
                if { [table lookup -subtable ssoc_recent $gsid] ne "" } {
                    call dbg "GET webclient: auto-login already done in the last $static::ssoc_loop_ttl s, showing normal login"
                } else {
                    set inject_u [call body_field $body $static::ssoc_user_field]
                    set inject_p [call body_field $body $static::ssoc_pass_field]
                    if { $inject_u eq "" || $inject_p eq "" } {
                        call dbg "GET webclient: no username or password in the stored body, showing normal login"
                        set inject_u ""
                        set inject_p ""
                    } else {
                        table set -subtable ssoc_recent $gsid 1 $static::ssoc_loop_ttl $static::ssoc_loop_ttl
                        # remember that the next login POST of this session is an automatic one
                        table set -subtable ssoc_auto $gsid 1 $static::ssoc_auto_ttl $static::ssoc_auto_ttl
                        set inject 1
                        # we need the plain, unconditional HTML to be able to modify it
                        HTTP::header remove Accept-Encoding
                        HTTP::header remove If-None-Match
                        HTTP::header remove If-Modified-Since
                        call dbg "GET webclient: will inject auto-login script"
                    }
                }
                unset gsid
            }
            unset -nocomplain body
        }
    }

    # ---- login POST: fetch what we need NOW, while APM commands are safe to use ----
    if { [HTTP::method] eq "POST" && [string tolower [HTTP::path]] eq [string tolower $static::ssoc_login_uri] } {
        set login_post 1
        set master [call get_master]
        if { $master ne "" } {
            set fkey [call fp_key $master]
            set sid  [ACCESS::session sid]
            if { [table lookup -subtable ssoc_auto $sid] ne "" } {
                set auto_post 1
                table delete -subtable ssoc_auto $sid
            }
        }
        unset -nocomplain master
        call dbg "POST login: key available=[expr {$fkey ne {}}] had_cookie=$had_cookie auto=$auto_post"
        set cl [HTTP::header value Content-Length]
        if { $cl ne "" && $cl < 4096 } { HTTP::collect $cl }
    }
}

when HTTP_REQUEST_DATA {
    set u ""
    set p ""
    foreach pair [split [HTTP::payload] "&"] {
        set kv [split $pair "="]
        set k  [lindex $kv 0]
        set v  [URI::decode [string map {+ { }} [lindex $kv 1]]]
        if { $k eq $static::ssoc_user_field } { set u $v }
        if { $k eq $static::ssoc_pass_field } { set p $v }
    }

    if { $u ne "" && $p ne "" && !$auto_post } {
        # ---- capture: the user's own manual login (also refreshes an existing cookie) ----
        if { $fkey ne "" } {
            set raw [HTTP::payload]
            if { [string length $raw] <= $static::ssoc_max_body } {
                set new_cookie [call seal $fkey $raw]
                call dbg "POST login: cookie prepared, fields=[call body_keys $raw]"
            } else {
                call dbg "POST login: body too large for a cookie ([string length $raw] bytes), no cookie prepared"
            }
            unset raw
        } else {
            call dbg "POST login: no key, no cookie prepared"
        }
    }
    unset -nocomplain u p fkey sid
}

when HTTP_RESPONSE {
    unset -nocomplain fkey sid

    # ---- sign out response: optionally remove the SSO cookie as well ----
    if { $logoff_req && $static::ssoc_logoff_clear_cookie } {
        HTTP::header insert Set-Cookie "$static::ssoc_cname=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
        call dbg "logoff: SSO cookie removed"
    }

    # ---- webclient page: collect the HTML so the auto-login script can be added ----
    if { $inject } {
        if { [HTTP::status] == 200 && [string match -nocase "text/html*" [HTTP::header value Content-Type]]
             && ![HTTP::header exists Content-Encoding] } {
            HTTP::header replace Cache-Control "no-store"
            HTTP::header remove ETag
            HTTP::header remove Last-Modified
            call dbg "webclient response: CSP present=[HTTP::header exists Content-Security-Policy] chunked=[expr {![HTTP::header exists Content-Length]}]"
            if { [HTTP::header exists Content-Length] } {
                set icl [HTTP::header value Content-Length]
                if { $icl > 0 && $icl < 1048576 } { HTTP::collect $icl } else { set inject 0 }
            } else {
                HTTP::collect 1048576
            }
        } else {
            call dbg "webclient response: no injection (status=[HTTP::status] type=[HTTP::header value Content-Type] encoding=[HTTP::header value Content-Encoding])"
            set inject 0
        }
        if { !$inject } { unset -nocomplain inject_u inject_p }
    }

    # ---- login POST result ----
    if { $login_post } {
        set ok [expr { [HTTP::status] == 302 && [HTTP::cookie exists $static::ssoc_auth_cookie] }]
        call dbg "login response: status=[HTTP::status] ok=$ok auto=$auto_post"
        set cnames [list]
        foreach c [HTTP::header values Set-Cookie] { lappend cnames [lindex [split $c "="] 0] }
        call dbg "login response: Location=[HTTP::header value Location] cookies=[join $cnames ,]"
        if { $ok } {
            if { !$auto_post && $new_cookie ne "" } {
                HTTP::header insert Set-Cookie "$static::ssoc_cname=$new_cookie; Max-Age=$static::ssoc_maxage; Path=/; Secure; HttpOnly; SameSite=Lax"
            }
        } elseif { $auto_post } {
            # automatic login failed (e.g. password changed): drop the cookie so it is not tried again
            HTTP::header insert Set-Cookie "$static::ssoc_cname=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
        }
    }
}

when HTTP_RESPONSE_DATA {
    if { $inject } {
        set pl  [HTTP::payload]
        set js  [string map [list @U@ [call js_esc $inject_u] @P@ [call js_esc $inject_p]] $static::ssoc_js]
        unset -nocomplain inject_u inject_p
        set tag "<script>$js</script>"
        set pos [string last "</body>" [string tolower $pl]]
        if { $pos >= 0 } {
            set new "[string range $pl 0 [expr {$pos - 1}]]$tag[string range $pl $pos end]"
        } else {
            set new "$pl$tag"
        }
        HTTP::payload replace 0 [HTTP::payload length] $new
        if { [HTTP::header exists Content-Length] } { HTTP::header replace Content-Length [string length $new] }
        call dbg "webclient response: auto-login script injected (body marker found=[expr {$pos >= 0}])"
        unset -nocomplain pl js tag pos new
    }
}

when ACCESS_POLICY_COMPLETED {
    if { [ACCESS::policy result] eq "allow" } {
        ACCESS::respond 302 Location "/RDweb/webclient"
    }
}
