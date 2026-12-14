# Anchor Link Redirect (version 2)
# Author: Niels van Sluis, <niels@van-sluis.nl>
# See: https://community.f5.com/kb/codeshare/anchor-link-redirect/323408
#
# Makes clicks on links that contain a hash sign (URL fragment) visible to the
# BIG-IP, by injecting a small script into HTML responses.
#
# Requires a Stream profile (empty source) and an HTTP profile on the virtual server.

when RULE_INIT {
    # URI on the BIG-IP that receives the clicked link
    set static::alr_path "/f5/anchor_link_redirect"

    # "report"   : the click is reported in the background and the browser keeps
    #              navigating normally, so in-page anchors keep working (default)
    # "redirect" : original behaviour, the browser is sent to the report URI,
    #              which shows a page with the clicked link
    set static::alr_mode "report"

    # Log every reported click to /var/log/ltm (1 = on, 0 = off)
    set static::alr_log 1

    # Maximum length of the Base64url encoded link that is accepted
    set static::alr_maxlen 4096

    # Script that is injected into HTML pages. It must not contain the at sign,
    # because that is the delimiter of the stream expression.
    set script {<script>
(function () {
  if (window.__alrInstalled) { return; }
  window.__alrInstalled = true;
  var path = "%PATH%";
  var mode = "%MODE%";
  document.addEventListener("click", function (e) {
    if (e.button !== 0) { return; }
    var a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a || !a.hash) { return; }
    if (a.protocol !== "http:" && a.protocol !== "https:") { return; }
    var bin = "";
    new TextEncoder().encode(a.href).forEach(function (b) { bin += String.fromCharCode(b); });
    var b64 = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    var url = path + "?href=" + b64;
    if (mode === "redirect") {
      if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || (a.target && a.target !== "_self")) { return; }
      e.preventDefault();
      window.location.href = url;
    } else if (navigator.sendBeacon) {
      navigator.sendBeacon(url);
    } else {
      new Image().src = url;
    }
  }, true);
})();
</script>}

    set static::alr_expr "@</head>@[string map [list %PATH% $static::alr_path %MODE% $static::alr_mode] $script]</head>@"
}

when HTTP_REQUEST {
    # Disable the stream filter by default and only enable it for HTML responses
    STREAM::disable
    set alr_html 0

    if { [HTTP::path] eq $static::alr_path } {
        set raw [URI::query [HTTP::uri] href]

        # Accept only Base64url input of a sane length
        if { $raw eq "" || [string length $raw] > $static::alr_maxlen || ![regexp {^[A-Za-z0-9_-]+$} $raw] } {
            HTTP::respond 400 content "Bad Request" Content-Type "text/plain" Cache-Control "no-store"
            return
        }

        # Base64url to Base64, restore the padding and decode
        set b64 [string map {- + _ /} $raw]
        switch -- [expr { [string length $b64] % 4 }] {
            1 { HTTP::respond 400 content "Bad Request" Content-Type "text/plain" Cache-Control "no-store" ; return }
            2 { append b64 "==" }
            3 { append b64 "=" }
        }
        if { [catch { b64decode $b64 } href] } {
            HTTP::respond 400 content "Bad Request" Content-Type "text/plain" Cache-Control "no-store"
            return
        }

        # Only absolute http(s) links without control characters or spaces
        if { ![regexp -nocase {^https?://[^[:cntrl:][:space:]]+$} $href] } {
            HTTP::respond 400 content "Bad Request" Content-Type "text/plain" Cache-Control "no-store"
            return
        }

        if { $static::alr_log } {
            log local0.info "Anchor link click: client=[IP::client_addr] host=[HTTP::host] href=$href"
        }

        # Add your own logic here, for example forward the value to another system

        if { $static::alr_mode eq "redirect" } {
            # Encode the client supplied value before it is placed in the page
            set safe [string map [list & &amp\; < &lt\; > &gt\; \" &quot\; ' &#39\;] $href]
            HTTP::respond 200 content "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Anchor Link Redirect</title></head><body><p>User clicked on link that contains a hash sign: $safe</p><p><a href=\"$safe\">Continue to the link</a></p></body></html>" Content-Type "text/html; charset=utf-8" Cache-Control "no-store" X-Content-Type-Options "nosniff"
        } else {
            HTTP::respond 204 Cache-Control "no-store"
        }
        return
    }

    # Only requests that ask for HTML can result in a response that is modified.
    # Remove the compression offer for those requests only, because LTM does not
    # uncompress response content for the stream filter. Other content (images,
    # scripts, stylesheets and so on) keeps its compression.
    if { [HTTP::header exists "Accept"] && [string match -nocase "*text/html*" [HTTP::header "Accept"]] } {
        set alr_html 1
        HTTP::header remove "Accept-Encoding"
    }
}

when HTTP_RESPONSE {
    if { [info exists alr_html] && $alr_html
         && [HTTP::header exists "Content-Type"]
         && [string match -nocase "text/html*" [HTTP::header "Content-Type"]]
         && ![HTTP::header exists "Content-Encoding"] } {
        STREAM::expression $static::alr_expr
        STREAM::enable
    }
}
