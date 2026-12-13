# Anchor Link Redirect

An F5 BIG-IP iRule that makes clicks on links containing a URL fragment (anchor, `#`) visible to the BIG-IP.

- **File:** `irule_anchor_link_redirect.tcl`
- **Author:** Niels van Sluis, <niels@van-sluis.nl>
- **Original post:** https://community.f5.com/kb/codeshare/anchor-link-redirect/323408

## Background

The fragment part of a URL (everything after `#`) is handled by the browser only and is never sent to the server. As a result, neither the BIG-IP nor the backend server can see which anchor link a user clicked.

This iRule works around that limitation by injecting a small piece of JavaScript into HTML responses. When a user clicks a link that contains a `#`, the script sends the full link to a special URI on the BIG-IP, where it can be inspected, logged or acted upon.

## How it works

1. **`HTTP_REQUEST`**
   - The stream filter is disabled by default for every request.
   - The `Accept-Encoding` header is removed from the client request, so the server does not send a compressed response. LTM does not uncompress response content, so the stream filter could not modify it otherwise.
   - If the request URI starts with `/f5/anchor_link_redirect`, the iRule Base64-decodes the `href` query parameter and answers directly with a small HTML page showing the link that was clicked.

2. **`HTTP_RESPONSE`**
   - If the response `Content-Type` starts with `text/html`, the stream filter inserts a `<script>` block directly after the `</title>` tag and enables the stream filter.
   - The script listens for click events. When the clicked element (or one of its parents) is an `<a>` whose `href` contains `#`, the full `href` is Base64-encoded (`btoa`) and the browser is redirected to:

     ```
     /f5/anchor_link_redirect?href=<base64-encoded href>
     ```

### Flow diagram

```mermaid
sequenceDiagram
    autonumber
    actor U as User (browser)
    participant B as BIG-IP (iRule)
    participant S as Backend server

    U->>B: GET /page
    Note over B: HTTP_REQUEST<br/>STREAM::disable<br/>Remove Accept-Encoding
    B->>S: GET /page (uncompressed)
    S-->>B: 200 OK (text/html)
    Note over B: HTTP_RESPONSE<br/>Inject script after title tag<br/>STREAM::enable
    B-->>U: 200 OK (HTML + injected script)

    U->>U: Click on link containing a hash sign
    Note over U: Script Base64-encodes the href<br/>and changes window.location

    U->>B: GET /f5/anchor_link_redirect?href=BASE64
    Note over B: HTTP_REQUEST<br/>URI matches, so b64decode href
    B-->>U: 200 OK (HTML page showing the clicked link)
```

## Requirements

- F5 BIG-IP LTM with a virtual server that has an HTTP profile.
- A **Stream profile** assigned to the virtual server. The `STREAM::expression` command only works when a stream profile is attached (the profile's source expression can be left empty, as the iRule sets the expression itself).
- Pages must contain a `</title>` tag, because that is where the script is injected.

## Installation

1. Create a Stream profile (Local Traffic > Profiles > Other > Stream) and leave the *Source* field empty.
2. Assign the Stream profile and an HTTP profile to the virtual server.
3. Create a new iRule (Local Traffic > iRules > iRule List), paste the contents of `irule_anchor_link_redirect.tcl` and save it.
4. Add the iRule to the virtual server's resources.

## Testing

1. Open a page served through the virtual server that contains a link with a hash sign, for example `https://example.com/page#section`.
2. Click the link.
3. The browser is redirected to `/f5/anchor_link_redirect?href=...` and shows a page similar to:

   > User clicked on link that contains a hash sign: https://example.com/page#section

## Customization

The iRule is a proof of concept. In `HTTP_REQUEST`, the `HTTP::respond` line is the place to implement your own logic, for example:

- log the clicked link with `log local0.`,
- redirect the user to another location with `HTTP::redirect`,
- pass the value on to another system or pool.

## Notes and limitations

- **Output encoding:** the example response prints the decoded `href` value as-is. Because this value is supplied by the client, HTML-encode it (or do not echo it back at all) before using this in production, to avoid reflected cross-site scripting.
- **In-page anchors:** because the click is intercepted and the browser is redirected, links that only scroll within the same page no longer work as normal anchors.
- **Compression:** removing `Accept-Encoding` disables compression between the server and the BIG-IP for all requests handled by this iRule, which can increase bandwidth usage. Consider enabling compression on the BIG-IP itself (HTTP compression profile) instead.
- **Character encoding:** `btoa()` only supports Latin-1 characters. Links containing other characters in the URL may cause the script to fail.
- **Content types:** only responses with a `Content-Type` starting with `text/html` are modified. Dynamically generated links (single-page applications) are covered, since the click handler is attached to the document.

## License

Provided as-is, without warranty. Test thoroughly before using in production.
