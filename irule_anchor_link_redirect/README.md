# Anchor Link Redirect

An F5 BIG-IP iRule that makes clicks on links containing a URL fragment (anchor, `#`) visible to the BIG-IP.

- **File:** `irule_anchor_link_redirect.tcl`
- **Author:** Niels van Sluis, <niels@van-sluis.nl>
- **Original post:** https://community.f5.com/kb/codeshare/anchor-link-redirect/323408

## Background

The fragment part of a URL (everything after `#`) is handled by the browser only and is never sent to the server. As a result, neither the BIG-IP nor the backend server can see which anchor link a user clicked.

This iRule works around that limitation by injecting a small piece of JavaScript into HTML responses. When a user clicks a link that contains a `#`, the script sends the full link to a special URI on the BIG-IP, where it can be inspected, logged or acted upon.

## How it works

1. **`RULE_INIT`**
   - Sets the configuration (see [Configuration](#configuration)) and builds the stream expression that contains the script to inject.

2. **`HTTP_REQUEST`**
   - The stream filter is disabled by default for every request.
   - If the request path equals the report URI (`/f5/anchor_link_redirect` by default), the iRule decodes and validates the `href` query parameter, optionally logs it, and answers directly (the request never reaches the server).
   - For every other request that asks for HTML (the `Accept` header contains `text/html`), the `Accept-Encoding` header is removed, so the server does not send a compressed response. LTM does not uncompress response content, so the stream filter could not modify it otherwise. Images, scripts, stylesheets and so on keep their compression.

3. **`HTTP_RESPONSE`**
   - If the response is `text/html` and not compressed (`Content-Encoding` absent), the stream filter inserts the `<script>` block just before the `</head>` tag.
   - The script listens for click events. When the clicked element (or one of its parents) is an `<a>` with an `http(s)` link that contains a fragment, the full `href` is encoded as Base64url (UTF-8 safe) and reported to:

     ```
     /f5/anchor_link_redirect?href=<base64url-encoded href>
     ```

### Modes

| Mode | Behavior |
|------|----------|
| `report` (default) | The click is reported in the background (`navigator.sendBeacon`) and the BIG-IP answers `204 No Content`. The browser keeps navigating normally, so in-page anchors keep working. |
| `redirect` | Original behavior. The browser is sent to the report URI and shows a page with the clicked link and a "Continue" link. Modified clicks (Ctrl, Shift, Alt, Cmd, middle button, other target) are left alone. |

### Flow diagram

```mermaid
sequenceDiagram
    autonumber
    actor U as User (browser)
    participant B as BIG-IP (iRule)
    participant S as Backend server

    U->>B: GET /page (Accept: text/html)
    Note over B: HTTP_REQUEST<br/>STREAM::disable<br/>Remove Accept-Encoding
    B->>S: GET /page (uncompressed)
    S-->>B: 200 OK (text/html)
    Note over B: HTTP_RESPONSE<br/>Inject script before head end tag<br/>STREAM::enable
    B-->>U: 200 OK (HTML + injected script)

    U->>U: Click on link containing a hash sign
    Note over U: Script encodes the href (Base64url)

    alt mode report (default)
        U-)B: sendBeacon /f5/anchor_link_redirect?href=BASE64URL
        Note over B: HTTP_REQUEST<br/>Decode, validate, log
        B--)U: 204 No Content
        Note over U: Browser continues to the link
    else mode redirect
        U->>B: GET /f5/anchor_link_redirect?href=BASE64URL
        Note over B: HTTP_REQUEST<br/>Decode, validate, log
        B-->>U: 200 OK (page showing the clicked link)
    end
```

## Requirements

- F5 BIG-IP LTM with a virtual server that has an HTTP profile.
- A **Stream profile** assigned to the virtual server. The `STREAM::expression` command only works when a stream profile is attached (the profile's source expression can be left empty, as the iRule sets the expression itself).
- HTML pages must contain a `</head>` tag, because that is where the script is injected.

## Installation

1. Create a Stream profile (Local Traffic > Profiles > Other > Stream) and leave the *Source* field empty.
2. Assign the Stream profile and an HTTP profile to the virtual server.
3. Create a new iRule (Local Traffic > iRules > iRule List), paste the contents of `irule_anchor_link_redirect.tcl` and save it.
4. Add the iRule to the virtual server's resources.

## Configuration

Set in the `RULE_INIT` event:

| Variable | Default | Description |
|----------|---------|-------------|
| `static::alr_path` | `/f5/anchor_link_redirect` | URI on the BIG-IP that receives the clicked link. |
| `static::alr_mode` | `report` | `report` or `redirect` (see [Modes](#modes)). |
| `static::alr_log` | `1` | Log every reported click to `/var/log/ltm` (`0` disables). |
| `static::alr_maxlen` | `4096` | Maximum length of the encoded link that is accepted. |

Changes to `RULE_INIT` values take effect when the iRule is saved again.

## Testing

1. Open a page served through the virtual server that contains a link with a hash sign, for example `https://example.com/page#section`.
2. Click the link.
3. In `report` mode, check `/var/log/ltm` for a line like:

   ```
   Anchor link click: client=192.0.2.10 host=example.com href=https://example.com/page#section
   ```

   In `redirect` mode the browser is also sent to `/f5/anchor_link_redirect?href=...` and shows a page with the clicked link.

## Customization

Add your own logic where the iRule says `Add your own logic here`, for example:

- pass the value on to another system with `HSL::send`,
- store it in a table with the `table` command,
- change the response (for example with `HTTP::redirect`).

## Security

- The client supplied link is only accepted when it is valid Base64url, within the maximum length, and decodes to an absolute `http(s)` URL without control characters or spaces.
- In `redirect` mode the value is HTML-encoded before it is placed in the page.
- Everything stays on the BIG-IP: the report requests are answered by the iRule and are not forwarded to the backend servers.

## Notes and limitations

- **Content Security Policy:** pages with a CSP that blocks inline scripts (no `unsafe-inline`, nonce or hash for this script) will not run the injected script.
- **Compressed responses:** responses that already have a `Content-Encoding` (for example because the server ignores the missing `Accept-Encoding`) are not modified. Enable an HTTP compression profile on the BIG-IP if you want compression towards the client.
- **`</head>` matching:** the stream filter is case-sensitive, so pages that use `</HEAD>` are not modified.
- **Links without a fragment** (and bare `#` links used for JavaScript buttons) are ignored.
- **Same-origin only for beacons:** the report URI is relative, so it is always sent to the host that served the page.

## License

Provided as-is, without warranty. Test thoroughly before using in production.
