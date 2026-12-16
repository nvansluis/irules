# End an APM session when the browser tab is closed

An F5 BIG-IP iRule that terminates an APM session shortly after the user closes the browser tab or window, instead of leaving it to linger until the inactivity or maximum session timeout expires.

Author: Niels van Sluis, <niels@van-sluis.nl>

## Why

APM has no built-in way to know that a user has left. A closed tab leaves an active session behind, which keeps a licence slot in use and leaves a valid session cookie in the browser until a timeout expires. This iRule closes that gap on the client side by notifying BIG-IP when the page is unloaded.

## How it works

1. For HTML documents returned by the pool member, the iRule injects a small `<script>` tag before `</head>` using a stream filter. The script itself is served by the iRule at `/f5/session_end.js`, so the backend application is not modified.
2. When a page is hidden or unloaded, the script sends a `navigator.sendBeacon()` POST to `/f5/remove_session`.
3. The iRule answers the beacon itself with `204 No Content` (it is never forwarded to the backend) and starts a short timer (`static::grace_ms`, default 1000 ms).
4. Every top-level document request records a timestamp for the session in a `table` subtable (`apm_nav`).
5. When the timer fires, the iRule checks whether a document request arrived around the time of the beacon:
   - **Yes:** the user reloaded the page or navigated to another page. The session is left alone.
   - **No:** the tab was closed. The session timeout is set to 1 second, which ends it.

Comparing timestamps, rather than using a simple flag, avoids a race condition: on a page reload the new document request can reach BIG-IP just before the beacon, and a flag would then incorrectly end an active session.

## Request flow

```mermaid
sequenceDiagram
    autonumber
    participant B as Browser
    participant F as BIG-IP (APM + iRule)
    participant S as Pool member

    rect rgb(235, 245, 255)
    Note over B,S: Page load
    B->>F: GET /page (document request)
    F->>F: Store timestamp for session in table apm_nav
    F->>F: Remove Accept-Encoding
    F->>S: GET /page
    S-->>F: 200 text/html
    F->>F: Stream filter injects script tag before </head>
    F-->>B: 200 text/html (with script tag)
    B->>F: GET /f5/session_end.js
    F-->>B: 200 JavaScript (answered by the iRule)
    end

    rect rgb(240, 250, 240)
    Note over B,S: Page is hidden or unloaded (pagehide event)
    B->>F: POST /f5/remove_session (sendBeacon)
    F->>F: Check method and Sec-Fetch-Site
    F-->>B: 204 No Content (never forwarded to the pool member)
    F->>F: Start timer (grace_ms)

    alt Reload or navigation
        B->>F: GET /next-page (document request)
        F->>F: Update timestamp in table apm_nav
        Note over F: Timer fires, timestamp is within the grace window
        Note over F: Session is left alone
    else Tab or window closed
        Note over B: No further requests
        Note over F: Timer fires, no recent document request
        F->>F: ACCESS::session modify -timeout 1
        Note over F: Session ends
    end
    end
```

## Requirements

- BIG-IP with APM, and an access policy attached to the virtual server.
- An HTTP profile on the virtual server.
- A stream profile on the virtual server. The iRule sets the expression itself, so the profile only needs a placeholder source and target, for example `@@` and `@@`.
- If the pool member compresses responses, the iRule removes `Accept-Encoding` from document requests so that the stream filter can read the HTML. If the server cannot send uncompressed content for those requests, this approach will not work for it.

## Installation

1. Create the stream profile (Local Traffic > Profiles > Other > Stream) with source `@@` and target `@@`.
2. Attach the HTTP profile, the stream profile and the APM access profile to the virtual server.
3. Create a new iRule (for example `irule_end_apm_session_on_closing_tab`), paste the code and save it.
4. Add the iRule to the virtual server's resources.

## Configuration

The `RULE_INIT` event holds the tunables:

| Variable | Default | Description |
|---|---|---|
| `static::debug` | `0` | Set to `1` to log termination events to `/var/log/ltm`. |
| `static::grace_ms` | `1000` | Time to wait after a beacon before deciding that the tab was closed. Increase it if reloads on slow connections end the session. |

The `/saml/` path prefix is excluded from script injection. Adjust the check in `HTTP_RESPONSE` if other paths must be excluded.

## Testing

Set `static::debug` to `1` and follow `/var/log/ltm`.

- **Reload a page or click a link:** nothing is logged and the session stays active.
- **Close the tab:** about a second later a `DEBUG: terminating <sid>` line is logged and the session disappears from Access > Overview > Active Sessions.

Browser developer tools (Network tab, "Preserve log") also show the `remove_session` beacon being sent and answered with a 204.

## Security notes

- The beacon endpoint only accepts `POST` requests, and rejects them with a 403 when the browser reports a `Sec-Fetch-Site` other than `same-origin`. This prevents other websites from logging a user out through a cross-site request.
- The injected script is served from the same origin, so it works with a Content-Security-Policy that allows `script-src 'self'`. An inline script would be blocked by such a policy.
- Only top-level documents get the script. It does nothing when loaded in an iframe, so a navigating frame cannot end the session.

## Limitations

- **Multiple tabs:** the iRule has no notion of open tabs. Closing one tab ends the session for every other tab in the same browser unless a document request arrives within the grace window. Counting open tabs per session would be needed to solve this.
- **Best effort:** browsers, crashes and network failures can prevent a beacon from being sent. Keep sensible APM inactivity and maximum session timeouts as a fallback.
- **Back/forward cache:** a page restored from the bfcache would belong to an already terminated session. The script reloads such pages so that the user is sent through the access policy again.
- **Older browsers:** browsers without `Sec-Fetch-*` headers fall back to checking the `Accept` header for `text/html`, which is less precise.
- Responses are only modified when they are `text/html` and contain a `</head>` tag.

## Credits

The original version of this iRule was published on the F5 community: <https://community.f5.com/kb/codeshare/ending-an-apm-session-when-browser-tab-is-closed/325604>
