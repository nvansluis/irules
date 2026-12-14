# Anchor Link Redirect: test page

A static HTML page for testing the `irule_anchor_link_redirect.tcl` iRule. It contains a range of links with and without a URL fragment (`#`), so you can check which clicks the iRule reports and which it ignores.

- **File:** `test_anchor_links.html`
- **Used with:** `irule_anchor_link_redirect.tcl`

## Prerequisites

- A BIG-IP virtual server with an HTTP profile and a Stream profile (empty source), with the iRule attached.
- The test page served through that virtual server, for example from a pool member. Opening the file directly from disk does not work, because the script is injected by the BIG-IP.
- The page must keep a lowercase `</head>` tag, because the iRule injects its script just before it.

## Usage

1. Place `test_anchor_links.html` on a web server behind the virtual server.
2. Open it in a browser, for example `https://your-virtual-server/test_anchor_links.html`.
3. Click the links one by one. Every link is labeled with the expected result:
   - **reported:** the iRule should register the click.
   - **not reported:** the iRule should ignore the click.
4. Check the result:
   - In `report` mode (default), look at `/var/log/ltm`:

     ```
     tail -f /var/log/ltm | grep "Anchor link click"
     ```

     Each reported click produces a line like:

     ```
     Anchor link click: client=192.0.2.10 host=example.com href=https://example.com/page#section
     ```

   - In `redirect` mode (`set static::alr_mode "redirect"`), the browser is sent to `/f5/anchor_link_redirect?href=...` and shows a page with the clicked link.

To confirm that the script was injected, view the page source in the browser (or use the developer tools). The script block should appear just before `</head>`.

## What is tested

| Section | Links | What it checks |
|---------|-------|----------------|
| 1. In-page anchors | `#section-a`, `file.html#section-c`, a fragment that does not exist | Same-page navigation keeps working in `report` mode. |
| 2. Other pages and absolute URLs | Absolute and relative paths, `https://example.com/page#section`, an SPA route (`#/dashboard/overview`), a query string with a fragment | The full link, including query string and fragment, arrives intact. |
| 3. Tricky characters | Percent-encoded and raw non-ASCII characters, `+`, `/` and `=`, encoded HTML characters, a very long URL | UTF-8 safe Base64url encoding, input validation, HTML encoding in `redirect` mode. |
| 4. Click variations | Click on a child element inside the link, `target="_blank"`, Ctrl/Cmd/Shift or middle click | Event delegation, and that modified clicks are not hijacked in `redirect` mode. |
| 5. Dynamically added links | A button that adds a new link to the page | The handler also works for links created after page load. |
| 6. Controls | Links without a fragment, a bare `#`, `mailto:`, `javascript:`, an `<a>` without `href`, plain text | These clicks must **not** be reported. |

## Expected results

- Every link labeled **reported** results in one log line (or one report page in `redirect` mode), with the full, decoded URL.
- Every link labeled **not reported** results in no log line.
- In `report` mode the browser keeps navigating normally, so the in-page anchors still scroll to their target.
- The link with encoded HTML characters in section 3 must never be printed unescaped. In `redirect` mode, the report page shows it as text.
- The very long URL in section 3 is accepted when the encoded link is shorter than `static::alr_maxlen` (4096 by default). You can lower that value to test the `400 Bad Request` response.

## Local helper

At the bottom of the page a bar shows the last clicked link that contains a fragment. This is done by a small script in the page itself, separate from the iRule, and is only meant as a convenience. It shows what the browser clicked, not what the BIG-IP received. Use the BIG-IP log for that.

## Troubleshooting

| Symptom | Possible cause |
|---------|----------------|
| Nothing is logged | The script was not injected: no Stream profile on the virtual server, no `</head>` tag in the page, or the response is compressed (`Content-Encoding` present). Check the page source. |
| Nothing is logged and the page uses a CSP | A Content Security Policy blocks inline scripts. Allow the script with a nonce or hash, or use a test page without CSP. |
| The browser shows a 400 error in `redirect` mode | The link is longer than `static::alr_maxlen`, or is not an absolute `http(s)` URL. |
| Clicks are logged twice | The iRule is attached twice, or another device in front of the virtual server also injects a script. |
| In-page anchors no longer scroll | The iRule is in `redirect` mode. Switch to `report` mode. |
