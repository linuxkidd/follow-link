# followlink

A single-file PHP page that follows a URL through every redirect and shows each hop
with its HTTP status code, then gives the final URL as a clickable link and as raw text.

## Requirements

- PHP 8.0+ with the `curl` extension (`php-curl` / `php8.x-curl` on most distros)

## Install

Copy `index.php` into any directory served by PHP (Apache + mod_php, nginx + php-fpm, …).

Quick local test:

    php -S 127.0.0.1:8080

then open http://127.0.0.1:8080/ in a browser.

Results are linkable: `index.php?url=https://example.com/short` runs the trace directly.

## What it follows

- `3xx` responses with a `Location` header (relative locations are resolved)
- `Refresh` headers and `<meta http-equiv="refresh">` tags (set `FOLLOW_META_REFRESH` to `false` to disable)
- Cookies are kept between hops, like a browser, so cookie-check redirects work
- Known "you are leaving this site" wrappers (YouTube `/redirect`, Google `/url`, Facebook and
  Instagram link shims, Steam `linkfilter`) are unwrapped from their query parameter when they
  don't redirect on their own. Add more in the `LINK_WRAPPERS` table in `index.php`.

It does not run JavaScript, so `window.location` redirects stop the chain.

## Configuration

Constants at the top of `index.php`:

| Constant | Default | Purpose |
|---|---|---|
| `MAX_HOPS` | 20 | Stop after this many requests |
| `CONNECT_TIMEOUT` / `HOP_TIMEOUT` | 5 / 10 s | Per-hop timeouts |
| `MAX_BODY_BYTES` | 256 KiB | How much of each body is read (for meta-refresh detection) |
| `FOLLOW_META_REFRESH` | true | Follow Refresh headers and meta refresh tags |
| `ALLOW_PRIVATE_TARGETS` | false | Allow requests to localhost, LAN, link-local and cloud metadata addresses |
| `USER_AGENT` | Firefox UA | Some redirectors behave differently for non-browser agents |

## Security notes

The server makes requests on behalf of whoever uses the page, so by default it refuses
any hop whose host resolves to a private, loopback, link-local or reserved address, and
pins the checked addresses into curl so DNS can't change between the check and the request.
Only `http` and `https` are followed. If the page is reachable from the internet, consider
putting it behind HTTP auth (see below) or a rate limit so it isn't used as an open proxy.

## Requiring a password

`server-config/` has tested examples for putting the page behind HTTP basic authentication:

- `nginx.conf`: a `location` block for nginx + php-fpm, plus an optional rate limit
- `apache.conf`: a `<Directory>` block for the main Apache config
- `htaccess.example`: a per-folder `.htaccess` for hosts where you can't edit the Apache config

Each file explains how to create the password file. The browser extension can store the
username and password so you aren't prompted each time (see `extension/README.md`).

## License

MIT. See [LICENSE](LICENSE).
