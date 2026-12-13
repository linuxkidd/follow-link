# follow-link

A single-file PHP page that follows a URL through every redirect and shows each hop
with its HTTP status code, then gives the final URL as a clickable link and as raw text.

## Requirements

- PHP 8.0+ with the `curl` extension (`php-curl` / `php8.x-curl` on most distros)

## Install

Copy `index.php` into any directory served by PHP (Apache + mod_php, nginx + php-fpm, …),
then create `config.php` next to it with at least one account (see [Sign-in](#sign-in)).

Quick local test:

    php -S 127.0.0.1:8080

then open http://127.0.0.1:8080/ in a browser (with a `config.php`, or `REQUIRE_AUTH` set to
`false` for a quick look).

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
| `REQUIRE_AUTH` | true | Require sign-in. Without any accounts configured, show a setup error and fetch nothing |
| `TRUST_REMOTE_USER` | false | Also accept a login done by the web server (`REMOTE_USER`); see below |
| `LOGIN_REMEMBER_DAYS` / `LOGIN_SESSION_HOURS` | 30 / 12 | How long a sign-in lasts with and without "Keep me signed in" |

## Security notes

The server makes requests on behalf of whoever uses the page, so by default it refuses
any hop whose host resolves to a private, loopback, link-local or reserved address, and
pins the checked addresses into curl so DNS can't change between the check and the request.
Only `http` and `https` are followed. If the page is reachable from the internet, consider
putting it behind HTTP auth (see below) or a rate limit so it isn't used as an open proxy.

## Sign-in

The page shows its own sign-in form (password managers fill it) and fetches nothing for
anyone who isn't signed in. Accounts live in `config.php` next to `index.php`. Copy
`config.example.php` and add a line per user:

```php
<?php
$AUTH_USERS = [
    'alice' => '$2y$05$...',   // single quotes: the hash contains $ signs
];
```

Make the hash on the server with `htpasswd -nB alice` (copy the part after `alice:`) or
`openssl passwd -6`. No PHP command line is needed.

- Signing in sets an HttpOnly, SameSite=Lax cookie scoped to the page's folder. "Keep me signed in"
  makes it last `LOGIN_REMEMBER_DAYS`; otherwise it ends after `LOGIN_SESSION_HOURS` or when the
  browser closes. The cookie is signed with the user's password hash, so changing a password signs
  that user out everywhere.
- Failed sign-ins wait one second before answering, to slow down guessing.
- `config.php` is listed in `.gitignore`. Block direct downloads of it too (the `server-config/`
  examples do), so the hashes stay private even if PHP ever stops running.
- With no accounts configured, the page shows a configuration error with these steps.

### Using the web server's login instead

If you already protect the page with HTTP basic authentication, set `TRUST_REMOTE_USER` to `true`
so Follow Link accepts the login the server passes as `REMOTE_USER`. `server-config/` has tested
nginx, Apache and `.htaccess` examples.

> **nginx warning:** pass `fastcgi_param REMOTE_USER $remote_user;` only in a location that also
> has `auth_basic`. `$remote_user` is just the name in the browser's `Authorization` header,
> whether or not nginx checked it. With `TRUST_REMOTE_USER` on and no `auth_basic`, anyone could
> claim to be any user.

The browser extension can answer this kind of login prompt for you (see `extension/README.md`).
With the sign-in form you don't need that: sign in once in the browser, and pages the extension
opens use the same cookie.

## Browser extension and Android app

- `extension/`: a Chrome/Firefox extension that adds **Follow redirects** to the right-click
  menu for links. See `extension/README.md`.
- `android/`: an Android app that adds **Follow redirects** to the Share menu and the text
  selection menu, and opens the trace in your default browser. See `android/README.md`.

## Releases

Publishing a GitHub release whose tag matches the extension version (e.g. `v1.3.0`, see
`extension/README.md`) runs the **Build release files** workflow, which attaches:

- `followlink-server-<version>.zip`: `index.php`, `config.example.php`, `server-config/`, this
  README and the license, in a `follow-link/` folder
- `followlink-<version>.zip`: the browser extension (Chrome "Load unpacked")
- `followlink-<version>.xpi`: the extension signed by Mozilla, which installs in Firefox with
  one click (needs Mozilla API secrets, see `extension/README.md`)
- `followlink-<version>.apk`: the Android app (needs signing secrets, see `android/README.md`)

## License

Copyright (c) 2026 Michael J. Kidd

Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0). See [LICENSE](LICENSE).

You may use, modify and share this software, including commercially. If you distribute it, or
run a modified version as a service that others use over a network, you must make your complete
source code available to those users under the same license.

Versions published before this change were released under the MIT license.
