# Follow Link browser extension

Adds **Follow redirects** to the right-click menu for links and highlighted text. Choosing it
opens a new tab with your self-hosted Follow Link page tracing:

- the **highlighted text**, if text is selected and it looks like a URL (`https://…` or
  `host.tld/…`). This also works for plain-text URLs that aren't links.
- otherwise the **link's address** (its `href`).

So to follow the text shown on a link instead of where it points, highlight the text first,
then right-click it.

One codebase works in Chrome/Chromium/Edge and in Firefox 128+ (Manifest V3).

## Settings

The options page opens automatically on install. Enter the address of your Follow Link
page, e.g. `https://example.com/follow/`, and click **Save**. **Test** opens it with a sample link.
If no address is set, using the menu item opens the settings instead.

### Sign-in (optional)

**Using the Follow Link page's own sign-in form?** You don't need this. Sign in once in the
browser (tick "Keep me signed in"), and pages the extension opens use that same sign-in.

If your Follow Link page is instead protected by web-server HTTP authentication (see `server-config/` in the
repository root for nginx and Apache examples), enter the username and password under
**Sign-in**. The extension then answers the server's login request itself, so no prompt appears.

- The browser asks you to allow access to your server's host the first time you save credentials.
  That's the only site the extension gets access to, and it's what lets it answer the login request.
- Credentials are sent only to addresses under the saved page URL, and only once per request.
  If they're wrong, the browser's normal login prompt appears.
- The password is stored unencrypted in the extension's local storage on this device. It is not
  synced. Use a password that is only for this page, and use `https://`.
- Leave the username empty and save to remove stored credentials.

To reopen settings later:
- Chrome: puzzle-piece icon → ⋮ next to Follow Link → Options
- Firefox: `about:addons` → Follow Link → Preferences

## Install

### Chrome / Edge / Brave
1. Open `chrome://extensions`, turn on **Developer mode**.
2. **Load unpacked** → choose this `extension/` folder.

### Firefox
- Quick test (removed on restart): `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick `manifest.json`.
- Permanent: Release Firefox only installs signed add-ons. Run `./build.sh`, upload the zip at
  https://addons.mozilla.org/developers/ as **"On your own"** (unlisted). Mozilla signs it
  automatically and gives you an `.xpi` to install. Firefox Developer Edition / Nightly / ESR can
  instead set `xpinstall.signatures.required` to `false` in `about:config` and install the zip directly.

## Permissions

- `contextMenus`: add the right-click entry
- `storage`: remember your server address (synced with your browser account) and sign-in (this device only)
- `webRequest`, `webRequestAuthProvider`: answer your server's login request with the saved credentials
- Access to your server's host: requested only when you save a username. Without it, nothing is intercepted.

The extension reads no page content. Apart from your own server, it only opens tabs.

## Releasing

1. Bump `"version"` in `manifest.json` and commit.
2. Publish a GitHub release whose tag matches that version, e.g. `v1.1.0` or `1.1.0`.

The **Build release files** workflow checks the tag against the manifest version, runs
`build.sh`, and attaches `followlink-<version>.zip` to the release, along with the server zip
and the Android APK. The extension zip loads in Chrome and can be uploaded to addons.mozilla.org
for Firefox signing.
