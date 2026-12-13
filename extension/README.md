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
- **Easiest:** download `followlink-<version>.xpi` from the
  [latest release](https://github.com/linuxkidd/follow-link/releases/latest), then open it in Firefox
  (or drag it onto a Firefox window) and click **Add**. It's signed by Mozilla, so no settings change
  is needed.
- Quick test (removed on restart): `about:debugging#/runtime/this-firefox` → **Load Temporary Add-on…** → pick `manifest.json`.
- Firefox Developer Edition / Nightly / ESR can instead set `xpinstall.signatures.required` to
  `false` in `about:config` and install the zip directly.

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
and the Android APK. The zip loads in Chrome with **Load unpacked**.

### Firefox signing

The workflow also submits the zip to addons.mozilla.org as an **unlisted** add-on (signed, but
not shown in the public catalogue) and attaches the signed `followlink-<version>.xpi`. It needs
two repository secrets (**Settings → Secrets and variables → Actions**), from
https://addons.mozilla.org/developers/addon/api/key/ :

| Secret | Value |
|---|---|
| `AMO_JWT_ISSUER` | JWT issuer, like `user:12345:67` |
| `AMO_JWT_SECRET` | JWT secret |

- Without them, the release still gets the zip and logs a warning that no `.xpi` was made.
- Use the same Mozilla account that owns the add-on ID `followlink@self-hosted`, if you've
  uploaded it by hand before. Another account gets a "duplicate add-on ID" error.
- Mozilla signs each version only once, so a failed signing can't be retried by uploading the
  same version again from a different build. Re-running the workflow is fine: if that version
  was already signed, the job fails, and you can download the `.xpi` from your add-on's page
  on addons.mozilla.org and attach it yourself.
- Unlisted add-ons are usually approved automatically within minutes. The job waits up to
  30 minutes; if Mozilla holds it for manual review, the job fails and the signed file appears
  on addons.mozilla.org once approved.
