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
- `storage`: remember your server address (synced with your browser account)

The extension reads no page content and has no host permissions. It only opens a tab.

## Releasing

1. Bump `"version"` in `manifest.json` and commit.
2. Publish a GitHub release whose tag matches that version, e.g. `v1.1.0` or `1.1.0`.

The **Build extension on release** workflow checks the tag against the manifest version,
runs `build.sh`, and attaches `followlink-<version>.zip` to the release. That zip loads in
Chrome and can be uploaded to addons.mozilla.org for Firefox signing.
