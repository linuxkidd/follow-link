// Copyright (c) 2026 Michael J. Kidd
// SPDX-License-Identifier: AGPL-3.0-only
//
// Follow Link — context-menu entry that sends a link to a self-hosted Follow Link page.
// Works in Chrome (service worker) and Firefox (event page); both expose the promise-based chrome.* API.

const MENU_ID = 'followlink-follow';

function createMenu() {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_ID,
      title: 'Follow redirects',
      // 'selection' lets highlighted text (including plain-text URLs that aren't links) be followed
      contexts: ['link', 'selection'],
    });
  });
}

// Chrome keeps menus across restarts; Firefox event pages may not, so (re)create on both events.
chrome.runtime.onInstalled.addListener((details) => {
  createMenu();
  if (details.reason === 'install') {
    chrome.runtime.openOptionsPage();
  }
});
chrome.runtime.onStartup.addListener(createMenu);

/** Build the request URL: server base + url=<link>, respecting any query string already in the base. */
function buildFollowUrl(base, link) {
  const sep = base.includes('?') ? (/[?&]$/.test(base) ? '' : '&') : '?';
  return base + sep + 'url=' + encodeURIComponent(link);
}

/**
 * Return the highlighted text if it looks like a URL ("https://…" or "host.tld/…"), else null.
 * Surrounding whitespace, quotes and angle brackets, and trailing sentence punctuation, are dropped.
 */
function selectionAsUrl(text) {
  if (!text) return null;
  const t = text.trim()
    .replace(/^[<"'\u201c\u2018]+/, '')
    .replace(/[>"'\u201d\u2019.,;:!]+$/, '');
  if (!t || /\s/.test(t)) return null;
  if (/^https?:\/\/\S+$/i.test(t)) return t;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(:\d+)?([\/?#]\S*)?$/i.test(t)) return t;
  return null;
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_ID) return;

  // Highlighted text wins when it looks like a URL; otherwise use the link under the cursor.
  // A non-URL selection with no link is still sent, and the page will report what it can't resolve.
  const target = selectionAsUrl(info.selectionText) || info.linkUrl || (info.selectionText || '').trim();
  if (!target) return;

  const { serverUrl } = await chrome.storage.sync.get('serverUrl');
  if (!serverUrl) {
    chrome.runtime.openOptionsPage();
    return;
  }

  const props = { url: buildFollowUrl(serverUrl, target), active: true };
  if (tab && tab.id !== undefined && tab.id >= 0) {
    props.index = tab.index + 1;
    props.openerTabId = tab.id;
    props.windowId = tab.windowId; // same window, so private/incognito windows stay private
  }
  chrome.tabs.create(props);
});

// ---------------------------------------------------------------------------
// HTTP authentication (basic/digest) for the Follow Link server
// ---------------------------------------------------------------------------
// When the server asks for credentials, answer with the saved username/password instead of
// showing the browser's login prompt. Only requests under the saved server URL get them, and
// only once per request: if they're rejected, the browser's own prompt appears as usual.
// Needs host permission for the server, which the options page requests when credentials are saved.

const triedAuth = new Set();

async function credentialsFor(details) {
  if (details.isProxy || triedAuth.has(details.requestId)) return null;

  const [{ serverUrl }, { authUser, authPass }] = await Promise.all([
    chrome.storage.sync.get('serverUrl'),
    chrome.storage.local.get(['authUser', 'authPass']),
  ]);
  if (!serverUrl || !authUser) return null;

  let prefix;
  try {
    const u = new URL(serverUrl);
    prefix = u.origin + u.pathname.replace(/[^/]*$/, ''); // directory of the page, e.g. https://host/follow/
  } catch {
    return null;
  }
  if (!details.url.startsWith(prefix)) return null;

  triedAuth.add(details.requestId);
  setTimeout(() => triedAuth.delete(details.requestId), 60000);
  return { username: authUser, password: authPass || '' };
}

const AUTH_FILTER = { urls: ['http://*/*', 'https://*/*'] };
try {
  // Chrome (and newer Firefox): asynchronous reply through a callback.
  chrome.webRequest.onAuthRequired.addListener((details, callback) => {
    credentialsFor(details)
      .then((c) => callback(c ? { authCredentials: c } : {}))
      .catch(() => callback({}));
  }, AUTH_FILTER, ['asyncBlocking']);
} catch {
  // Firefox without 'asyncBlocking': a blocking listener may return a Promise instead.
  chrome.webRequest.onAuthRequired.addListener(
    (details) => credentialsFor(details).then((c) => (c ? { authCredentials: c } : {})).catch(() => ({})),
    AUTH_FILTER,
    ['blocking'],
  );
}
