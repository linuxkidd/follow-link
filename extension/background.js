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
