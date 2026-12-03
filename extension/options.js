// Copyright (c) 2026 Michael J. Kidd
// SPDX-License-Identifier: AGPL-3.0-only

const server = document.getElementById('server');
const user = document.getElementById('user');
const pass = document.getElementById('pass');
const status = document.getElementById('status');

function show(msg, cls) {
  status.textContent = msg;
  status.className = cls || '';
}

/** Returns a cleaned http(s) URL, or null if the input isn't one. */
function normalize(value) {
  let v = value.trim();
  if (!v) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) v = 'https://' + v;
  try {
    const u = new URL(v);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    // A bare directory like /follow would 301 to /follow/ — save the slash to skip that hop.
    if (!u.search && !u.pathname.endsWith('/') && !/\.[a-z0-9]+$/i.test(u.pathname)) u.pathname += '/';
    return u.href;
  } catch {
    return null;
  }
}

/** Host permission pattern for the server (match patterns can't include a port). */
function originPattern(url) {
  const u = new URL(url);
  return u.protocol + '//' + u.hostname + '/*';
}

Promise.all([chrome.storage.sync.get('serverUrl'), chrome.storage.local.get(['authUser', 'authPass'])])
  .then(([{ serverUrl }, { authUser, authPass }]) => {
    if (serverUrl) server.value = serverUrl;
    else show('Set your server address to enable the menu item.', 'err');
    if (authUser) user.value = authUser;
    if (authPass) pass.value = authPass;
  });

document.getElementById('form').addEventListener('submit', (e) => {
  e.preventDefault();
  const url = normalize(server.value);
  if (!url) {
    show('Enter an http:// or https:// address.', 'err');
    return;
  }
  server.value = url;
  const authUser = user.value.trim();
  const authPass = pass.value;

  // permissions.request must be called straight from the click, before any await.
  const pattern = originPattern(url);
  const permission = authUser ? chrome.permissions.request({ origins: [pattern] }) : Promise.resolve(true);

  permission
    .then(async (granted) => {
      await chrome.storage.sync.set({ serverUrl: url });
      if (authUser) {
        await chrome.storage.local.set({ authUser, authPass });
      } else {
        await chrome.storage.local.remove(['authUser', 'authPass']);
      }
      if (!granted) {
        show('Saved, but sign-in needs access to ' + new URL(url).hostname + '. Save again and allow it.', 'err');
      } else if (authUser && url.startsWith('http:')) {
        show('Saved. Warning: the password is sent unencrypted over http://.', 'err');
      } else {
        show('Saved.', 'ok');
      }
    })
    .catch((err) => show('Could not save: ' + err.message, 'err'));
});

document.getElementById('test').addEventListener('click', () => {
  const url = normalize(server.value);
  if (!url) {
    show('Enter an http:// or https:// address.', 'err');
    return;
  }
  const sep = url.includes('?') ? '&' : '?';
  chrome.tabs.create({ url: url + sep + 'url=' + encodeURIComponent('http://github.com') });
});
