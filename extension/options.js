const input = document.getElementById('server');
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

chrome.storage.sync.get('serverUrl').then(({ serverUrl }) => {
  if (serverUrl) input.value = serverUrl;
  else show('Set your server address to enable the menu item.', 'err');
});

document.getElementById('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = normalize(input.value);
  if (!url) {
    show('Enter an http:// or https:// address.', 'err');
    return;
  }
  input.value = url;
  await chrome.storage.sync.set({ serverUrl: url });
  show('Saved.', 'ok');
});

document.getElementById('test').addEventListener('click', () => {
  const url = normalize(input.value);
  if (!url) {
    show('Enter an http:// or https:// address.', 'err');
    return;
  }
  const sep = url.includes('?') ? '&' : '?';
  chrome.tabs.create({ url: url + sep + 'url=' + encodeURIComponent('http://github.com') });
});
