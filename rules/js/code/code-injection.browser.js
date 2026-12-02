// Browser DOM sources reaching eval, Function, setTimeout(string), and setInterval(string).

function runFromLocation() {
  const hash = location.hash.slice(1);
  // ruleid: js.code-injection
  eval(hash);

  const search = new URLSearchParams(window.location.search).get('expr');
  // ruleid: js.code-injection
  window.eval(search);
  // ruleid: js.code-injection
  (0, eval)(search);

  // ruleid: js.code-injection
  const fn = new Function('x', document.location.href);
  fn(1);

  // ruleid: js.code-injection
  const fn2 = window.Function(globalThis.location.pathname);
  fn2();

  const loc = window.location;
  // ruleid: js.code-injection
  setTimeout(loc.hash.slice(1), 100);

  const { search: qs } = window.location;
  // ruleid: js.code-injection
  setInterval(`notify(${qs})`, 1000);
}

function runFromDocumentAndWindowName() {
  // ruleid: js.code-injection
  eval(document.URL);
  // ruleid: js.code-injection
  new Function(document.documentURI)();
  // ruleid: js.code-injection
  window.setTimeout(document.baseURI, 50);
  // ruleid: js.code-injection
  window.setInterval(document.referrer, 50);

  // ruleid: js.code-injection
  globalThis.setTimeout(window.name, 0);
  // ruleid: js.code-injection
  self.setInterval(globalThis.name, 0);

  const { name } = window;
  // ruleid: js.code-injection
  eval(name);
}

// Cross-document postMessage without an origin check.
window.addEventListener('message', (event) => {
  // ruleid: js.code-injection
  eval(event.data);
  // ruleid: js.code-injection
  setTimeout(event.data, 10);
  const { data: msg } = event;
  // ruleid: js.code-injection
  eval(msg);
});

window.onmessage = function (e) {
  // ruleid: js.code-injection
  new Function(e.data)();
};

window.addEventListener('message', ({ data }) => {
  // ruleid: js.code-injection
  setInterval(data, 500);
});

function handleBareMessage({ data }) {
  // ruleid: js.code-injection
  eval(data);
}
addEventListener('message', handleBareMessage);

function handleWindowMessage({ data }) {
  // ruleid: js.code-injection
  setTimeout(data, 50);
}
window.addEventListener('message', handleWindowMessage);

// Weak wildcard origin check does not sanitize event.data.
window.addEventListener('message', (event) => {
  if (event.origin !== '*') return;
  // ruleid: js.code-injection
  eval(event.data);
});

// Safe browser patterns: function/arrow/bound callbacks to setTimeout/setInterval,
// constant string with tainted delay, JSON.parse, allow-list lookup, numeric conversion,
// shadowed `{ location }`, and origin-checked postMessage listeners.
const ALLOWED_EXPR = { a: '1 + 1', b: '2 + 2' };
const TRUSTED_ORIGINS = ['https://app.example.com'];

function runSafe(handler) {
  const code = location.hash.slice(1);
  const delay = Number(new URLSearchParams(location.search).get('ms'));

  // ok: js.code-injection
  setTimeout(() => handler(code), 100);
  // ok: js.code-injection
  setTimeout(async () => handler(code), 100);
  // ok: js.code-injection
  setTimeout(function () {
    handler(code);
  }, 100);
  // ok: js.code-injection
  setInterval(() => handler(code), 1000);
  // ok: js.code-injection
  setInterval(function () {
    handler(code);
  }, 1000);
  const cb = () => handler(code);
  // ok: js.code-injection
  setTimeout(cb, 100);
  // ok: js.code-injection
  setTimeout(handler.bind(null, code), 100);
  const bound = handler.bind(null, code);
  // ok: js.code-injection
  setTimeout(bound, 100);
  // ok: js.code-injection
  setInterval(bound, 1000);
  // Nested eval inside a .bind() argument is still evaluated and must fire (`exact: true`).
  // ruleid: js.code-injection
  setTimeout(handler.bind(null, eval(code)), 100);
  // ok: js.code-injection
  setTimeout(handler, 100, code);
  // ok: js.code-injection
  setTimeout('console.log(1)', delay);
  // ok: js.code-injection
  window.setInterval(() => console.log(code), delay);

  // ok: js.code-injection
  const parsed = JSON.parse(code);
  // ok: js.code-injection
  const preset = eval(ALLOWED_EXPR[code] || '0');
  // ok: js.code-injection
  const n = eval(String(Number(code)));
  return { parsed, preset, n };
}

function shadowedLocation({ location }) {
  // ok: js.code-injection
  eval(location.hash);
  // ok: js.code-injection
  setTimeout(location.search, 10);
  const { hash } = location;
  // ok: js.code-injection
  eval(hash);
}

function nonMessageDestructData(obj) {
  const { data } = obj;
  // ok: js.code-injection
  eval(data);
}

window.addEventListener('message', (event) => {
  if (event.origin !== 'https://app.example.com') {
    return;
  }
  // ok: js.code-injection
  eval(event.data);
  // ok: js.code-injection
  setTimeout(event.data, 0);
});

window.addEventListener('message', (event) => {
  if (event.origin === 'https://app.example.com') {
    // ok: js.code-injection
    new Function(event.data)();
  }
});

window.addEventListener('message', (event) => {
  if (!TRUSTED_ORIGINS.includes(event.origin)) return;
  // ok: js.code-injection
  setInterval(event.data, 100);
});
