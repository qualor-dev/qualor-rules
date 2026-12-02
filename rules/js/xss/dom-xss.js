const React = require('react');
const sanitizeHtml = require('sanitize-html');
const escapeHtml = require('escape-html');
const he = require('he');
const { escape: cjsHeEscape, encode: cjsHeEncode } = require('he');
const { escape, encode } = require('he');
const validator = require('validator');
const validatorEscape = require('validator/lib/escape');
const createDOMPurify = require('dompurify');
const isoPurify = require('isomorphic-dompurify');

const ALLOWED_ORIGINS = ['https://trusted.example', 'https://app.trusted.example'];
const TRUSTED_ORIGIN_SET = new Set(['https://trusted.example']);

// --- Browser DOM location sources into HTML sinks ---

function locationSourcesIntoSinks(el, iframe, range) {
  // ruleid: js.dom-xss
  el.innerHTML = window.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML += window.location.search;
  // ruleid: js.dom-xss
  el.outerHTML = window.location.href;
  // ruleid: js.dom-xss
  el.outerHTML += window.location.pathname;
  // ruleid: js.dom-xss
  el.insertAdjacentHTML('beforeend', window.location.toString());

  // ruleid: js.dom-xss
  el.innerHTML = document.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = document.location.search;
  // ruleid: js.dom-xss
  el.innerHTML = document.location.href;
  // ruleid: js.dom-xss
  el.innerHTML = document.location.pathname;
  // ruleid: js.dom-xss
  el.innerHTML = document.location.toString();

  // ruleid: js.dom-xss
  el.innerHTML = window.document.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = window.document.location.search;
  // ruleid: js.dom-xss
  el.innerHTML = window.document.location.href;
  // ruleid: js.dom-xss
  el.innerHTML = window.document.location.pathname;
  // ruleid: js.dom-xss
  el.innerHTML = window.document.location.toString();

  // ruleid: js.dom-xss
  el.innerHTML = globalThis.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.location.search;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.location.href;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.location.pathname;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.location.toString();

  // ruleid: js.dom-xss
  el.innerHTML = self.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = self.location.search;
  // ruleid: js.dom-xss
  el.innerHTML = self.location.href;
  // ruleid: js.dom-xss
  el.innerHTML = self.location.pathname;
  // ruleid: js.dom-xss
  el.innerHTML = self.location.toString();

  // ruleid: js.dom-xss
  el.innerHTML = location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = location.search;
  // ruleid: js.dom-xss
  el.innerHTML = location.href;
  // ruleid: js.dom-xss
  el.innerHTML = location.pathname;
  // ruleid: js.dom-xss
  el.innerHTML = location.toString();

  const params = new URLSearchParams(window.location.search);
  const queryVal = params.get('q');
  // ruleid: js.dom-xss
  el.innerHTML = '<p>' + queryVal + '</p>';

  const parsedUrl = new URL(window.location.href);
  // ruleid: js.dom-xss
  el.innerHTML = `<span>${parsedUrl.searchParams.get('tab')}</span>`;

  const directUrl = new URL(window.location);
  // ruleid: js.dom-xss
  iframe.srcdoc = directUrl.hash;

  // ruleid: js.dom-xss
  range.createContextualFragment(window.location.hash);

  // iframe.setAttribute('srcdoc', ...) sets raw HTML (case-insensitive attribute name).
  // ruleid: js.dom-xss
  iframe.setAttribute('srcdoc', window.location.hash);
  // ruleid: js.dom-xss
  iframe.setAttribute('SRCDOC', window.location.search);

  // Optional chaining on browser DOM sources.
  // ruleid: js.dom-xss
  el.innerHTML = window.location?.hash;
  // ruleid: js.dom-xss
  el.innerHTML = window?.location.search;
  // ruleid: js.dom-xss
  el.innerHTML = window?.location?.href;
  // ruleid: js.dom-xss
  el.innerHTML = document?.referrer;
  // ruleid: js.dom-xss
  el.innerHTML = window?.name;

  // Aliased window.location preserves tainted properties while keeping safe ones quiet.
  const loc = window.location;
  // ruleid: js.dom-xss
  el.innerHTML = loc.hash;
  // ok: js.dom-xss
  el.innerHTML = loc.origin;

  const docLoc = document.location;
  // ruleid: js.dom-xss
  el.innerHTML = docLoc.search;

  const globalLoc = globalThis.location;
  // ruleid: js.dom-xss
  el.innerHTML = globalLoc.href;

  const selfLoc = self.location;
  // ruleid: js.dom-xss
  el.innerHTML = selfLoc.pathname;

  const winDocLoc = window.document.location;
  // ruleid: js.dom-xss
  el.innerHTML = winDocLoc.toString();
}

function destructuredLocationSources(el) {
  const { hash, search, href, pathname } = window.location;
  // ruleid: js.dom-xss
  el.innerHTML = hash;
  // ruleid: js.dom-xss
  el.innerHTML = search;
  // ruleid: js.dom-xss
  el.innerHTML = href;
  // ruleid: js.dom-xss
  el.innerHTML = pathname;

  const { hash: docHash, origin: docOrigin } = document.location;
  // ruleid: js.dom-xss
  el.innerHTML = docHash;
  // ok: js.dom-xss
  el.innerHTML = docOrigin;

  const { search: winDocSearch } = window.document.location;
  // ruleid: js.dom-xss
  el.innerHTML = winDocSearch;

  const { href: globalHref } = globalThis.location;
  // ruleid: js.dom-xss
  el.innerHTML = globalHref;

  const { pathname: selfPath } = self.location;
  // ruleid: js.dom-xss
  el.innerHTML = selfPath;

  const { hash: bareHash } = location;
  // ruleid: js.dom-xss
  el.innerHTML = bareHash;
}

// --- Document URL and window.name sources ---

function documentAndWindowNameSources(el, iframe) {
  // ruleid: js.dom-xss
  document.write(document.URL);
  // ruleid: js.dom-xss
  document.writeln(document.documentURI);
  // ruleid: js.dom-xss
  window.document.write('<p>', document.baseURI, '</p>');
  // ruleid: js.dom-xss
  window.document.writeln(document.referrer);

  // ruleid: js.dom-xss
  globalThis.document.write(window.document.URL);
  // ruleid: js.dom-xss
  globalThis.document.writeln(window.document.documentURI);
  // ruleid: js.dom-xss
  self.document.write(window.document.baseURI);
  // ruleid: js.dom-xss
  self.document.writeln(window.document.referrer);

  // ruleid: js.dom-xss
  el.innerHTML = globalThis.document.URL;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.document.documentURI;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.document.baseURI;
  // ruleid: js.dom-xss
  el.innerHTML = globalThis.document.referrer;

  // ruleid: js.dom-xss
  el.innerHTML = self.document.URL;
  // ruleid: js.dom-xss
  el.innerHTML = self.document.documentURI;
  // ruleid: js.dom-xss
  el.innerHTML = self.document.baseURI;
  // ruleid: js.dom-xss
  el.innerHTML = self.document.referrer;

  const { URL: currentUrl, documentURI: docUri, baseURI: baseUri, referrer: ref } = document;
  // ruleid: js.dom-xss
  el.innerHTML = currentUrl;
  // ruleid: js.dom-xss
  el.innerHTML = docUri;
  // ruleid: js.dom-xss
  el.innerHTML = baseUri;
  // ruleid: js.dom-xss
  el.innerHTML = ref;

  // Multi-line destructured document.URL.
  const {
    URL: multiLineDocUrl,
  } = document;
  // ruleid: js.dom-xss
  el.innerHTML = multiLineDocUrl;

  // Destructured window.name and globalThis.name (non-window objects stay quiet).
  const { name: winName } = window;
  // ruleid: js.dom-xss
  el.innerHTML = winName;
  const { name } = globalThis;
  // ruleid: js.dom-xss
  el.innerHTML = name;
  const userObj = { name: 'Ada' };
  const { name: userName } = userObj;
  // ok: js.dom-xss
  el.innerHTML = userName;

  // ruleid: js.dom-xss
  iframe.contentDocument.write(window.name);
  // ruleid: js.dom-xss
  iframe.contentDocument.writeln(globalThis.name);
}

// --- DOMParser.parseFromString and React.createElement sinks ---

function domParserAndReactCreateElement(el) {
  const parser = new DOMParser();
  const payload = window.location.hash;

  // ruleid: js.dom-xss
  parser.parseFromString(payload, 'text/html');
  // ruleid: js.dom-xss
  parser.parseFromString(payload, 'image/svg+xml');
  // ruleid: js.dom-xss
  parser.parseFromString(payload, 'application/xhtml+xml');
  // ruleid: js.dom-xss
  parser.parseFromString(payload, 'text/xml');
  // ruleid: js.dom-xss
  parser.parseFromString(payload, 'application/xml');

  // Non-HTML/XML MIME types are not markup sinks.
  // ok: js.dom-xss
  parser.parseFromString(payload, 'text/plain');
  // ok: js.dom-xss
  parser.parseFromString(payload, 'application/json');

  // Direct inert text extraction from a detached parsed document.
  // ok: js.dom-xss
  el.textContent = new DOMParser().parseFromString(payload, 'text/html').body.textContent;
  // ok: js.dom-xss
  el.textContent = parser.parseFromString(payload, 'text/html').documentElement.textContent;
  // ok: js.dom-xss
  el.textContent = parser.parseFromString(payload, 'text/html').body.innerText;

  // Non-JSX/createElement calls holding a dangerouslySetInnerHTML property are not sinks.
  // ok: js.dom-xss
  console.log({ dangerouslySetInnerHTML: { __html: payload } });
  // ok: js.dom-xss
  console.log('div', { dangerouslySetInnerHTML: { __html: payload } });

  const jsx = (type, props) => ({ type, props });
  // ruleid: js.dom-xss
  jsx('div', { dangerouslySetInnerHTML: { __html: payload } });

  // ruleid: js.dom-xss
  return React.createElement('div', { dangerouslySetInnerHTML: { __html: payload } });
}

// --- postMessage sources: unguarded (ruleid), guarded (ok), and weak guards (ruleid) ---

function unguardedPostMessageListeners(el) {
  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  globalThis.addEventListener('message', function (e) {
    // ruleid: js.dom-xss
    el.innerHTML = e.data.html;
  });

  self.addEventListener('message', (e) => {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  });

  addEventListener('message', (e) => {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  }, false);

  // ruleid: js.dom-xss
  window.addEventListener('message', (e) => (el.innerHTML = e.data));

  window.onmessage = (e) => {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  };

  globalThis.onmessage = function (e) {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  };

  self.onmessage = (e) => {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  };

  onmessage = (e) => {
    // ruleid: js.dom-xss
    el.innerHTML = e.data;
  };

  window.addEventListener('message', ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data: incoming }) => {
    // ruleid: js.dom-xss
    el.innerHTML = incoming;
  });

  window.onmessage = ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  };

  globalThis.addEventListener('message', ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  self.addEventListener('message', ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  addEventListener('message', ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  globalThis.onmessage = ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  };

  self.onmessage = ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  };

  onmessage = ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  };

  window.addEventListener('message', (event) => {
    const { data } = event;
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', (event) => {
    const { data: htmlChunk } = event;
    // ruleid: js.dom-xss
    el.innerHTML = htmlChunk;
  });

  function onWindowMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }
  window.addEventListener('message', onWindowMessage);

  const handleWindowMessage = (event) => {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  };
  window.addEventListener('message', handleWindowMessage);

  function onBareMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }
  addEventListener('message', onBareMessage);

  function onGlobalMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }
  globalThis.addEventListener('message', onGlobalMessage);

  function onSelfMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }
  self.addEventListener('message', onSelfMessage);

  function onWinOnMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }
  window.onmessage = onWinOnMessage;

  // Hoisted named message handler registered before its declaration.
  window.addEventListener('message', onHoistedMessage);
  function onHoistedMessage(event) {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  }

  // Named message handlers that destructure `{ data }` in their parameter list.
  function onDestructuredNamed({ data }) {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  }
  window.addEventListener('message', onDestructuredNamed);

  const onDestructuredArrow = ({ data }) => {
    // ruleid: js.dom-xss
    el.innerHTML = data;
  };
  window.addEventListener('message', onDestructuredArrow);

  // Unrelated function destructuring `{ data }` not registered as a message listener.
  function unrelatedDestruct({ data }) {
    // ok: js.dom-xss
    el.innerHTML = data;
  }
  unrelatedDestruct({ data: 'static' });
}

function guardedPostMessageListeners(el) {
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') {
      console.warn('rejected origin');
      return;
    }
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if ('https://trusted.example' !== event.origin) {
      throw new Error('unexpected origin');
    }
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== window.location.origin) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example' || !event.data) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (!event.data || event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if ('https://trusted.example' === event.origin) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.origin === 'https://trusted.example' && event.data) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if ('https://trusted.example' === event.origin && event.data) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.data && event.origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (!ALLOWED_ORIGINS.includes(event.origin)) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (!TRUSTED_ORIGIN_SET.has(event.origin)) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (ALLOWED_ORIGINS.indexOf(event.origin) === -1) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (ALLOWED_ORIGINS.includes(event.origin)) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (TRUSTED_ORIGIN_SET.has(event.origin)) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (!ALLOWED_ORIGINS.includes(origin)) return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (!TRUSTED_ORIGIN_SET.has(origin)) return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (ALLOWED_ORIGINS.includes(origin)) {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (TRUSTED_ORIGIN_SET.has(origin)) {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  window.addEventListener('message', (event) => {
    const payload = event.data;
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = payload;
  });

  window.addEventListener('message', (event) => {
    const { data, origin } = event;
    if (origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', (event) => {
    const { data, origin } = event;
    if (!ALLOWED_ORIGINS.includes(origin)) return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', (event) => {
    const { data, origin } = event;
    if (ALLOWED_ORIGINS.includes(origin)) {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  window.onmessage = (event) => {
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  };

  const onTrustedMessage = (event) => {
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  };
  window.addEventListener('message', onTrustedMessage);

  // Guarded named destructured handler.
  function onSafeDestructured({ data, origin }) {
    if (origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = data;
  }
  window.addEventListener('message', onSafeDestructured);

  // Destructured positive equality guards (`origin === '...'`).
  window.addEventListener('message', ({ data, origin }) => {
    if (origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  window.addEventListener('message', (event) => {
    const { data, origin } = event;
    if (origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  // Destructuring `const { data } = event;` AFTER an early-exit guard or INSIDE a positive guard.
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') return;
    const { data } = event;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin === 'https://trusted.example') {
      const { data: safeHtml } = event;
      // ok: js.dom-xss
      el.innerHTML = safeHtml;
    }
  });

  window.addEventListener('message', (event) => {
    if (!ALLOWED_ORIGINS.includes(event.origin)) return;
    const { data } = event;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  // Strict multi-origin allow-lists (every operand checks event.origin against a trusted origin).
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://a.example' && event.origin !== 'https://b.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin === 'https://a.example' || event.origin === 'https://b.example') {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (origin !== 'https://a.example' && origin !== 'https://b.example') return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (origin === 'https://a.example' || origin === 'https://b.example') {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  // 2-statement allow-list early exits, indexOf variants, else branches, copied data, and loose ==/!=.
  window.addEventListener('message', (event) => {
    if (!ALLOWED_ORIGINS.includes(event.origin)) {
      console.warn('rejected origin');
      return;
    }
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (!TRUSTED_ORIGIN_SET.has(event.origin)) {
      console.warn('rejected origin');
      return;
    }
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (ALLOWED_ORIGINS.indexOf(event.origin) < 0) return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (ALLOWED_ORIGINS.indexOf(event.origin) !== -1) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (ALLOWED_ORIGINS.indexOf(event.origin) >= 0) {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') {
      console.warn('bad origin');
    } else {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (!ALLOWED_ORIGINS.includes(event.origin)) {
      console.warn('bad origin');
    } else {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    const copied = event.data;
    if (!ALLOWED_ORIGINS.includes(event.origin)) return;
    // ok: js.dom-xss
    el.innerHTML = copied;
  });

  window.addEventListener('message', (event) => {
    const copied = event.data;
    if (event.origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = copied;
    }
  });

  window.addEventListener('message', (event) => {
    const copied = event.data;
    if (event.origin !== 'https://trusted.example') {
      console.warn('rejected');
      return;
    }
    // ok: js.dom-xss
    el.innerHTML = copied;
  });

  window.addEventListener('message', (event) => {
    if (event.origin != 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin == 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    }
  });
}

function weakOrBrokenPostMessageGuards(el, other) {
  // Wildcard, empty string, and 'null' inequality checks allow arbitrary attacker origins.
  window.addEventListener('message', (event) => {
    if (event.origin !== '*') return;
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== '') return;
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'null') return;
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  // Tautology or truthiness check.
  window.addEventListener('message', (event) => {
    if (event.origin === event.origin) {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.origin) {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  // Substring and prefix checks on event.origin can be bypassed.
  window.addEventListener('message', (event) => {
    if (event.origin.includes('trusted.example')) {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.origin.startsWith('https://trusted.example')) {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  // Missing early exit: logs without returning or throwing.
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') {
      console.warn('bad origin');
    }
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  // Sink inside the else branch of a positive check stays untrusted.
  window.addEventListener('message', (event) => {
    if (event.origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = event.data;
    } else {
      // ruleid: js.dom-xss
      other.innerHTML = event.data;
    }
  });

  // Sink before the guard stays untrusted.
  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
    if (event.origin !== 'https://trusted.example') return;
  });

  // Sink inside the failing guard branch stays untrusted.
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
      return;
    }
  });

  // Guarding event.origin does not sanitize window.location.hash in the same listener.
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
    // ruleid: js.dom-xss
    other.innerHTML = window.location.hash;
  });

  // Sink BEFORE early-exit guard on copied or destructured event.data stays untrusted.
  window.addEventListener('message', (event) => {
    const copied = event.data;
    // ruleid: js.dom-xss
    el.innerHTML = copied;
    if (event.origin !== 'https://trusted.example') return;
  });

  window.addEventListener('message', (event) => {
    const { data } = event;
    // ruleid: js.dom-xss
    el.innerHTML = data;
    if (event.origin !== 'https://trusted.example') return;
  });

  // Tautology bypass on destructured `{ data, origin }`.
  window.addEventListener('message', ({ data, origin }) => {
    if (origin !== origin) return;
    // ruleid: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }) => {
    if (origin === origin) {
      // ruleid: js.dom-xss
      el.innerHTML = data;
    }
  });

  // Unbraced single-statement sinks in failing guard branches stay untrusted.
  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (event.origin !== 'https://trusted.example') return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if ('https://trusted.example' !== event.origin) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (event.origin != 'https://trusted.example') return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (event.origin !== 'https://trusted.example' || !event.data) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (!event.data || event.origin !== 'https://trusted.example') return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (event.origin !== 'https://a.example' && event.origin !== 'https://b.example') return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (!ALLOWED_ORIGINS.includes(event.origin)) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (!TRUSTED_ORIGIN_SET.has(event.origin)) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (ALLOWED_ORIGINS.indexOf(event.origin) === -1) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    // ruleid: js.dom-xss
    if (ALLOWED_ORIGINS.indexOf(event.origin) < 0) return (el.innerHTML = event.data);
  });

  window.addEventListener('message', (event) => {
    const copied = event.data;
    // ruleid: js.dom-xss
    if (event.origin !== 'https://trusted.example') return (el.innerHTML = copied);
  });

  window.addEventListener('message', ({ data, origin }) => {
    // ruleid: js.dom-xss
    if (origin !== 'https://trusted.example') return (el.innerHTML = data);
  });

  window.addEventListener('message', ({ data, origin }) => {
    // ruleid: js.dom-xss
    if (origin !== 'https://a.example' && origin !== 'https://b.example') return (el.innerHTML = data);
  });

  window.addEventListener('message', ({ data, origin }) => {
    // ruleid: js.dom-xss
    if (!ALLOWED_ORIGINS.includes(origin)) return (el.innerHTML = data);
  });

  window.addEventListener('message', ({ data, origin }) => {
    // ruleid: js.dom-xss
    if (!TRUSTED_ORIGIN_SET.has(origin)) return (el.innerHTML = data);
  });

  // Mixed compound checks (non-origin operand weakens the guard) stay untrusted.
  const isProd = false;
  const isDev = true;
  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://trusted.example' && isProd) return;
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', (event) => {
    if (event.origin === 'https://trusted.example' || isDev) {
      // ruleid: js.dom-xss
      el.innerHTML = event.data;
    }
  });

  window.addEventListener('message', (event) => {
    if (event.origin !== 'https://a.example' && event.origin !== '*') return;
    // ruleid: js.dom-xss
    el.innerHTML = event.data;
  });
}

// --- Safe DOM APIs and non-DOM look-alikes ---

function safeDomApisAndLookalikes(el, name, port, stream) {
  const raw = window.location.hash;

  // Safe text / attribute APIs.
  // ok: js.dom-xss
  el.textContent = raw;
  // ok: js.dom-xss
  el.innerText = raw;
  // ok: js.dom-xss
  document.createTextNode(raw);
  // ok: js.dom-xss
  el.setAttribute('title', raw);
  // ok: js.dom-xss
  el.setAttribute('data-foo', raw);

  // Tainted 1st position argument of insertAdjacentHTML with constant HTML is not XSS.
  // ok: js.dom-xss
  el.insertAdjacentHTML(raw, '<p>Static</p>');

  // Safe location properties (page's own origin / host / protocol).
  // ok: js.dom-xss
  el.innerHTML = window.location.origin;
  // ok: js.dom-xss
  el.innerHTML = window.location.protocol;
  // ok: js.dom-xss
  el.innerHTML = window.location.host;
  // ok: js.dom-xss
  el.innerHTML = window.location.hostname;
  // ok: js.dom-xss
  el.innerHTML = window.location.port;

  // Bare name parameter and self.name on arbitrary object are not window.name.
  // ok: js.dom-xss
  el.innerHTML = name;
  const self = { name: 'widget' };
  // ok: js.dom-xss
  el.innerHTML = self.name;

  // Non-window message listener (MessagePort) and non-message window event.
  port.addEventListener('message', (event) => {
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });
  window.addEventListener('click', (event) => {
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  // Non-document .write() is not document.write().
  // ok: js.dom-xss
  stream.write(raw);

  // Constants.
  // ok: js.dom-xss
  el.innerHTML = '<strong>Welcome</strong>';
}

function shadowedLocationParam(el, location) {
  // Local parameter shadowing global location is not browser window.location.
  // ok: js.dom-xss
  el.innerHTML = location.href;
  const { hash } = location;
  // ok: js.dom-xss
  el.innerHTML = hash;
}

const shadowedLocationArrow = (el, location) => {
  // ok: js.dom-xss
  el.innerHTML = location.search;
  const { pathname } = location;
  // ok: js.dom-xss
  el.innerHTML = pathname;
};

function shadowedLocationCallback(el, items) {
  items.forEach(function (location) {
    // ok: js.dom-xss
    el.innerHTML = location.hash;
    const { href } = location;
    // ok: js.dom-xss
    el.innerHTML = href;
  });
}

function shadowedLocalLocation(el) {
  const location = { href: 'https://example.com/docs', hash: '#top' };
  // ok: js.dom-xss
  el.innerHTML = location.href;
  const { hash } = location;
  // ok: js.dom-xss
  el.innerHTML = hash;
}

function destructuredLocationParam(el, { html, location }) {
  // ok: js.dom-xss
  el.innerHTML = location.href;
  const { hash } = location;
  // ok: js.dom-xss
  el.innerHTML = hash;
  return html;
}

const destructuredLocationArrow = (el, { location }) => {
  // ok: js.dom-xss
  el.innerHTML = location.search;
};

function destructuredLocalPropsLocation(el, props) {
  const { location } = props;
  // ok: js.dom-xss
  el.innerHTML = location.pathname;
  const { hash } = location;
  // ok: js.dom-xss
  el.innerHTML = hash;
}

function destructuredBrowserLocation(el) {
  const { location } = window;
  // ruleid: js.dom-xss
  el.innerHTML = location.hash;
}

function destructuredDocumentLocation(el) {
  const { location } = document;
  // ruleid: js.dom-xss
  el.innerHTML = location.search;
}

function renamedLocationParam(el, { location: loc }) {
  // Renaming the prop to `loc` leaves bare `location` referring to window.location.
  // ruleid: js.dom-xss
  el.innerHTML = location.hash;
  return loc;
}

// Server-side Express handler data belongs to js.xss, not js.dom-xss.
function expressHandler(req, res) {
  const el = { innerHTML: '' };
  // ok: js.dom-xss
  el.innerHTML = req.query.name;
  res.send('ok');
}

// --- Sanitizers, numeric/boolean conversions, allow-lists, and non-sanitizers ---

function sanitizersAndConversions(el) {
  const raw = window.location.hash;
  const purify = createDOMPurify(window);

  // Global DOMPurify, window.DOMPurify, globalThis.DOMPurify, and non-DOMPurify-named import.
  // ok: js.dom-xss
  el.innerHTML = DOMPurify.sanitize(raw);
  // ok: js.dom-xss
  el.innerHTML = window.DOMPurify.sanitize(raw);
  // ok: js.dom-xss
  el.innerHTML = globalThis.DOMPurify.sanitize(raw);
  // ok: js.dom-xss
  el.innerHTML = isoPurify.sanitize(raw);

  // Imported DOMPurify factory instance and inline call.
  // ok: js.dom-xss
  el.innerHTML = purify.sanitize(raw);
  // ok: js.dom-xss
  el.innerHTML = createDOMPurify(window).sanitize(raw);

  // sanitize-html, escape-html, he, validator.
  // ok: js.dom-xss
  el.innerHTML = sanitizeHtml(raw);
  // ok: js.dom-xss
  el.innerHTML = escapeHtml(raw);
  // ok: js.dom-xss
  el.innerHTML = he.escape(raw);
  // ok: js.dom-xss
  el.innerHTML = he.encode(raw);
  // ok: js.dom-xss
  el.innerHTML = cjsHeEscape(raw);
  // ok: js.dom-xss
  el.innerHTML = cjsHeEncode(raw);
  // ok: js.dom-xss
  el.innerHTML = escape(raw);
  // ok: js.dom-xss
  el.innerHTML = encode(raw);
  // ok: js.dom-xss
  el.innerHTML = validator.escape(raw);
  // ok: js.dom-xss
  el.innerHTML = validatorEscape(raw);

  // Numeric and boolean conversions and comparisons.
  // ok: js.dom-xss
  el.innerHTML = String(Number(raw));
  // ok: js.dom-xss
  el.innerHTML = String(parseInt(raw, 10));
  // ok: js.dom-xss
  el.innerHTML = String(parseFloat(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Number.parseInt(raw, 10));
  // ok: js.dom-xss
  el.innerHTML = String(Number.parseFloat(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Boolean(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Math.floor(raw));
  // ok: js.dom-xss
  el.innerHTML = String(isNaN(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Number.isNaN(raw));
  // ok: js.dom-xss
  el.innerHTML = String(isFinite(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Number.isFinite(raw));
  // ok: js.dom-xss
  el.innerHTML = String(Number.isInteger(raw));
  // ok: js.dom-xss
  el.innerHTML = String(raw === 'ok');
  // ok: js.dom-xss
  el.innerHTML = String(raw !== 'ok');
  // ok: js.dom-xss
  el.innerHTML = String(raw == 'ok');
  // ok: js.dom-xss
  el.innerHTML = String(raw != 'ok');
  // ok: js.dom-xss
  el.innerHTML = String(raw < 'z');
  // ok: js.dom-xss
  el.innerHTML = String(raw <= 'z');
  // ok: js.dom-xss
  el.innerHTML = String(raw > 'a');
  // ok: js.dom-xss
  el.innerHTML = String(raw >= 'a');
  // ok: js.dom-xss
  el.innerHTML = String(!raw);
  // ok: js.dom-xss
  el.innerHTML = String(raw instanceof String);
  // ok: js.dom-xss
  el.innerHTML = typeof raw;

  // Look-alike sanitize() method on an arbitrary object is NOT DOMPurify.
  const cleaner = { sanitize: (s) => s.trim() };
  // ruleid: js.dom-xss
  el.innerHTML = cleaner.sanitize(raw);

  // JSON.stringify() and encodeURIComponent() do NOT prevent HTML XSS.
  // ruleid: js.dom-xss
  el.innerHTML = JSON.stringify({ q: raw });
  // ruleid: js.dom-xss
  el.innerHTML = "<a href='" + encodeURIComponent(raw) + "'>link</a>";

  // exact: true check - a sink inside an argument of a conversion or comparison still fires.
  // ruleid: js.dom-xss
  const n = Number((el.innerHTML = raw));
  // ruleid: js.dom-xss
  const eq = (el.innerHTML = raw) === 'x';
  return [n, eq];
}

// Constant allow-list tables (object, array, Map, Object.freeze).
const BANNERS = {
  // Safe static HTML entries.
  info: '<p>Info</p>',
  warn: '<p>Warning</p>',
};
const TABS = Object.freeze(['<b>One</b>', '<b>Two</b>']);
const TEMPLATES = new Map([
  ['a', '<span>A</span>'],
  ['b', '<span>B</span>'],
]);
const MUTATED_BANNERS = {
  info: '<p>Info</p>',
};

function allowListTables(el) {
  const key = new URLSearchParams(window.location.search).get('tab');
  // ok: js.dom-xss
  el.innerHTML = BANNERS[key] || '<p>Default</p>';
  // ok: js.dom-xss
  el.innerHTML = TABS[key] ?? '<b>Default</b>';
  // ok: js.dom-xss
  el.innerHTML = TEMPLATES.get(key) || '<span>None</span>';

  // Fallback with tainted data is NOT safe.
  // ruleid: js.dom-xss
  el.innerHTML = BANNERS[key] || key;
  // ruleid: js.dom-xss
  el.innerHTML = BANNERS[key] ?? key;

  // Table mutated elsewhere is NOT a constant allow-list.
  MUTATED_BANNERS['custom'] = window.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = MUTATED_BANNERS[key];

  // Table built from tainted data is NOT safe.
  const dynamic = { banner: window.location.hash };
  // ruleid: js.dom-xss
  el.innerHTML = dynamic['banner'];

  // exact: true check - a sink inside the index expression of a constant allow-list still fires.
  // ruleid: js.dom-xss
  void BANNERS[(el.innerHTML = window.location.hash)];
}

// Container propagation (Array.push, Map.set) and in-file helper propagation.
function writeHtml(target, markup) {
  // ruleid: js.dom-xss
  target.innerHTML = markup;
}

function propagationCases(el) {
  const parts = [];
  parts.push(window.location.hash);
  // ruleid: js.dom-xss
  el.innerHTML = parts.join('');

  const bag = new Map();
  bag.set('msg', window.location.search);
  // ruleid: js.dom-xss
  el.innerHTML = bag.get('msg');

  writeHtml(el, window.location.hash);
}

// --- Known limits ---

function isTrustedOrigin(origin) {
  return origin === 'https://trusted.example';
}

function knownLimits(el) {
  // Helper-extracted event.origin check is not recognised as a guard.
  window.addEventListener('message', (event) => {
    if (!isTrustedOrigin(event.origin)) return;
    // todook: js.dom-xss
    el.innerHTML = event.data;
  });

  // Destructured default value in a message listener parameter is not matched.
  window.addEventListener('message', ({ data = '' }) => {
    // todoruleid: js.dom-xss
    el.innerHTML = data;
  });

  // Switch-based event.origin allow-list is not recognised as a guard.
  window.addEventListener('message', (event) => {
    switch (event.origin) {
      case 'https://trusted.example':
        // todook: js.dom-xss
        el.innerHTML = event.data;
        break;
      default:
        break;
    }
  });

  // Multi-step inert DOMParser.parseFromString text extraction is still reported.
  // todook: js.dom-xss
  const parsedDoc = new DOMParser().parseFromString(window.location.hash, 'text/html');
  el.textContent = parsedDoc.body.textContent;
}

module.exports = {
  locationSourcesIntoSinks,
  destructuredLocationSources,
  documentAndWindowNameSources,
  domParserAndReactCreateElement,
  unguardedPostMessageListeners,
  guardedPostMessageListeners,
  weakOrBrokenPostMessageGuards,
  safeDomApisAndLookalikes,
  shadowedLocationParam,
  shadowedLocationArrow,
  shadowedLocationCallback,
  shadowedLocalLocation,
  destructuredLocationParam,
  destructuredLocationArrow,
  destructuredLocalPropsLocation,
  destructuredBrowserLocation,
  destructuredDocumentLocation,
  renamedLocationParam,
  expressHandler,
  sanitizersAndConversions,
  allowListTables,
  propagationCases,
  knownLimits,
};
