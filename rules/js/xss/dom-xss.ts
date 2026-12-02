import DOMPurify from 'isomorphic-dompurify';
import isoPurify from 'isomorphic-dompurify';
import * as dompurifyNs from 'isomorphic-dompurify';
import createDOMPurify from 'dompurify';
import * as createPurifyNs from 'dompurify';
import sanitizeHtml from 'sanitize-html';
import * as escapeHtmlNs from 'escape-html';
import escapeHtml from 'escape-html';
import he from 'he';
import * as heNs from 'he';
import { escape, encode, escape as heEscape, encode as heEncode } from 'he';
import { escape as validatorEscape } from 'validator';

const VIEWS: Record<string, string> = {
  home: '<p>Home</p>',
  about: '<p>About</p>',
} as const;

const ALLOWED_ORIGINS: readonly string[] = ['https://trusted.example'];

export function renderTypedDom(el: HTMLElement, iframe: HTMLIFrameElement): void {
  const hash: string = window.location.hash;
  // ruleid: js.dom-xss
  el.innerHTML = hash;

  const search = new URLSearchParams(window.location.search).get('q') ?? '';
  // ruleid: js.dom-xss
  el.insertAdjacentHTML('afterbegin', search);

  // ruleid: js.dom-xss
  iframe.srcdoc = window.name as string;

  const parser = new DOMParser();
  // ruleid: js.dom-xss
  parser.parseFromString(document.referrer, 'text/html');

  const range = document.createRange();
  // ruleid: js.dom-xss
  range.createContextualFragment(document.URL);

  // Safe sanitizers (ESM default, namespace, named, and aliased imports).
  const purify = createDOMPurify(window);
  const purifyFromNs = createPurifyNs(window);
  // ok: js.dom-xss
  el.innerHTML = DOMPurify.sanitize(hash);
  // ok: js.dom-xss
  el.innerHTML = isoPurify.sanitize(hash);
  // ok: js.dom-xss
  el.innerHTML = dompurifyNs.sanitize(hash);
  // ok: js.dom-xss
  el.innerHTML = purify.sanitize(hash);
  // ok: js.dom-xss
  el.innerHTML = purifyFromNs.sanitize(hash);
  // ok: js.dom-xss
  el.innerHTML = sanitizeHtml(hash);
  // ok: js.dom-xss
  el.innerHTML = escapeHtml(hash);
  // ok: js.dom-xss
  el.innerHTML = escapeHtmlNs(hash);
  // ok: js.dom-xss
  el.innerHTML = he.escape(hash);
  // ok: js.dom-xss
  el.innerHTML = heNs.encode(hash);
  // ok: js.dom-xss
  el.innerHTML = escape(hash);
  // ok: js.dom-xss
  el.innerHTML = encode(hash);
  // ok: js.dom-xss
  el.innerHTML = heEscape(hash);
  // ok: js.dom-xss
  el.innerHTML = heEncode(hash);
  // ok: js.dom-xss
  el.innerHTML = validatorEscape(hash);

  // Typed const allow-list lookup.
  // ok: js.dom-xss
  el.innerHTML = VIEWS[search] ?? '<p>Home</p>';

  // Safe DOM APIs.
  // ok: js.dom-xss
  el.textContent = hash;
  // ok: js.dom-xss
  el.setAttribute('aria-label', hash);
}

export function typedPostMessage(el: HTMLElement): void {
  window.addEventListener('message', (event: MessageEvent<{ html: string }>) => {
    // ruleid: js.dom-xss
    el.innerHTML = event.data.html;
  });

  window.addEventListener('message', ({ data }: MessageEvent<string>) => {
    // ruleid: js.dom-xss
    el.outerHTML = data;
  });

  window.addEventListener('message', (event: MessageEvent<string>) => {
    if (event.origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = event.data;
  });

  window.addEventListener('message', ({ data, origin }: MessageEvent<string>) => {
    if (origin !== 'https://trusted.example') return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }: MessageEvent<string>) => {
    if (!ALLOWED_ORIGINS.includes(origin)) return;
    // ok: js.dom-xss
    el.innerHTML = data;
  });

  window.addEventListener('message', ({ data, origin }: MessageEvent<string>) => {
    if (ALLOWED_ORIGINS.includes(origin)) {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });

  window.addEventListener('message', ({ data, origin }: MessageEvent<string>) => {
    if (origin === 'https://trusted.example') {
      // ok: js.dom-xss
      el.innerHTML = data;
    }
  });
}

// Destructured non-browser `{ location }` parameter (e.g. router props) stays quiet.
export function renderFromRouterProps(
  el: HTMLElement,
  { location }: { location: { href: string; pathname: string } },
): void {
  // ok: js.dom-xss
  el.innerHTML = location.href;
  const { pathname } = location;
  // ok: js.dom-xss
  el.innerHTML = pathname;
}

// Server-side Express request is not a browser DOM source.
interface ExpressReq {
  query: Record<string, string>;
}
interface ExpressRes {
  send(body: string): void;
}
export function serverRoute(req: ExpressReq, res: ExpressRes, el: HTMLElement): void {
  // ok: js.dom-xss
  el.innerHTML = req.query.name;
  res.send('ok');
}
