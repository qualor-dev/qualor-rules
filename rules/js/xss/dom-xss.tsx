import React, { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';
import { sanitize as cleanHtml } from 'isomorphic-dompurify';
import sanitizeHtml from 'sanitize-html';
import escapeHtml from 'escape-html';
import { encode as heEncode } from 'he';

export function HashBanner() {
  const hash = window.location.hash.slice(1);
  const queryMsg = new URLSearchParams(window.location.search).get('msg') ?? '';
  const markup = { __html: window.name };

  return (
    <main>
      <div
        // ruleid: js.dom-xss
        dangerouslySetInnerHTML={{ __html: hash }}
      />
      <section
        className="banner"
        // ruleid: js.dom-xss
        dangerouslySetInnerHTML={{ __html: queryMsg }}
      />
      <article
        // ruleid: js.dom-xss
        dangerouslySetInnerHTML={{ __html: document.referrer }}
      >
      </article>
      <div
        // ruleid: js.dom-xss
        dangerouslySetInnerHTML={markup}
      />
      <div
        // ruleid: js.dom-xss
        dangerouslySetInnerHTML={{ __html: JSON.stringify({ hash }) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(hash) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: cleanHtml(hash) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: sanitizeHtml(queryMsg) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: escapeHtml(hash) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: heEncode(hash) }}
      />
      <div
        // ok: js.dom-xss
        dangerouslySetInnerHTML={{ __html: '<strong>Static notice</strong>' }}
      />
      {/* React escapes JSX text children automatically. */}
      <div>{hash}</div>
    </main>
  );
}

// Non-DOM props belong to js.react-dangerous-html (hotspot), not js.dom-xss.
export function StaticOrPropHtml({ html }: { html: string }) {
  return (
    <div
      // ok: js.dom-xss
      dangerouslySetInnerHTML={{ __html: html }}
    />
  );
}

// Destructured non-browser `{ location }` component props (e.g. React Router / Remix / Gatsby).
export function RouterBanner({
  html,
  location,
}: {
  html: string;
  location: { hash: string; pathname: string };
}) {
  return (
    <div
      title={html}
      // ok: js.dom-xss
      dangerouslySetInnerHTML={{ __html: location.pathname }}
    />
  );
}

// Look-alike sanitize() is not DOMPurify.
const customCleaner = { sanitize: (s: string) => s.trim() };
export function LookalikeSanitize() {
  return (
    <div
      // ruleid: js.dom-xss
      dangerouslySetInnerHTML={{ __html: customCleaner.sanitize(window.location.hash) }}
    />
  );
}

// React postMessage listeners (unguarded vs guarded).
export function MessageFrame({ el }: { el: HTMLElement | null }) {
  const [content, setContent] = useState('');

  useEffect(() => {
    const onUntrusted = (event: MessageEvent<string>) => {
      if (el) {
        // ruleid: js.dom-xss
        el.innerHTML = event.data;
      }
    };
    window.addEventListener('message', onUntrusted);
    return () => window.removeEventListener('message', onUntrusted);
  }, [el]);

  useEffect(() => {
    const onTrusted = (event: MessageEvent<string>) => {
      if (event.origin !== 'https://trusted.example') return;
      if (el) {
        // ok: js.dom-xss
        el.innerHTML = event.data;
      }
      setContent(event.data);
    };
    window.addEventListener('message', onTrusted);
    return () => window.removeEventListener('message', onTrusted);
  }, [el]);

  return <div>{content}</div>;
}
