import assert from 'node:assert/strict';
import { readFileSync, rmSync } from 'node:fs';
import { test } from 'node:test';
import { parse } from 'yaml';
import { BUDGET_P95_MS, EXTENSIONS, percentile, RULE_BUDGET_MS, SPIKE_LANGUAGES, stageTiming, syntheticFile, syntheticRules } from './quality-timing.mjs';

test('syntheticRules gives distinct, parseable rules', () => {
  for (const language of SPIKE_LANGUAGES) {
    const rules = syntheticRules(language, 100);
    assert.equal(rules.length, 100);
    const parsed = rules.map(([, text]) => parse(text));
    assert.equal(new Set(parsed.map((r) => r.id)).size, 100);
    for (const r of parsed) assert.deepEqual([r.language, typeof r.rule], [language, 'object']);
    assert.ok(EXTENSIONS[language]);
  }
});

test('syntheticFile has exactly the requested lines and a final newline', () => {
  for (const language of SPIKE_LANGUAGES) {
    assert.equal(syntheticFile(language, 1000).split('\n').length - 1, 1000, language);
  }
});

test('a tsx rule is timed with every JavaScript and TypeScript extension parsed as tsx (--file a.ts)', () => {
  const read = (language) => {
    const s = stageTiming([['never.yml', 'id: never\n']], language);
    try {
      return parse(readFileSync(s.config, 'utf8'));
    } finally {
      rmSync(s.dir, { recursive: true, force: true });
    }
  };
  assert.deepEqual(read('tsx').languageGlobs, { tsx: ['*.[jJ][sS]', '*.[mM][jJ][sS]', '*.[cC][jJ][sS]', '*.[jJ][sS][xX]', '*.[tT][sS]', '*.[mM][tT][sS]', '*.[cC][tT][sS]', '*.[tT][sS][xX]'] });
  // The spike's javascript and typescript rules keep ast-grep's own extensions.
  assert.equal(read('typescript').languageGlobs, undefined);
  assert.equal(EXTENSIONS.tsx, '.tsx');
});

test('percentile is nearest rank, and the budgets are the spec values', () => {
  assert.equal(percentile(Array.from({ length: 20 }, (_, i) => i + 1), 95), 19);
  assert.equal(percentile([5], 95), 5);
  assert.deepEqual([BUDGET_P95_MS, RULE_BUDGET_MS], [300, 10]);
});
