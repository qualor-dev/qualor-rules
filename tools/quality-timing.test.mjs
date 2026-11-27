import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parse } from 'yaml';
import { BUDGET_P95_MS, EXTENSIONS, percentile, RULE_BUDGET_MS, SPIKE_LANGUAGES, syntheticFile, syntheticRules } from './quality-timing.mjs';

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

test('percentile is nearest rank, and the budgets are the spec values', () => {
  assert.equal(percentile(Array.from({ length: 20 }, (_, i) => i + 1), 95), 19);
  assert.equal(percentile([5], 95), 5);
  assert.deepEqual([BUDGET_P95_MS, RULE_BUDGET_MS], [300, 10]);
});
