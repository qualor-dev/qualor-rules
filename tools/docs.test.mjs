import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { docRules, docsState, examples, FENCES, handWritten, LANG_NAMES, OWASP, renderIndex, renderPage, SECTIONS, TODO } from './docs.mjs';
import { astGrepHits, exampleCases, exampleProblems } from './test-examples.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PAGE = 'docs/rules/python/sql-injection.md';
const RULE = 'rules/python/sql/sql-injection.yml';

/** A copy of the parts of the repository the docs are built from. */
function copyTree() {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-docs-'));
  for (const f of ['package.json', 'rules', 'docs', 'quality']) {
    if (existsSync(path.join(root, f))) cpSync(path.join(root, f), path.join(dir, f), { recursive: true });
  }
  return dir;
}

const problems = (dir) => docsState(dir).problems.join('\n');
const edit = (dir, file, change) => writeFileSync(path.join(dir, file), change(readFileSync(path.join(dir, file), 'utf8')));

test('every rule has a current, written page, and the index is current', () => {
  assert.deepEqual(docsState(root).problems, []);
  assert.equal(docRules(root).length, docsState(root).files.size - 1);
});

test('every OWASP category a rule names has a link', () => {
  for (const r of docRules(root)) {
    for (const o of r.meta.owasp ?? []) assert.ok(Object.hasOwn(OWASP, o), `${r.file}: ${o}`);
  }
});

test('regenerating keeps the hand-written sections and rewrites the rest', () => {
  const dir = copyTree();
  const before = readFileSync(path.join(dir, PAGE), 'utf8');
  // A changed rule: the generated header follows, the prose stays.
  edit(dir, RULE, (s) => s.replace('severity: high', 'severity: medium'));
  assert.match(problems(dir), /docs\/rules\/python\/sql-injection\.md: out of date/);
  const [rule] = docRules(dir).filter((r) => r.page === PAGE);
  const after = renderPage(rule, before);
  assert.match(after, /Severity: Medium/);
  assert.deepEqual(handWritten(after), handWritten(before));
  // Text outside the markers is not kept: it is generated.
  const tampered = before.replace('## References', '## References\n\nA stray line.');
  assert.doesNotMatch(renderPage(rule, tampered), /A stray line/);
});

test('reports a rule without a page, a page without a rule and an unwritten section', () => {
  let dir = copyTree();
  rmSync(path.join(dir, PAGE));
  assert.match(problems(dir), /rules\/python\/sql\/sql-injection\.yml: no page docs\/rules\/python\/sql-injection\.md/);

  dir = copyTree();
  writeFileSync(path.join(dir, 'docs/rules/python/no-such-rule.md'), '# x\n');
  assert.match(problems(dir), /docs\/rules\/python\/no-such-rule\.md: no rule/);
  mkdirSync(path.join(dir, 'docs/rules/ruby'));
  assert.match(problems(dir), /docs\/rules\/ruby: not a language directory/);

  dir = copyTree();
  edit(dir, PAGE, (s) => s.replace(/<!-- begin: how-to-fix -->[\s\S]*?<!-- end: how-to-fix -->/, '<!-- begin: how-to-fix -->\n<!-- end: how-to-fix -->'));
  assert.match(problems(dir), /sql-injection\.md: write the section\(s\) how-to-fix/);

  // A new page comes with TODO lines in every hand-written section.
  const [rule] = docRules(root).filter((r) => r.page === PAGE);
  const fresh = renderPage(rule, undefined);
  for (const { id } of SECTIONS) assert.equal(handWritten(fresh)[id], TODO);
});

test('reports an example without both code blocks, or in another language', () => {
  let dir = copyTree();
  edit(dir, PAGE, (s) => s.replace('**Compliant:**', 'Compliant:'));
  assert.match(problems(dir), /the example has no \*\*Compliant\*\* code block/);
  dir = copyTree();
  edit(dir, PAGE, (s) => s.replace('```python', '```ruby'));
  assert.match(problems(dir), /the noncompliant example is ```ruby/);
});

test('reports a stale index', () => {
  const dir = copyTree();
  edit(dir, 'docs/rules/README.md', (s) => s.replace('| Issue |', '| Bug |'));
  assert.match(problems(dir), /docs\/rules\/README\.md: out of date/);
  assert.match(renderIndex(docRules(root)), /\| \[`qualor:java\/sql-injection`\]\(java\/sql-injection\.md\) \|/);
});

test('extracts the two example blocks', () => {
  const text = [
    '<!-- begin: example -->',
    '**Noncompliant:** bad.',
    '',
    '```go',
    'package a',
    '```',
    '',
    '**Compliant:** good,',
    'in two lines.',
    '',
    '```go',
    'package b',
    '```',
    '<!-- end: example -->',
  ].join('\n');
  assert.deepEqual(examples(text), {
    noncompliant: { fence: 'go', code: 'package a\n' },
    compliant: { fence: 'go', code: 'package b\n' },
  });
  const cases = exampleCases(root);
  assert.equal(cases.length, 2 * docRules(root).length);
  assert.ok(cases.every((c) => existsSync(path.join(root, c.page))));
});

test("judges the examples from OpenGrep's JSON", () => {
  const dir = '/tmp/x';
  const cases = [
    { id: 'go.sql-injection', page: 'p.md', kind: 'noncompliant', file: 'go/sql-injection/noncompliant.go' },
    { id: 'go.sql-injection', page: 'p.md', kind: 'compliant', file: 'go/sql-injection/compliant.go' },
  ];
  const hit = (file, id, line) => ({ path: `${dir}/${file}`, check_id: id, start: { line } });
  assert.deepEqual(exampleProblems({ results: [hit(cases[0].file, 'go.sql-injection', 3)] }, cases, dir), []);
  assert.match(exampleProblems({ results: [] }, cases, dir).join('\n'), /the noncompliant example gets no go\.sql-injection finding/);
  // The compliant example must be clean for every rule.
  assert.match(
    exampleProblems({ results: [hit(cases[0].file, 'go.sql-injection', 3), hit(cases[1].file, 'go.xss', 7)] }, cases, dir).join('\n'),
    /the compliant example gets go\.xss findings on lines 7/,
  );
  assert.match(
    exampleProblems({ results: [hit(cases[0].file, 'go.sql-injection', 3)], errors: [{ type: 'Syntax error', path: `${dir}/${cases[1].file}` }] }, cases, dir).join('\n'),
    /compliant\.go: OpenGrep could not analyse it/,
  );
  assert.match(exampleProblems({ results: [] }, [], dir).join('\n'), /no example was tested/);
});

test("judges the examples from ast-grep's JSON too", () => {
  const dir = '/tmp/x';
  const m = (file, id, line0) => ({ ruleId: id, file: `${dir}/${file}`, range: { start: { line: line0 } } });
  assert.deepEqual(astGrepHits([m('csharp/demo/noncompliant.cs', 'csharp.demo', 2)], dir), [{ path: `${dir}/csharp/demo/noncompliant.cs`, check_id: 'csharp.demo', start: { line: 3 } }]);
  assert.equal(astGrepHits([{ ruleId: 'a', file: 'x/y.cs', range: { start: { line: 0 } } }], dir)[0].path, `${dir}/x/y.cs`);
  const qc = [
    { id: 'csharp.demo', page: 'q.md', kind: 'noncompliant', file: 'csharp/demo/noncompliant.cs' },
    { id: 'csharp.demo', page: 'q.md', kind: 'compliant', file: 'csharp/demo/compliant.cs' },
  ];
  assert.match(exampleProblems({ results: [] }, qc, dir).join(), /noncompliant example gets no csharp.demo finding/);
  const bad = [...astGrepHits([m(qc[0].file, 'csharp.demo', 0)], dir), { path: `${dir}/${qc[1].file}`, check_id: 'csharp.xxe', start: { line: 4 } }];
  assert.match(exampleProblems({ results: bad }, qc, dir).join(), /compliant example gets csharp.xxe findings/);
  // a security page whose compliant block gets an ast-grep hit
  const sc = [
    { id: 'csharp.xxe', page: 's.md', kind: 'noncompliant', file: 'csharp/xxe/noncompliant.cs' },
    { id: 'csharp.xxe', page: 's.md', kind: 'compliant', file: 'csharp/xxe/compliant.cs' },
  ];
  const mixed = [{ path: `${dir}/${sc[0].file}`, check_id: 'csharp.xxe', start: { line: 1 } }, ...astGrepHits([m(sc[1].file, 'csharp.demo', 1)], dir)];
  assert.match(exampleProblems({ results: mixed }, sc, dir).join(), /compliant example gets csharp.demo findings on lines 2/);
});

test('names the csharp language and its example fence', () => {
  assert.equal(LANG_NAMES.csharp, 'C#');
  assert.deepEqual(FENCES.csharp, { csharp: '.cs' });
});

test('a js example may be a js, jsx, ts or tsx block (javascript and typescript too)', () => {
  assert.deepEqual(FENCES.js, { javascript: '.js', js: '.js', jsx: '.jsx', typescript: '.ts', ts: '.ts', tsx: '.tsx' });
});

test('a js quality rule has its page in docs/rules/js, its examples run with ast-grep, and the index lists it under code quality rules', () => {
  const dir = copyTree();
  const rule = 'quality/js/conditions/demo';
  mkdirSync(path.join(dir, path.dirname(rule)), { recursive: true });
  const meta = ['metadata:', '  title: A debugger statement', '  quality: reliability', '  kind: issue', '  severity: medium', '  confidence: high', '  frameworks: [stdlib]', '  sources:', '    - https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Statements/debugger', '  since: 2026.12.0'];
  writeFileSync(path.join(dir, `${rule}.yml`), ['id: js.demo', 'language: tsx', 'severity: warning', 'message: m', 'rule:', '  kind: debugger_statement', ...meta, ''].join('\n'));
  writeFileSync(path.join(dir, `${rule}.test.yml`), 'id: js.demo\nvalid:\n  - f();\ninvalid:\n  - debugger;\n');
  const q = docRules(dir).find((r) => r.id === 'js.demo');
  assert.deepEqual([q.engine, q.key, q.page, q.tests], ['ast-grep', 'qualor:js/demo', 'docs/rules/js/demo.md', [`${rule}.test.yml`]]);
  const example = ['**Noncompliant:** stops.', '', '```ts', 'function f(x: number) {', '  debugger;', '}', '```', '', '**Compliant:** does not.', '', '```tsx', 'const e = <div>{x}</div>;', '```'].join('\n');
  const written = SECTIONS.map(({ id }) => `<!-- begin: ${id} -->\n${id === 'example' ? example : 'Written.'}\n<!-- end: ${id} -->`).join('\n');
  writeFileSync(path.join(dir, q.page), renderPage(q, written));
  const index = docsState(dir).files.get('docs/rules/README.md');
  writeFileSync(path.join(dir, 'docs/rules/README.md'), index);
  assert.deepEqual(docsState(dir).problems, []);
  assert.match(index, /## Code quality rules[\s\S]*### JavaScript and TypeScript\n\n\| Rule \| Title \| Quality \| Severity \|\n\|---\|---\|---\|---\|\n(?:\|[^\n]*\n)*\| \[`qualor:js\/demo`\]\(js\/demo\.md\) \| A debugger statement \| Reliability \| Medium \|/);
  const cases = exampleCases(dir).filter((c) => c.id === 'js.demo');
  assert.deepEqual(cases.map((c) => [c.engine, c.kind, c.file]), [
    ['ast-grep', 'noncompliant', 'js/demo/noncompliant.ts'],
    ['ast-grep', 'compliant', 'js/demo/compliant.tsx'],
  ]);
});


/** Adds the demo code quality rule of the check tests (no cwe, no owasp) to a copy of the tree. */
function withQualityDocs(dir) {
  const rule = 'quality/csharp/conditions/demo';
  mkdirSync(path.join(dir, path.dirname(rule)), { recursive: true });
  writeFileSync(
    path.join(dir, `${rule}.yml`),
    [
      'id: csharp.demo',
      'language: csharp',
      'severity: warning',
      'message: Demo() is called; use Other() instead.',
      'rule:',
      '  pattern: Demo()',
      'metadata:',
      '  title: Demo is called',
      '  quality: reliability',
      '  kind: issue',
      '  severity: medium',
      '  confidence: high',
      '  frameworks: [stdlib]',
      '  sources:',
      '    - https://learn.microsoft.com/dotnet/csharp/',
      '  since: 2026.12.0',
      '',
    ].join('\n'),
  );
  writeFileSync(path.join(dir, `${rule}.test.yml`), 'id: csharp.demo\nvalid:\n  - Other();\ninvalid:\n  - Demo();\n');
  return dir;
}

test('pages and index cover both trees', () => {
  const dir = withQualityDocs(copyTree());
  const before = readFileSync(path.join(dir, PAGE), 'utf8');
  const [securityRule] = docRules(dir).filter((r) => r.page === PAGE);
  assert.equal(securityRule.engine, 'opengrep');
  assert.match(renderPage(securityRule, before), /`qualor:python\/sql-injection` · Security · Issue · Severity: High · \[CWE-89\]/);
  const q = docRules(dir).find((r) => r.id === 'csharp.demo');
  assert.equal(q.engine, 'ast-grep');
  const page = renderPage(q, undefined);
  assert.match(page, /`qualor:csharp\/demo` · Reliability · Issue · Severity: Medium\n/);
  assert.doesNotMatch(page, /Security hotspot|cwe\.mitre|OWASP|Ported from/);
  assert.match(page, /quality\/csharp\/conditions\/demo\.test\.yml/);
  assert.match(page, /ast-grep/);
  assert.match(renderPage({ ...q, meta: { ...q.meta, cwe: ['CWE-1077'] } }, undefined), /\[CWE-1077\]/);
  const origin = { project: 'PMD', licence: 'LicenseRef-PMD', url: 'https://docs.pmd-code.org/x' };
  assert.match(renderPage({ ...q, meta: { ...q.meta, origin } }, undefined), /Ported from \[PMD\]/);
  const index = renderIndex(docRules(dir));
  assert.match(index, /## Security rules[\s\S]*## Code quality rules[\s\S]*\| Rule \| Title \| Quality \| Severity \|/);
  assert.match(index, /\[`qualor:csharp\/demo`\]\(csharp\/demo\.md\) \| .* \| Reliability \| Medium \|/);
  // An index without quality rules has no section for them (the repository's own quality rules left out).
  assert.doesNotMatch(renderIndex(docRules(root).filter((r) => r.engine !== 'ast-grep')), /## Code quality rules/);
  assert.match(problems(dir), /quality\/csharp\/conditions\/demo\.yml: no page docs\/rules\/csharp\/demo\.md/);
});
