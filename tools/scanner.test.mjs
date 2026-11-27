import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { builtinExcludesOf, configs, countLines, globToRegExp, probeArgs, probeTargets, PRODUCT_EXCLUDES, qualityReport, reportLines, scanScript, sq, stagePerLanguage, targetExcludes, TEST_GLOBS } from './scanner.mjs';

function tree() {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-scanner-'));
  mkdirSync(path.join(dir, 'rules/go/sql'), { recursive: true });
  writeFileSync(path.join(dir, 'rules/go/sql/sql-injection.yml'), 'rules: []\n');
  mkdirSync(path.join(dir, '.tmp/review'), { recursive: true });
  writeFileSync(path.join(dir, '.tmp/review/mutant.yml'), 'rules: []\n');
  writeFileSync(path.join(dir, '.tmp/review/fp.go'), 'package x\n');
  writeFileSync(path.join(dir, '.tmp/review/mutant-ast.yml'), 'id: qualor-x\nlanguage: csharp\nrule:\n  pattern: Foo()\n');
  return dir;
}

test('takes rules under rules/ and scratch rule files under .tmp/, nothing else', () => {
  const dir = tree();
  const one = configs(['rules/go/sql/sql-injection.yml'], dir);
  assert.deepEqual(one.args, ['--config', '/src/rules/go/sql/sql-injection.yml']);
  assert.deepEqual([...one.langs], ['go']);
  assert.deepEqual([...configs(['rules'], dir).langs].sort(), ['csharp', 'go', 'java', 'js', 'python']);
  assert.deepEqual(configs(['.tmp/review/mutant.yml'], dir).args, ['--config', '/src/.tmp/review/mutant.yml']);
  for (const bad of ['.tmp', '.tmp/review', '.tmp/review/fp.go', 'tools', 'rules/go/sql/nothing.yml', '../x.yml']) {
    assert.throws(() => configs([bad], dir), /is not a rule file or directory/, bad);
  }
  assert.throws(() => configs([], dir), /name at least one rule/);
});

test('refuses unknown --only projects and keeps the rest of the arguments', () => {
  const projects = ['gin-realworld', 'gitea'];
  assert.deepEqual(probeArgs(['--recall', 'rules/go'], projects), { recall: true, only: undefined, list: ['rules/go'] });
  const p = probeArgs(['--only', 'gitea,qualor-cc', 'rules/go'], projects);
  assert.deepEqual([...p.only], ['gitea', 'qualor-cc']);
  assert.deepEqual(p.list, ['rules/go']);
  assert.throws(() => probeArgs(['--only', 'gitea,gittea', 'rules/go'], projects), /unknown project\(s\) gittea/);
  assert.throws(() => probeArgs(['--only'], projects), /none given/);
});

test('quotes for sh, single quotes included', () => {
  assert.equal(sq("a b'c"), "'a b'\\''c'");
});

test('prints findings and turns scan errors into warnings', () => {
  const res = {
    results: [{ check_id: 'go.sql-injection', path: 'a.go', start: { line: 3 }, extra: { lines: '  db.Query(q)\n' } }],
    errors: [{ type: 'Syntax error', path: 'b.ts' }],
    paths: { scanned: ['a.go', 'b.ts'] },
  };
  assert.deepEqual(reportLines(res, 'x'), [
    'x: 1 finding(s), 2 files scanned, 1 error(s)',
    '  go.sql-injection  a.go:3  db.Query(q)',
    '  warning: Syntax error b.ts (files OpenGrep could not analyse are not covered)',
  ]);
  assert.match(reportLines(undefined, 'x')[0], /no result/);
});

test('the probe leaves out what a Qualor scan leaves out (qualor-cc BUILTIN_EXCLUDES)', () => {
  // Minified and vendored bundles, dependencies and build output never reach the rules in a Qualor scan; a probe that
  // scans them measures something no user runs (nopCommerce's 163 vendored *.min.js took the JS rules past an hour).
  for (const g of ['**/node_modules/**', '**/vendor/**', '**/*.min.js', '**/*.min.css', '**/dist/**', '**/obj/**', '**/*.g.cs']) {
    assert.ok(PRODUCT_EXCLUDES.includes(g), g);
  }
  assert.deepEqual(targetExcludes(), [...PRODUCT_EXCLUDES]);
  assert.deepEqual(targetExcludes(['fixtures/**']), [...PRODUCT_EXCLUDES, 'fixtures/**']);
});

test('each target is scanned with its excludes as --exclude arguments', () => {
  const script = scanScript(['--config', '/src/rules'], [{ name: 'shop', dir: '/c/ref/shop', excludes: targetExcludes() }], '/c');
  const line = script.find((l) => l.includes('/out/shop.json'));
  assert.ok(line, script.join(' / '));
  for (const g of PRODUCT_EXCLUDES) assert.ok(line.includes(`${sq('--exclude')} ${sq(g)}`), g);
  assert.ok(line.startsWith(`cd ${sq('/cache/ref/shop')} && opengrep scan ${sq('--config')} ${sq('/src/rules')} `), line);
});

test('probe targets: every reference project and qualor-cc get the built-in excludes', () => {
  const projects = [
    { project: 'shop', lang: 'csharp', use: 'noise' },
    { project: 'goat', lang: 'csharp', use: 'recall' },
    { project: 'blog', lang: 'go', use: 'noise' },
  ];
  const clone = (p) => `/c/ref/${p.project}`;
  const cc = () => ({ dir: '/c/qualor-cc-abc', sha: 'abc1234567890', excludes: ['fixtures/**'] });
  const all = probeTargets(projects, { recall: false, only: undefined, langs: new Set(['csharp']) }, clone, cc);
  assert.deepEqual(all.map((t) => t.name), ['shop', 'qualor-cc']);
  assert.deepEqual(all[0].excludes, [...PRODUCT_EXCLUDES]);
  assert.deepEqual(all[1].excludes, [...PRODUCT_EXCLUDES, 'fixtures/**']);
  assert.equal(all[1].label, 'qualor-cc (main abc123456789)');
  const only = probeTargets(projects, { recall: false, only: new Set(['goat']), langs: new Set(['csharp']) }, clone, cc);
  assert.deepEqual(only.map((t) => [t.name, t.excludes.length]), [['goat', PRODUCT_EXCLUDES.length]]);
});

test("qualor-cc's BUILTIN_EXCLUDES are read from its schema, so the probe can check its copy", () => {
  const schema = [
    "import { x } from './y';",
    'export const BUILTIN_EXCLUDES: readonly string[] = [',
    "  '**/node_modules/**',",
    '  // a comment',
    "  '**/*.min.js',",
    '];',
    "export const OTHER = ['nope'];",
  ].join(String.fromCharCode(10));
  assert.deepEqual(builtinExcludesOf(schema), ['**/node_modules/**', '**/*.min.js']);
  assert.equal(builtinExcludesOf('export const OTHER = [];'), undefined);
});


test('takes quality rules by file or directory and keeps them apart from OpenGrep rules', () => {
  assert.deepEqual(configs(['quality/csharp']).quality, ['quality/csharp']);
  const dir = tree();
  const both = configs(['rules/go/sql/sql-injection.yml', 'quality/java/x/y.yml'], dir);
  assert.deepEqual(both.args, ['--config', '/src/rules/go/sql/sql-injection.yml']);
  assert.deepEqual(both.quality, ['quality/java/x/y.yml']);
  assert.deepEqual([...both.langs].sort(), ['go', 'java']);
  const only = configs(['quality'], dir);
  assert.deepEqual(only.args, []);
  assert.deepEqual([...only.langs].sort(), ['csharp', 'go', 'java', 'python']);
  assert.throws(() => configs(['quality/js'], dir), /quality\/ holds/);
});

test('globToRegExp covers the forms of PRODUCT_EXCLUDES and TEST_GLOBS', () => {
  for (const [glob, yes, no] of [['**/node_modules/**', 'a/node_modules/b.js', 'a/node_modulesx/b.js'], ['**/*.min.js', 'x/y.min.js', 'x/min.js'], ['.qualor/**', '.qualor/a', 'a/.qualor/b'], ['**/cmake-build-*/**', 'cmake-build-debug/x', 'cmake/x'], ['**/*Tests.cs', 'src/FooTests.cs', 'src/Tests.cs.bak']]) {
    assert.ok(globToRegExp(glob).test(yes), `${glob} ${yes}`);
    assert.ok(!globToRegExp(glob).test(no), `${glob} ${no}`);
  }
  assert.ok(globToRegExp('**/src/test/**').test('m/src/test/java/A.java'));
  assert.ok(!globToRegExp('**/src/test/**').test('m/src/main/test/A.java'));
  assert.ok(globToRegExp('**/*.Tests/**').test('Nop.Tests/A.cs'));
  assert.ok(globToRegExp('**/db/schema.rb').test('db/schema.rb'));
  assert.ok(!globToRegExp('**/db/schema.rb').test('db/schema.rbx'));
  // every glob in use compiles; the test languages are the quality languages
  for (const g of [...PRODUCT_EXCLUDES, ...Object.values(TEST_GLOBS).flat()]) assert.ok(globToRegExp(g) instanceof RegExp, g);
  assert.deepEqual(Object.keys(TEST_GLOBS).sort(), ['csharp', 'go', 'java', 'python']);
});

test('countLines counts the tracked files of the extensions without the excluded paths', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-count-'));
  const put = (f, text) => {
    mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    writeFileSync(path.join(dir, f), text);
  };
  put('a.cs', 'x\ny\n');
  put('src/B.cs', 'x\ny\nz'); // no newline at the end: still 3 lines
  put('src/BTests.cs', 'x\n'.repeat(50));
  put('obj/c.cs', 'x\n');
  put('d.txt', 'x\n');
  put('untracked.cs', 'x\n');
  const git = (...a) => assert.equal(spawnSync('git', ['-C', dir, ...a], { encoding: 'utf8' }).status, 0, a.join(' '));
  git('init', '-q');
  git('add', 'a.cs', 'src/B.cs', 'src/BTests.cs', 'obj/c.cs', 'd.txt');
  assert.equal(countLines(dir, ['.cs'], ['**/obj/**', '**/*Tests.cs']), 5);
  assert.equal(countLines(dir, ['.cs'], []), 56);
});

test('qualityReport gives counts and density per rule and flags only medium and above over 1 per 1 000 lines', () => {
  const hit = (ruleId) => ({ ruleId, file: 'a.cs', range: { start: { line: 0 } }, lines: 'x' });
  const rules = [{ id: 'csharp.a', severity: 'medium' }, { id: 'csharp.b', severity: 'low' }, { id: 'csharp.c', severity: 'high' }];
  const r = qualityReport([...Array(3)].map(() => hit('csharp.a')).concat([...Array(3)].map(() => hit('csharp.b'))), rules, 2000, 'eshop');
  assert.deepEqual(r.over, [{ id: 'csharp.a', density: 1.5 }]); // low is exempt
  const text = r.lines.join('\n');
  assert.match(text, /csharp\.a .*1\.5 per 1 000 lines/);
  assert.match(text, /csharp\.b 3 finding\(s\), 1\.5 per 1 000 lines/);
  assert.ok(!text.includes('csharp.c'));
  assert.equal(qualityReport([hit('csharp.c')], rules, 1000, 'x').over.length, 0); // exactly 1 per 1 000 lines is within the bar
  assert.deepEqual(qualityReport([hit('csharp.c')], rules, 0, 'x').over, []);
});

test('a scratch rule under .tmp/ with a top-level language: goes to ast-grep, a rules: file stays OpenGrep', () => {
  const dir = tree();
  const ast = configs(['.tmp/review/mutant-ast.yml'], dir);
  assert.deepEqual(ast.args, []);
  assert.deepEqual(ast.scratch, [{ file: '.tmp/review/mutant-ast.yml', lang: 'csharp' }]);
  assert.deepEqual([...ast.langs], ['csharp']);
  const og = configs(['.tmp/review/mutant.yml'], dir);
  assert.deepEqual(og.args, ['--config', '/src/.tmp/review/mutant.yml']);
  assert.deepEqual(og.scratch, []);
  writeFileSync(path.join(dir, '.tmp/review/odd.yml'), ['id: x', 'language: cobol', 'rule: {}', ''].join('\n'));
  assert.throws(() => configs(['.tmp/review/odd.yml'], dir), /not one of/);
});

test('stagePerLanguage stages a scratch rule into the temporary ast-grep config of its language', () => {
  const dir = tree();
  const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-stage-'));
  const staged = stagePerLanguage([], tmp, [{ file: '.tmp/review/mutant-ast.yml', lang: 'csharp' }], dir);
  assert.ok(existsSync(staged.get('csharp').config));
  assert.match(readFileSync(path.join(tmp, 'csharp/rules/scratch/mutant-ast.yml'), 'utf8'), /id: qualor-x/);
});
