import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { parse } from 'yaml';
import { astGrep, checkAstGrep } from './astgrep.mjs';
import { QUALITY_LANGS } from './rules.mjs';
import { anyCase } from './rules.mjs';
import {
  builtinExcludesOf,
  ccScopeProblems,
  copyProblem,
  configs,
  countLines,
  excludesProblem,
  globToRegExp,
  probeArgs,
  probeTargets,
  PRODUCT_EXCLUDES,
  qualorCcIssues,
  qualityReport,
  qualorCcScope,
  reportLines,
  root,
  scanQualityTarget,
  scanScript,
  securityExcludes,
  sq,
  stagePerLanguage,
  targetExcludes,
  TEST_GLOBS,
  testIncludeDefaultsOf,
} from './scanner.mjs';

/** qualor-cc's default tests.include (packages/shared/src/config/schema.ts, main 437c64af). */
const CC_TEST_DEFAULTS = [
  '**/*.test.*', '**/*.spec.*', '**/__tests__/**', '**/src/test/**', '**/src/androidTest/**', '**/src/*Test/**', '**/*Tests/**',
  '**/test/**/*.cs', '**/tests/**/*.cs', '**/test_*.py', '**/*_test.py', '**/*_test.go', '**/conftest.py', '**/tests.py', '**/tests/**/*.py', '**/*Test.php', '**/*_spec.rb', '**/*_test.rb', '**/spec/**/*.rb', '**/test/**/*.rb',
];
/** The shape of qualor-cc's schema.ts around BUILTIN_EXCLUDES and the default tests.include. */
const CC_SCHEMA = [
  'export const BUILTIN_EXCLUDES: readonly string[] = [',
  "  '**/node_modules/**',",
  "  '**/*.min.js',",
  '];',
  '    sources: z',
  '      .strictObject({',
  "        include: z.array(z.string().min(1)).default(['**/*']),",
  '      })',
  '      .prefault({}),',
  '    tests: z',
  '      .strictObject({',
  '        include: z',
  '          .array(z.string().min(1))',
  '          .default([',
  ...CC_TEST_DEFAULTS.map((g) => `            '${g}',`),
  '          ]),',
  '        exclude: globs,',
  '      })',
  '      .prefault({}),',
  '',
].join('\n');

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
  // qualor-cc's own tests.include goes on its target only; without one, its target has none either.
  const own = () => ({ ...cc(), tests: ['**/test/**', 'ui/e2e/**'], testsExclude: [] });
  const withTests = probeTargets(projects, { recall: false, only: undefined, langs: new Set(['csharp']) }, clone, own);
  assert.deepEqual(withTests.map((t) => [t.name, t.tests]), [['shop', undefined], ['qualor-cc', ['**/test/**', 'ui/e2e/**']]]);
  assert.equal(all[1].tests, undefined);
});

test("qualor-cc's scope: its own sources.exclude and tests.include, and the schema's defaults", () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-ccscope-'));
  mkdirSync(path.join(dir, 'packages/shared/src/config'), { recursive: true });
  writeFileSync(path.join(dir, 'qualor.yml'), ['version: 1', 'sources:', '  exclude:', '    - fixtures/**', 'tests:', '  include:', "    - '**/test/**'", "    - 'ui/e2e/**'", ''].join('\n'));
  writeFileSync(path.join(dir, 'packages/shared/src/config/schema.ts'), CC_SCHEMA);
  assert.deepEqual(qualorCcScope(dir), {
    excludes: ['fixtures/**'],
    tests: ['**/test/**', 'ui/e2e/**'],
    testsExclude: [],
    builtin: ['**/node_modules/**', '**/*.min.js'],
    testDefaults: CC_TEST_DEFAULTS,
  });
  // Without its own tests.include: no `tests`, so the probe uses TEST_GLOBS.
  writeFileSync(path.join(dir, 'qualor.yml'), 'version: 1\ntests:\n  exclude:\n    - x/**\n');
  const plain = qualorCcScope(dir);
  assert.equal(Object.hasOwn(plain, 'tests'), false);
  assert.deepEqual([plain.excludes, plain.testsExclude], [[], ['x/**']]);
});

test("TEST_GLOBS must equal qualor-cc's default tests.include, or the quality probe fails, saying which", () => {
  assert.deepEqual(testIncludeDefaultsOf(CC_SCHEMA), CC_TEST_DEFAULTS);
  assert.equal(testIncludeDefaultsOf('export const x = 1;'), undefined);
  assert.deepEqual(TEST_GLOBS, CC_TEST_DEFAULTS);
  assert.deepEqual(ccScopeProblems({ testDefaults: CC_TEST_DEFAULTS, testsExclude: [] }), { problems: [], warnings: [] });
  const drifted = ccScopeProblems({ testDefaults: [...CC_TEST_DEFAULTS, '**/*.stories.*'], testsExclude: [] });
  assert.deepEqual(drifted.problems, ["TEST_GLOBS (tools/scanner.mjs) differs from qualor-cc's default tests.include (packages/shared/src/config/schema.ts): copy it again."]);
  // A schema the probe cannot read says so, not "differs".
  const unread = ccScopeProblems({ testDefaults: undefined }).problems.join();
  assert.match(unread, /^could not read qualor-cc's default tests\.include from packages\/shared\/src\/config\/schema\.ts: update testIncludeDefaultsOf/);
  assert.doesNotMatch(unread, /differs/);
  // A tests.exclude is a warning.
  assert.match(ccScopeProblems({ testDefaults: CC_TEST_DEFAULTS, testsExclude: ['a/**'] }).warnings.join(), /tests\.exclude \(a\/\*\*\) is not applied/);
});

test('PRODUCT_EXCLUDES: a copy that differs, and a schema the probe cannot read, each say so', () => {
  assert.equal(excludesProblem({ builtin: [...PRODUCT_EXCLUDES] }), null);
  assert.match(excludesProblem({ builtin: ['**/node_modules/**'] }), /^PRODUCT_EXCLUDES \(tools\/scanner\.mjs\) differs from qualor-cc's BUILTIN_EXCLUDES/);
  assert.match(excludesProblem({ builtin: undefined }), /^could not read qualor-cc's BUILTIN_EXCLUDES from packages\/shared\/src\/config\/schema\.ts: update builtinExcludesOf/);
  assert.equal(copyProblem('X', ['a'], ['a'], 'x', 'r'), null);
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
  assert.deepEqual([...only.langs].sort(), ['csharp', 'go', 'java', 'js', 'python']);
  assert.deepEqual([...configs(['quality/js'], dir).langs], ['js']);
  assert.throws(() => configs(['quality/kotlin'], dir), /quality\/ holds csharp, java, python, go, js/);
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
  // every glob in use compiles
  for (const g of [...PRODUCT_EXCLUDES, ...TEST_GLOBS]) assert.ok(globToRegExp(g) instanceof RegExp, g);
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
  // Any case, as Qualor reads it; dot paths are not in a scan by default.
  put('src/Store.CS', 'x\n');
  put('.config/Hidden.cs', 'x\n');
  put('src/.Hidden.cs', 'x\n');
  const git = (...a) => assert.equal(spawnSync('git', ['-C', dir, ...a], { encoding: 'utf8' }).status, 0, a.join(' '));
  git('init', '-q');
  git('add', 'a.cs', 'src/B.cs', 'src/BTests.cs', 'obj/c.cs', 'd.txt', 'src/Store.CS', '.config/Hidden.cs', 'src/.Hidden.cs');
  assert.equal(countLines(dir, ['.cs'], ['**/obj/**', '**/*Tests.cs']), 6);
  assert.equal(countLines(dir, ['.cs'], []), 57);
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
  assert.throws(() => configs(['.tmp/review/odd.yml'], dir), /not one of csharp, java, python, go, tsx/);
  // A JS/TS scratch rule is a tsx rule; javascript and typescript are not quality languages.
  writeFileSync(path.join(dir, '.tmp/review/mutant-js.yml'), ['id: x', 'language: tsx', 'rule:', '  pattern: debugger', ''].join('\n'));
  assert.deepEqual(configs(['.tmp/review/mutant-js.yml'], dir).scratch, [{ file: '.tmp/review/mutant-js.yml', lang: 'js' }]);
  writeFileSync(path.join(dir, '.tmp/review/mutant-ts.yml'), ['id: x', 'language: typescript', 'rule:', '  pattern: debugger', ''].join('\n'));
  assert.throws(() => configs(['.tmp/review/mutant-ts.yml'], dir), /typescript is not one of/);
});

test('stagePerLanguage stages a scratch rule into the temporary ast-grep config of its language', () => {
  const dir = tree();
  const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-stage-'));
  const staged = stagePerLanguage([], tmp, [{ file: '.tmp/review/mutant-ast.yml', lang: 'csharp' }], dir);
  assert.ok(existsSync(staged.get('csharp').config));
  assert.match(readFileSync(path.join(tmp, 'csharp/rules/scratch/mutant-ast.yml'), 'utf8'), /id: qualor-x/);
});

test("TEST_GLOBS leaves out what qualor-cc's default tests.include marks as test code, in every language, and nothing more", () => {
  const test = (p) => TEST_GLOBS.some((g) => globToRegExp(g).test(p));
  const tests = {
    js: ['src/a.test.ts', 'a.spec.js', 'web/b.test.tsx', 'x/__tests__/c.ts', 'm/src/test/d.js', 'app/src/androidTest/e.js', 'm/src/fooTest/f.ts', 'ApiTests/g.ts'],
    python: ['pkg/test_models.py', 'pkg/models_test.py', 'conftest.py', 'app/tests/test_x.py', 'x.test.py', 'app/tests/helpers.py', 'app/tests.py'],
    csharp: ['Nop.Tests/A.cs', 'src/Web.UnitTests/B.cs', 'm/src/test/C.cs', 'tests/A.cs', 'test/B.cs'],
    java: ['m/src/test/java/ATest.java', 'm/src/integrationTest/java/B.java', 'm/src/androidTest/C.java'],
    go: ['pkg/a_test.go', 'x/__tests__/b.go'],
  };
  // Main code for a default Qualor scan, which COVERAGE.md's security lists would call test code.
  const main = {
    js: ['src/a.ts', 'src/contest.ts', 'src/testing/b.js', 'test/c.js', 'tests/d.ts', 'src/latest.ts'],
    python: ['test/util.py', 'app/testing.py', 'src/contests.py', 'src/latest/x.py'],
    csharp: ['src/FooTests.cs', 'src/BarTest.cs', 'Web.Specs/C.cs', 'src/latest/x.cs'],
    java: ['src/main/java/FooTest.java', 'src/main/java/BarIT.java', 'm/src/testFixtures/D.java'],
    go: ['testdata.go', 'test/x.go', 'tests/y.go'],
  };
  for (const [lang, paths] of Object.entries(tests)) for (const p of paths) assert.ok(test(p), `${lang} ${p}`);
  for (const [lang, paths] of Object.entries(main)) for (const p of paths) assert.ok(!test(p), `${lang} ${p}`);
});

/** A JS/TS quality rule of the tree at `base` (quality/js/conditions/demo.yml): `debugger` statements. */
function jsQualityTree() {
  const base = mkdtempSync(path.join(tmpdir(), 'qualor-rules-jsq-'));
  mkdirSync(path.join(base, 'quality/js/conditions'), { recursive: true });
  const rule = ['id: js.demo', 'language: tsx', 'severity: warning', 'message: m', 'rule:', '  kind: debugger_statement', 'metadata:', '  severity: medium', ''];
  writeFileSync(path.join(base, 'quality/js/conditions/demo.yml'), rule.join('\n'));
  writeFileSync(path.join(base, 'quality/js/conditions/demo.test.yml'), 'id: js.demo\nvalid:\n  - f();\ninvalid:\n  - debugger;\n');
  return base;
}

test('the staged config parses every JavaScript and TypeScript extension with tsx (languageGlobs)', () => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-stage-'));
  const staged = stagePerLanguage(['quality/js'], tmp, [], jsQualityTree());
  const sg = parse(readFileSync(staged.get('js').config, 'utf8'));
  assert.deepEqual(sg.languageGlobs.tsx, QUALITY_LANGS.js.exts.map(anyCase));
  assert.deepEqual(QUALITY_LANGS.js.exts, ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx']);
  assert.equal(anyCase('.mts'), '*.[mM][tT][sS]');
  assert.deepEqual(staged.get('js').rules.map((r) => [r.id, r.language]), [['js.demo', 'tsx']]);
  // A scratch rule of a language without staged rules gets them too.
  const scratch = stagePerLanguage([], path.join(tmp, 's'), [{ file: '.tmp/review/mutant-ast.yml', lang: 'csharp' }], tree());
  assert.deepEqual(parse(readFileSync(scratch.get('csharp').config, 'utf8')).languageGlobs.tsx, sg.languageGlobs.tsx);
});

const AST = astGrep(root);
let noAstGrep = false;
try {
  checkAstGrep(AST.bin, AST.version);
} catch (err) {
  noAstGrep = `needs ast-grep ${AST.version} (AST_GREP): ${err.message}`;
}

test('a js quality rule finds its match in .js, .mjs, .cjs, .jsx, .ts, .mts, .cts and .tsx probe files, never in their test files', { skip: noAstGrep }, () => {
  const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-stage-'));
  const staged = stagePerLanguage(['quality/js'], tmp, [], jsQualityTree());
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-jsprobe-'));
  const put = (f, text) => {
    mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    writeFileSync(path.join(dir, f), text);
  };
  const fn = 'function f() {\n  debugger;\n}\n';
  put('src/a.js', fn);
  put('src/b.mjs', fn);
  put('src/c.cjs', fn);
  put('src/d.jsx', `const e = <div>{x}</div>;\n${fn}`);
  put('src/e.ts', `function g<T>(x: T): T {\n  return x;\n}\n${fn}`);
  put('src/f.mts', fn);
  put('src/g.cts', fn);
  put('src/h.tsx', `const e = <div>{x as string}</div>;\n${fn}`);
  put('src/a.test.ts', fn);
  put('src/__tests__/b.js', fn);
  put('vendor/x.js', fn);
  put('src/Main.java', 'class Main {}\n');
  // Upper case is read, as Qualor reads it; dot paths are not (Qualor's sources.include has no dotfiles).
  put('src/I.JS', fn);
  put('.storybook/main.ts', fn);
  put('.eslintrc.js', fn);
  // Main code by the default test globs, test code by qualor-cc's own tests.include.
  put('test/c.js', fn);
  put('cli/test/a.ts', fn);
  put('ui/e2e/b.ts', fn);
  assert.equal(spawnSync('git', ['-C', dir, 'init', '-q'], { encoding: 'utf8' }).status, 0);
  assert.equal(spawnSync('git', ['-C', dir, 'add', '.'], { encoding: 'utf8' }).status, 0);
  const at = (matches) => matches.map((m) => `${m.file.replaceAll('\\', '/').replace(/^\.\//, '')}:${m.range.start.line + 1}`).sort();
  const eight = ['src/I.JS:2', 'src/a.js:2', 'src/b.mjs:2', 'src/c.cjs:2', 'src/d.jsx:3', 'src/e.ts:5', 'src/f.mts:2', 'src/g.cts:2', 'src/h.tsx:3'];
  // A reference project: the default test globs.
  const { matches, rules, lines } = scanQualityTarget(AST.bin, staged, { dir, excludes: targetExcludes() }, 'js');
  assert.deepEqual(at(matches), [...eight, 'cli/test/a.ts:2', 'test/c.js:2', 'ui/e2e/b.ts:2'].sort());
  assert.deepEqual(rules.map((r) => r.id), ['js.demo']);
  // The lines of the files scanned: without the test files, vendor/, the dot paths and the Java file.
  assert.equal(lines, 6 * 3 + 4 + 6 + 4 + 3 * 3);
  assert.ok(matches.every((m) => m.language === 'Tsx'), JSON.stringify(matches.map((m) => m.language)));
  // The qualor-cc target: its own tests.include (qualor.yml) replaces the defaults.
  const cc = { dir, excludes: targetExcludes(), tests: ['**/*.test.*', '**/*.spec.*', '**/__tests__/**', '**/src/test/**', '**/test/**', 'ui/e2e/**'] };
  const own = scanQualityTarget(AST.bin, staged, cc, undefined);
  assert.deepEqual(at(own.matches), eight);
  assert.equal(own.lines, 6 * 3 + 4 + 6 + 4);
});

test('securityExcludes leaves out TEST_GLOBS on reference targets and tests.include on qualor-cc', () => {
  const ref = { name: 'shop', excludes: targetExcludes() };
  assert.deepEqual(securityExcludes(ref), [...PRODUCT_EXCLUDES, ...TEST_GLOBS]);
  const cc = { name: 'qualor-cc', excludes: targetExcludes(['fixtures/**']), tests: ['**/*.test.*', 'ui/e2e/**'] };
  assert.deepEqual(securityExcludes(cc), [...PRODUCT_EXCLUDES, 'fixtures/**', '**/*.test.*', 'ui/e2e/**']);
});

test('qualorCcIssues fails on security issues and unknown kinds, while letting hotspots through for review', () => {
  const issue = { check_id: 'js.path-traversal', extra: { metadata: { kind: 'issue' } } };
  const hotspot = { check_id: 'js.weak-hash', extra: { metadata: { kind: 'hotspot' } } };
  const missing = { check_id: 'js.unknown', extra: {} };
  assert.deepEqual(qualorCcIssues([hotspot]), []);
  assert.deepEqual(qualorCcIssues([issue, hotspot, missing]), [issue, missing]);
});
