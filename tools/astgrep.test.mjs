import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { fileURLToPath } from 'node:url';
import { astGrep, checkAstGrep, matchLine, parseStream, stageQuality, writeConfig } from './astgrep.mjs';
import { qualityTestProblems, runQualityTests, todoCases, todoProblems, unloadedRules, untestedProblems } from './test-quality.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const AST = astGrep(repo);
let noAstGrep = false;
try {
  checkAstGrep(AST.bin, AST.version);
} catch (err) {
  noAstGrep = `needs ast-grep ${AST.version} (AST_GREP): ${err.message}`;
}

test('writeConfig writes sgconfig.yml and the files at their relative paths', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'qr-sg-'));
  try {
    const sg = writeConfig(dir, { rules: [['a/x.yml', 'id: x\n']], tests: [['a/x-test.yml', 'id: x\n']] });
    assert.equal(sg, path.join(dir, 'sgconfig.yml'));
    assert.deepEqual(parse(readFileSync(sg, 'utf8')), { ruleDirs: ['rules'], testConfigs: [{ testDir: 'tests' }] });
    assert.equal(readFileSync(path.join(dir, 'rules/a/x.yml'), 'utf8'), 'id: x\n');
    assert.equal(readFileSync(path.join(dir, 'tests/a/x-test.yml'), 'utf8'), 'id: x\n');
    const bare = writeConfig(path.join(dir, 'b'), { rules: [['r.yml', 'id: r\n']] });
    assert.deepEqual(parse(readFileSync(bare, 'utf8')), { ruleDirs: ['rules'] });
    assert.equal(existsSync(path.join(dir, 'b/tests')), false);
    const globs = writeConfig(path.join(dir, 'c'), { rules: [], tests: [['t.yml', 'id: t\n']], languageGlobs: { tsx: ['*.js', '*.ts'], csharp: ['*.cs'] } });
    assert.deepEqual(parse(readFileSync(globs, 'utf8')), { ruleDirs: ['rules'], testConfigs: [{ testDir: 'tests' }], languageGlobs: { tsx: ['*.js', '*.ts'], csharp: ['*.cs'] } });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('parseStream reads one JSON object per line and refuses anything else', () => {
  assert.deepEqual(parseStream('{"a":1}\n\n{"b":2}\n'), [{ a: 1 }, { b: 2 }]);
  assert.throws(() => parseStream('x'), /not JSON/);
});

test('matchLine is 1-based', () => {
  assert.equal(matchLine({ range: { start: { line: 0 } } }), 1);
});

test('checkAstGrep refuses a binary that is not the pinned version and names the installer', () => {
  assert.throws(() => checkAstGrep(process.execPath, '0.51.3'), /install-ast-grep/);
});

test('qualityTestProblems reads PASS/FAIL/SKIP lines, a missing configuration and the exit status', () => {
  const ids = ['csharp.a', 'java.b'];
  assert.deepEqual(qualityTestProblems({ status: 0, stdout: 'Running 2 tests\nPASS csharp.a  ...\nPASS java.b  ..\n' }, ids), []);
  assert.match(qualityTestProblems({ status: 1, stdout: 'PASS csharp.a  ..\nFAIL java.b  .M\n' }, ids).join(), /java\.b: ast-grep test failed/);
  assert.match(qualityTestProblems({ status: 0, stdout: 'PASS csharp.a  ..\n' }, ids).join(), /java\.b: no passing test/);
  assert.match(qualityTestProblems({ status: 0, stdout: 'PASS csharp.a  ..\nSKIP java.b  ..\n' }, ids).join(), /java\.b: no passing test/);
  assert.match(qualityTestProblems({ status: 1, stdout: 'Configuration not found! java.b\n' }, ids).join(), /Configuration not found! java\.b/);
  assert.match(qualityTestProblems({ status: 2, stdout: 'PASS csharp.a  ..\nPASS java.b  ..\n' }, ids).join(), /exited 2/);
});

test('todoCases and todoProblems check the known limits both ways', () => {
  const rules = [{ id: 'csharp.a', lang: 'csharp', file: 'quality/csharp/x/a.yml', test: { todoValid: ['v();'], todoInvalid: ['i();', 'j();'] } }];
  const cases = todoCases(rules);
  assert.deepEqual(cases.map((c) => c.file), ['csharp/a/todoValid-0.cs', 'csharp/a/todoInvalid-0.cs', 'csharp/a/todoInvalid-1.cs']);
  const dir = path.join(tmpdir(), 'qr-todo');
  const hit = (file) => ({ ruleId: 'csharp.a', file: path.join(dir, file), range: { start: { line: 0 } } });
  assert.deepEqual(todoProblems([hit('csharp/a/todoValid-0.cs'), hit('csharp/a/todoInvalid-1.cs')], cases, dir), [
    'csharp.a: todoInvalid case 1 is now reported: move it to invalid',
  ]);
  assert.deepEqual(todoProblems([hit('csharp/a/todoInvalid-0.cs')], cases, dir), [
    'csharp.a: todoValid case 0 is no longer reported: move it to valid',
    'csharp.a: todoInvalid case 0 is now reported: move it to invalid',
  ]);
  // A js snippet may be JS, JSX or TS: its file is a .tsx file, parsed with tsx.
  const js = todoCases([{ id: 'js.a', lang: 'js', file: 'quality/js/x/a.yml', test: { todoInvalid: ['const v = <string>x;'] } }]);
  assert.deepEqual(js.map((c) => c.file), ['js/a/todoInvalid-0.tsx']);
});

test('stageQuality stages valid rules and, on request, their tests; only narrows them', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'qr-stage-'));
  try {
    const root = path.join(dir, 'root');
    const put = (f, text) => {
      mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      writeFileSync(path.join(root, f), text);
    };
    const rule = (name) => `id: csharp.${name}\nlanguage: csharp\nseverity: warning\nmessage: m\nrule:\n  pattern: Demo()\nmetadata:\n  severity: medium\n`;
    const tst = (name) => `id: csharp.${name}\nvalid:\n  - Other();\ninvalid:\n  - Demo();\n`;
    for (const n of ['demo', 'other']) {
      put(`quality/csharp/conditions/${n}.yml`, rule(n));
      put(`quality/csharp/conditions/${n}.test.yml`, tst(n));
    }
    put('quality/csharp/conditions/broken.yml', 'id: wrong\n');
    const all = stageQuality(root, path.join(dir, 'a'), { tests: true });
    assert.deepEqual(all.rules.map((r) => [r.id, r.lang, r.language, r.severity, r.file]), [
      ['csharp.demo', 'csharp', 'csharp', 'medium', 'quality/csharp/conditions/demo.yml'],
      ['csharp.other', 'csharp', 'csharp', 'medium', 'quality/csharp/conditions/other.yml'],
    ]);
    assert.equal(existsSync(path.join(dir, 'a/rules/csharp/conditions/demo.yml')), true);
    // Every quality language's extensions in any case, as Qualor's sgconfig.yml names them: .js and .ts to tsx.
    assert.deepEqual(parse(readFileSync(all.config, 'utf8')).languageGlobs, {
      csharp: ['*.[cC][sS]'],
      java: ['*.[jJ][aA][vV][aA]'],
      python: ['*.[pP][yY]'],
      go: ['*.[gG][oO]'],
      tsx: ['*.[jJ][sS]', '*.[mM][jJ][sS]', '*.[cC][jJ][sS]', '*.[jJ][sS][xX]', '*.[tT][sS]', '*.[mM][tT][sS]', '*.[cC][tT][sS]', '*.[tT][sS][xX]'],
    });
    assert.equal(existsSync(path.join(dir, 'a/tests/csharp/conditions/demo.yml')), true);
    assert.equal(existsSync(path.join(dir, 'a/rules/csharp/conditions/broken.yml')), false);
    const one = stageQuality(root, path.join(dir, 'b'), { only: ['quality/csharp/conditions/other.yml'] });
    assert.deepEqual(one.rules.map((r) => r.id), ['csharp.other']);
    assert.equal(existsSync(path.join(dir, 'b/tests')), false);
    assert.equal(stageQuality(root, path.join(dir, 'c'), { only: ['quality/java'] }).rules.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a js rule is tested with tsx: its snippets may be JavaScript, JSX or TypeScript', { skip: noAstGrep }, () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'qr-jstest-'));
  try {
    const put = (f, text) => {
      mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
      writeFileSync(path.join(dir, f), text);
    };
    put('quality/js/conditions/demo.yml', 'id: js.demo\nlanguage: tsx\nseverity: warning\nmessage: m\nrule:\n  kind: debugger_statement\nmetadata:\n  severity: medium\n');
    const test = [
      'id: js.demo',
      'valid:',
      '  - "function f() { return 1; }"',
      '  - "const e = <div onClick={() => g()} />;"',
      '  - "function g(x: number): void { h(x); }"',
      'invalid:',
      '  - "function f() { debugger; }"',
      '  - "const e = <div onClick={() => { debugger; }} />;"',
      '  - "function g(x: number): void { debugger; }"',
      '  - "const g = <T,>(x: T): T => { debugger; return x; };"',
      // The known limit: from an angle-bracket assertion, tsx reads JSX to the end of the block.
      'todoInvalid:',
      '  - "const v = <string>x;\\ndebugger;"',
      '',
    ];
    put('quality/js/conditions/demo.test.yml', test.join('\n'));
    assert.deepEqual(runQualityTests(dir, AST.bin, AST.version), { problems: [], files: 1, count: 1, output: '' });
    // A JSX snippet the rule misses fails the test: the snippets are really parsed and matched.
    put('quality/js/conditions/demo.test.yml', test.join('\n').replace('todoInvalid:', '  - "const e = <div>debugger</div>;"\ntodoInvalid:'));
    const failed = runQualityTests(dir, AST.bin, AST.version);
    assert.match(failed.problems.join('\n'), /js\.demo: ast-grep test failed/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A tree with the quality rules `rules` (path → YAML), each with a passing test of `foo();` under the id its path names. */
function qualityTree(rules) {
  const dir = mkdtempSync(path.join(tmpdir(), 'qr-exact-'));
  for (const [file, text] of Object.entries(rules)) {
    const [, lang, , base] = file.split('/');
    const id = `${lang}.${base.replace(/\.yml$/, '')}`;
    mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
    writeFileSync(path.join(dir, file), text);
    writeFileSync(path.join(dir, file.replace(/\.yml$/, '.test.yml')), `id: ${id}\nvalid:\n  - "class A { void f() { bar(); } }"\ninvalid:\n  - "class A { void f() { foo(); } }"\n`);
  }
  return dir;
}
const javaRule = (name, rule = '  pattern: foo()\n') => `id: java.${name}\nlanguage: java\nseverity: warning\nmessage: m\nrule:\n${rule}metadata:\n  severity: medium\n`;

test('test:quality fails, by name, for a rule file left out of the staging', () => {
  // The only rule has a wrong id: stageQuality leaves it out, and ast-grep is not needed to say so.
  const dir = qualityTree({ 'quality/java/x/wrong.yml': javaRule('other') });
  try {
    const r = runQualityTests(dir, AST.bin, AST.version);
    assert.deepEqual([r.files, r.count], [1, 0]);
    assert.deepEqual(r.problems, ['quality/java/x/wrong.yml: not tested (id must be java.wrong); npm run check lists its problems']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  assert.deepEqual(untestedProblems('/none', ['quality/java/x/a.yml'], [{ file: 'quality/java/x/a.yml' }]), []);
  assert.deepEqual(unloadedRules('Error: Cannot parse rule \\\\?\\C:\\t\\cfg\\rules\\java\\x\\b.yml\nother quality/java/x/a.yml', [{ file: 'quality/java/x/a.yml' }, { file: 'quality/java/x/b.yml' }]), [{ file: 'quality/java/x/b.yml' }]);
  assert.deepEqual(unloadedRules('Error: Cannot parse rule /tmp/t/cfg/rules/java/x/a.yml', [{ file: 'quality/java/x/a.yml' }]), [{ file: 'quality/java/x/a.yml' }]);
});

test('test:quality fails, by name, for a rule file ast-grep refuses, and for one it left out next to good ones', { skip: noAstGrep }, () => {
  const refused = qualityTree({
    'quality/java/x/good.yml': javaRule('good'),
    // Valid for npm run check's layout, refused by ast-grep (exit 8): a field its rule schema lacks.
    'quality/java/x/broken.yml': javaRule('broken', '  pattern: foo()\n  bogus: 1\n'),
  });
  const wrong = qualityTree({ 'quality/java/x/good.yml': javaRule('good'), 'quality/java/x/wrong.yml': javaRule('other') });
  try {
    const r = runQualityTests(refused, AST.bin, AST.version);
    assert.deepEqual(r.problems, ['quality/java/x/broken.yml: ast-grep cannot load this rule, so no quality rule was tested (its error is above)']);
    assert.deepEqual([r.files, r.count], [2, 0]);
    assert.match(r.output, /Cannot parse rule/);
    const w = runQualityTests(wrong, AST.bin, AST.version);
    assert.deepEqual(w.problems, ['quality/java/x/wrong.yml: not tested (id must be java.wrong); npm run check lists its problems']);
    assert.deepEqual([w.files, w.count], [2, 1]);
    // Without either: every rule file ran.
    rmSync(path.join(refused, 'quality/java/x/broken.yml'));
    rmSync(path.join(refused, 'quality/java/x/broken.test.yml'));
    assert.deepEqual(runQualityTests(refused, AST.bin, AST.version), { problems: [], files: 1, count: 1, output: '' });
  } finally {
    rmSync(refused, { recursive: true, force: true });
    rmSync(wrong, { recursive: true, force: true });
  }
});
