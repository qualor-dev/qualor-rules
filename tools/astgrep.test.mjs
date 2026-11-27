import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { checkAstGrep, matchLine, parseStream, stageQuality, writeConfig } from './astgrep.mjs';
import { qualityTestProblems, todoCases, todoProblems } from './test-quality.mjs';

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
