import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { parse } from 'yaml';
import { checkAstGrep, matchLine, parseStream, writeConfig } from './astgrep.mjs';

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
