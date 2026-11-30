import assert from 'node:assert/strict';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkRepository, metadataValidator } from './check.mjs';
import { AST_GREP_VERSION } from './install-ast-grep.mjs';
import { forbiddenSource, noticeProjects, ORIGIN_LICENCES, ORIGIN_PROJECTS, originProblems, securitySourceProblems } from './rules.mjs';
import { testProblems } from './test-rules.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RULE = 'rules/python/sql/sql-injection.yml';
const TEST = 'rules/python/sql/sql-injection.py';

/** checkRepository of a copy of the repository after `edit(dir)`. */
function withTree(edit) {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-check-'));
  for (const f of ['package.json', 'schema', 'rules', 'models', 'quality', 'NOTICE']) {
    if (!existsSync(path.join(root, f))) continue; // quality/ arrives with its first rule
    cpSync(path.join(root, f), path.join(dir, f), { recursive: true });
  }
  edit(dir);
  return checkRepository(dir);
}

const RULE_Q = 'quality/csharp/conditions/demo.yml';
const TEST_Q = 'quality/csharp/conditions/demo.test.yml';
const QUALITY_RULE = `id: csharp.demo
language: csharp
severity: warning
message: Demo() is called; use Other() instead.
rule:
  pattern: Demo()
metadata:
  title: Demo is called
  quality: reliability
  kind: issue
  severity: medium
  confidence: high
  frameworks: [dotnet]
  sources:
    - https://learn.microsoft.com/dotnet/csharp/
  since: 2026.12.0
`;
const QUALITY_TEST = `id: csharp.demo
valid:
  - Other();
invalid:
  - Demo();
`;

const edit = (dir, file, change) => {
  const full = path.join(dir, file);
  writeFileSync(full, change(readFileSync(full, 'utf8')));
};
const write = (dir, file, text) => {
  mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  writeFileSync(path.join(dir, file), text);
};
const rm = (dir, file) => rmSync(path.join(dir, file));
/** Copies the demo rule and its test to `<base>.yml` and `<base>.test.yml`. */
const copyAs = (dir, base) => {
  write(dir, `${base}.yml`, QUALITY_RULE);
  write(dir, `${base}.test.yml`, QUALITY_TEST);
};
/** Moves the demo rule and its test into another directory. */
const moveTo = (dir, to) => {
  mkdirSync(path.join(dir, to), { recursive: true });
  for (const f of ['demo.yml', 'demo.test.yml']) renameSync(path.join(dir, 'quality/csharp/conditions', f), path.join(dir, to, f));
};

/** checkRepository of a copy that holds the valid demo quality rule, after `edit(dir)`. */
function withQuality(change) {
  return withTree((dir) => {
    copyAs(dir, 'quality/csharp/conditions/demo');
    change(dir);
  });
}

function withChange(file, change) {
  return withTree((dir) => {
    const full = path.join(dir, file);
    writeFileSync(full, change(readFileSync(full, 'utf8')));
  });
}

test('the repository passes its own check', () => {
  assert.deepEqual(checkRepository(root), []);
});

test('refuses metadata outside the schema', () => {
  assert.match(withChange(RULE, (s) => s.replace('kind: issue', 'kind: bug')).join('\n'), /metadata\/kind/);
  assert.match(withChange(RULE, (s) => s.replace("cwe: ['CWE-89']", "cwe: ['89']")).join('\n'), /metadata\/cwe/);
  assert.match(withChange(RULE, (s) => s.replace('      since: 2026.10.0\n', '')).join('\n'), /since/);
  // The bounds of Qualor's manifest schema: CWE ids of at most 7 digits, at most 16 CWEs and languages.
  assert.match(withChange(RULE, (s) => s.replace("cwe: ['CWE-89']", "cwe: ['CWE-12345678']")).join('\n'), /metadata\/cwe/);
  const cwes = Array.from({ length: 17 }, (_, i) => `'CWE-${i + 1}'`).join(', ');
  assert.match(withChange(RULE, (s) => s.replace("cwe: ['CWE-89']", `cwe: [${cwes}]`)).join('\n'), /metadata\/cwe/);
  assert.match(withChange(RULE, (s) => s.replace('      quality: security\n', '')).join('\n'), /quality/);
  const langs = Array.from({ length: 17 }, () => 'python').join(', ');
  assert.match(
    withChange(RULE, (s) => s.replace('languages: [python]', `languages: [${langs}]`)).join('\n'),
    /more than 16 languages/,
  );
});

test('the metadata schema knows quality and origin', () => {
  const v = metadataValidator(root);
  const base = { title: 't', quality: 'reliability', kind: 'issue', severity: 'medium', confidence: 'high', frameworks: ['stdlib'], sources: ['https://learn.microsoft.com/x'], since: '2026.12.0' };
  assert.deepEqual(v(base), []);
  assert.match(v({ ...base, quality: undefined }).join(), /quality/);
  assert.match(v({ ...base, quality: 'bug' }).join(), /quality/);
  assert.match(v({ ...base, quality: 'security' }).join(), /cwe|owasp/);
  assert.match(v({ ...base, kind: 'hotspot' }).join(), /kind/);
  assert.match(v({ ...base, origin: { project: 'pylint', licence: 'GPL-2.0', url: 'https://x' } }).join(), /licence/);
  assert.match(v({ ...base, cwe: ['CWE-1077'], owasp: [], quality: 'security', origin: { project: 'PMD', licence: 'LicenseRef-PMD', url: 'https://docs.pmd-code.org/x' } }).join(), /origin/);
});

test('refuses an id that does not match the path, and a rule without an ok line', () => {
  assert.match(
    withChange(RULE, (s) => s.replace('id: python.sql-injection', 'id: python.sqli')).join('\n'),
    /id must be python\.sql-injection/,
  );
  assert.match(
    withChange(TEST, (s) => s.replaceAll('# ok: python.sql-injection', '# fine')).join('\n'),
    /no "ok: python\.sql-injection" line/,
  );
  // Only comments are annotations: an `ok:` in code (a variable annotation here) is not one.
  assert.deepEqual(withChange(TEST, (s) => s.replace('    return "ok"', '    ok: bool = True\n    return ok')), []);
});

test('refuses a duplicate id, a test file without a ruleid line and a rule without a test file', () => {
  // The Qualor id is <lang>/<name>: the same name in another category is the same id.
  const duplicate = withTree((dir) => {
    mkdirSync(path.join(dir, 'rules/python/db'));
    for (const ext of ['.yml', '.py']) {
      cpSync(path.join(dir, `rules/python/sql/sql-injection${ext}`), path.join(dir, `rules/python/db/sql-injection${ext}`));
    }
  });
  assert.match(duplicate.join('\n'), /rules\/python\/sql\/sql-injection\.yml: id python\/sql-injection also in rules\/python\/db\/sql-injection\.yml/);
  assert.match(
    withChange(TEST, (s) => s.replaceAll('# ruleid: python.sql-injection', '# bad')).join('\n'),
    /no "ruleid: python\.sql-injection" line/,
  );
  assert.match(
    withTree((dir) => rmSync(path.join(dir, TEST))).join('\n'),
    /rules\/python\/sql\/sql-injection\.yml: no test file sql-injection\{\.py\}/,
  );
});

test("refuses sources from other vendors' rule sets (CLEAN-ROOM.md)", () => {
  for (const url of [
    'https://semgrep.dev/r/python.lang.security',
    'https://github.com/semgrep/semgrep-rules/blob/develop/x.yaml',
    'https://github.com/opengrep/opengrep-rules',
    'https://github.com/github/codeql/blob/main/x.ql',
    'https://rules.sonarsource.com/java/RSPEC-3649/',
    'https://github.com/SonarSource/sonar-java',
    'https://registry.semgrep.dev/rule/x',
    'https://SEMGREP.DEV/r/x',
    'https://sonarcloud.io/organizations/acme/rules?open=x',
    'https://sonarcloud.io/coding_rules?open=x',
    'https://next.sonarqube.com/sonarqube/coding_rules?open=x',
    'not a url',
  ]) {
    assert.equal(forbiddenSource(url), true, url);
  }
  for (const url of [
    'https://cwe.mitre.org/data/definitions/89.html',
    'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    'https://github.com/opengrep/opengrep',
    'https://docs.sqlalchemy.org/en/20/core/sqlelement.html#sqlalchemy.sql.expression.text',
    'https://www.psycopg.org/docs/sql.html',
  ]) {
    assert.equal(forbiddenSource(url), false, url);
  }
  assert.match(
    withChange(RULE, (s) => s.replace('https://peps.python.org/pep-0249/', 'https://semgrep.dev/r/x')).join('\n'),
    /source not allowed/,
  );
});

test("reads failures from OpenGrep's JSON, whatever its exit code", () => {
  assert.deepEqual(testProblems({ results: { a: { checks: { x: { passed: true, matches: {}, errors: [] } } } } }), []);
  assert.equal(testProblems({ config_with_errors: [{ path: 'a.yml' }], results: {} }).length, 2);
  assert.match(testProblems({ config_missing_tests: ['a.yml'], results: { a: { checks: {} } } }).join(), /no test file/);
  assert.match(
    testProblems({
      results: { a: { checks: { x: { passed: false, matches: { f: { expected_lines: [3], reported_lines: [] } } } } } },
    }).join(),
    /expected lines \[3\], reported \[\]/,
  );
});

test('package.json names the taint mode as a boolean', () => {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(typeof pkg.taintIntrafile, 'boolean');
});

test('pins the same OpenGrep in package.json and tools/install-opengrep.sh', () => {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  const script = readFileSync(path.join(root, 'tools/install-opengrep.sh'), 'utf8');
  assert.equal(/^OPENGREP_VERSION=(\S+)$/m.exec(script)?.[1], pkg.opengrep);
  assert.match(script, /^OPENGREP_SHA256_X64=[0-9a-f]{64}$/m);
});

test('pins the same ast-grep in package.json and tools/install-ast-grep.mjs', () => {
  const pkg = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(pkg.astGrep, AST_GREP_VERSION);
});

test('accepts a csharp rule with its test file and refuses another spelling of the language', () => {
  const rule = (langs) =>
    `rules:\n  - id: csharp.demo\n    languages: [${langs}]\n    severity: ERROR\n    message: demo\n    pattern: Demo()\n`;
  const withCsharp = (langs) =>
    withTree((dir) => {
      mkdirSync(path.join(dir, 'rules/csharp/sql'), { recursive: true });
      writeFileSync(path.join(dir, 'rules/csharp/sql/demo.yml'), rule(langs));
      writeFileSync(path.join(dir, 'rules/csharp/sql/demo.cs'), '// ruleid: csharp.demo\nDemo();\n// ok: csharp.demo\nOther();\n');
    }).filter((p) => p.includes('csharp/sql/demo'));
  assert.match(withCsharp('c#').join('\n'), /languages must be \[csharp\]/);
  assert.doesNotMatch(withCsharp('csharp').join('\n'), /languages|must be rules|no test file|lang must/);
});

test('every engine model names an existing rule, and the shared models are there', () => {
  const MODEL = 'models/csharp/sql-injection.yml';
  // A model whose rule does not exist, or whose rule went away.
  assert.match(
    withTree((dir) => writeFileSync(path.join(dir, 'models/csharp/nosuch.yml'), 'rule: csharp.nosuch\nkind: taint\n')).join('\n'),
    /models\/csharp\/nosuch\.yml: no rule csharp\.nosuch/,
  );
  assert.match(
    withTree((dir) => {
      for (const ext of ['.yml', '.cs']) rmSync(path.join(dir, `rules/csharp/sql/sql-injection${ext}`));
    }).join('\n'),
    /models\/csharp\/sql-injection\.yml: no rule csharp\.sql-injection/,
  );
  // The model's own rule key, a file that is not one YAML document, and a file that is not a model.
  assert.match(
    withChange(MODEL, (s) => s.replace('rule: csharp.sql-injection', 'rule: csharp.sqli')).join('\n'),
    /models\/csharp\/sql-injection\.yml: rule must be csharp\.sql-injection/,
  );
  assert.match(withChange(MODEL, (s) => `${s}rule: twice\n`).join('\n'), /sql-injection\.yml: not one valid YAML document/);
  assert.match(
    withTree((dir) => writeFileSync(path.join(dir, 'models/csharp/notes.txt'), 'x')).join('\n'),
    /models\/csharp\/notes\.txt: only <name>\.yml model files/,
  );
  // The shared files are no rule's model but must exist; no engine for another language.
  assert.match(
    withTree((dir) => rmSync(path.join(dir, 'models/csharp/propagators.yml'))).join('\n'),
    /models\/csharp\/propagators\.yml: missing/,
  );
  assert.match(
    withTree((dir) => mkdirSync(path.join(dir, 'models/java'))).join('\n'),
    /models\/java: the engine's models are models\/csharp only/,
  );
  // A repository without models is fine (the OpenGrep rules alone).
  assert.deepEqual(withTree((dir) => rmSync(path.join(dir, 'models'), { recursive: true })), []);
});

test('the quality/ tree: layout, ids across both trees, tests and metadata', () => {
  const run = (change) => withQuality(change).join('\n');
  assert.deepEqual(withQuality(() => {}), []);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('quality: reliability', 'quality: security'))), /quality\/ holds code-quality rules/);
  assert.match(withChange(RULE, (s) => s.replace('quality: security', 'quality: reliability')).join('\n'), /rules\/ holds security rules/);
  // an ast-grep id colliding with an OpenGrep id
  assert.match(run((d) => copyAs(d, 'quality/csharp/conditions/xxe')), /id csharp\/xxe also in rules\/csharp\/xxe\/xxe\.yml/);
  assert.match(run((d) => edit(d, TEST_Q, (s) => s.replaceAll('\n', '\r\n'))), /demo\.test\.yml: carriage return/);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('language: csharp', 'language: cs'))), /language must be csharp/);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('severity: warning', 'severity: off'))), /severity/);
  assert.match(run((d) => edit(d, TEST_Q, (s) => s.replace(/invalid:[\s\S]*$/, 'invalid: []\n'))), /invalid/);
  assert.match(run((d) => rm(d, TEST_Q)), /no test file demo\.test\.yml/);
  assert.match(run((d) => write(d, 'quality/csharp/conditions/notes.md', 'x')), /only <name>\.yml rules/);
  assert.match(run((d) => moveTo(d, 'quality/kotlin/conditions')), /must be quality\/<csharp\|java\|python\|go\|js>/);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('rule:', 'ignores: ["**/test/**"]\nrule:'))), /ignores/);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('https://learn.microsoft.com/', 'https://rules.sonarsource.com/'))), /source not allowed/);
  assert.match(run((d) => rm(d, RULE_Q)), /demo\.test\.yml: no rule next to this test/);
  assert.match(run((d) => edit(d, TEST_Q, (s) => `${s}todoValid: x\nextra: 1\n`)), /todoValid must be a list[\s\S]*unknown key extra/);
  assert.match(run((d) => edit(d, RULE_Q, (s) => s.replace('message: Demo() is called; use Other() instead.', 'message: ""'))), /message must not be empty/);
});

test('quality/js takes tsx rules only: one rule for every JavaScript and TypeScript file', () => {
  const js = (language) => (d) => {
    rm(d, RULE_Q);
    rm(d, TEST_Q);
    write(d, 'quality/js/conditions/demo.yml', QUALITY_RULE.replace('id: csharp.demo', 'id: js.demo').replace('language: csharp', `language: ${language}`));
    write(d, 'quality/js/conditions/demo.test.yml', QUALITY_TEST.replace('id: csharp.demo', 'id: js.demo'));
  };
  assert.deepEqual(withQuality(js('tsx')), []);
  for (const other of ['typescript', 'javascript', 'TSX']) {
    assert.match(withQuality(js(other)).join('\n'), /quality\/js\/conditions\/demo\.yml: language must be tsx \(one rule for every JavaScript and TypeScript file/, other);
  }
  // A tsx rule elsewhere is refused as any other language there is.
  assert.match(withQuality((d) => edit(d, RULE_Q, (s) => s.replace('language: csharp', 'language: tsx'))).join('\n'), /language must be csharp$/m);
});

test('forbidden-source guard: org roots, raw files, package hosts, subdomains, SpotBugs and FindSecBugs', () => {
  for (const url of [
    'https://github.com/pylint-dev',
    'https://github.com/golangci',
    'https://github.com/SonarSource',
    'https://github.com/checkstyle',
    'https://github.com/spotbugs/spotbugs',
    'https://github.com/spotbugs',
    'https://github.com/find-sec-bugs/find-sec-bugs',
    'https://raw.githubusercontent.com/pylint-dev/pylint/main/x.py',
    'https://raw.githubusercontent.com/SonarSource/sonar-java/master/x.java',
    'https://raw.githubusercontent.com/checkstyle/checkstyle/master/x.xml',
    'https://raw.githubusercontent.com/golangci/golangci-lint/master/x.go',
    'https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/x.yaml',
    'https://raw.githubusercontent.com/opengrep/opengrep-rules/main/x.yaml',
    'https://raw.githubusercontent.com/PyCQA/pylint/main/x.py',
    'https://registry.npmjs.org/eslint-plugin-sonarjs',
    'https://registry.npmjs.org/eslint-plugin-sonarjs/-/eslint-plugin-sonarjs-1.0.0.tgz',
    'https://unpkg.com/eslint-plugin-sonarjs',
    'https://unpkg.com/eslint-plugin-sonarjs@1.0.0/package.json',
    'https://cdn.jsdelivr.net/npm/eslint-plugin-sonarjs@1/index.js',
    'https://docs.checkstyle.org/checks.html',
    'https://spotbugs.readthedocs.io/en/stable/bugDescriptions.html',
    'https://spotbugs.github.io/',
    'https://find-sec-bugs.github.io/bugs.htm',
    'https://docs.semgrep.dev/x',
  ]) {
    assert.equal(forbiddenSource(url), true, url);
  }
  for (const url of [
    'https://github.com/spotbugsish-unrelated/x',
    'https://github.com/sonarsourcery/x',
    'https://raw.githubusercontent.com/pmd/pmd/main/x.java',
    'https://registry.npmjs.org/eslint',
    'https://unpkg.com/eslint@9/package.json',
    'https://www.npmjs.com/package/eslint-plugin-unicorn',
  ]) {
    assert.equal(forbiddenSource(url), false, url);
  }
});

test('permissive origins: forbidden hosts, the allow-list, NOTICE blocks', () => {
  for (const url of [
    'https://github.com/pylint-dev/pylint/blob/main/x.py',
    'https://github.com/PyCQA/pylint',
    'https://pylint.readthedocs.io/en/latest/',
    'https://pylint.pycqa.org/x',
    'https://github.com/golangci/golangci-lint',
    'https://golangci-lint.run/usage/linters/',
    'https://github.com/checkstyle/checkstyle',
    'https://checkstyle.org/checks.html',
    'https://checkstyle.sourceforge.io/x',
    'https://github.com/trailofbits/semgrep-rules',
    'https://www.npmjs.com/package/eslint-plugin-sonarjs',
    'https://npmjs.com/package/eslint-plugin-sonarjs',
    'https://www.github.com/pylint-dev/pylint',
    'https://www.checkstyle.org/checks.html',
    'https://www.golangci-lint.run/x',
  ]) {
    assert.equal(forbiddenSource(url), true, url);
  }
  for (const url of ['https://github.com/pmd/pmd', 'https://errorprone.info/bugpattern/x', 'https://www.npmjs.com/package/eslint']) {
    assert.equal(forbiddenSource(url), false, url);
  }
  const notice = noticeProjects('x\n== PMD (LicenseRef-PMD) ==\ntext\n');
  const ok = { project: 'PMD', licence: 'LicenseRef-PMD', url: 'https://docs.pmd-code.org/latest/x.html' };
  assert.deepEqual(originProblems('f', ok, notice), []);
  assert.match(originProblems('f', { ...ok, url: 'https://rules.sonarsource.com/java/' }, notice).join(), /origin not allowed/);
  assert.match(originProblems('f', { ...ok, project: 'pylint' }, notice).join(), /not on CLEAN-ROOM\.md's list/);
  assert.match(originProblems('f', { ...ok, licence: 'MIT' }, notice).join(), /licence/);
  assert.match(originProblems('f', { ...ok, url: 'https://errorprone.info/x' }, notice).join(), /not a page of PMD/);
  assert.match(
    originProblems('f', { ...ok, project: 'Ruff', licence: 'MIT', url: 'https://docs.astral.sh/ruff/rules/x/' }, notice).join(),
    /NOTICE has no "== Ruff \(MIT\) ==" block/,
  );
  const dotnet = noticeProjects(['== .NET SDK analyzers (MIT) ==', 'text', ''].join('\n'));
  for (const url of [
    'https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2242',
    'https://github.com/dotnet/roslyn-analyzers/blob/main/x.cs',
  ]) {
    assert.deepEqual(originProblems('f', { project: '.NET SDK analyzers', licence: 'MIT', url }, dotnet), [], url);
    assert.match(securitySourceProblems('r.yml', [url]).join(), /cites another project's rules/, url);
  }
  assert.match(
    originProblems('f', { project: '.NET SDK analyzers', licence: 'MIT', url: 'https://learn.microsoft.com/en-us/dotnet/csharp/' }, dotnet).join(),
    /not a page of .NET SDK analyzers/,
  );
  assert.match(securitySourceProblems('r.yml', ['https://eslint.org/docs/latest/rules/x']).join(), /cites another project's rules/);
  assert.deepEqual(securitySourceProblems('r.yml', ['https://cwe.mitre.org/data/definitions/89.html']), []);
  const schema = JSON.parse(readFileSync(path.join(root, 'schema/rule-metadata.json'), 'utf8'));
  assert.deepEqual(schema.properties.origin.properties.licence.enum, [...ORIGIN_LICENCES]);
  const cleanRoom = readFileSync(path.join(root, 'CLEAN-ROOM.md'), 'utf8');
  for (const name of Object.keys(ORIGIN_PROJECTS)) assert.ok(cleanRoom.includes(name), name);

  const origin = '  origin:\n    project: PMD\n    licence: LicenseRef-PMD\n    url: https://docs.pmd-code.org/latest/x.html\n';
  const addOrigin = (d) => {
    // The tree's NOTICE gains a PMD block with the first PMD rule: the fixture starts without one.
    edit(d, 'NOTICE', (s) => s.replace(/\n== PMD \(LicenseRef-PMD\) ==[\s\S]*?(?=\n== |$)/, ''));
    edit(d, RULE_Q, (s) => s.replace('  since:', `${origin}  since:`));
  };
  assert.match(withQuality(addOrigin).join('\n'), /NOTICE has no "== PMD \(LicenseRef-PMD\) ==" block/);
  assert.deepEqual(
    withQuality((d) => {
      addOrigin(d);
      edit(d, 'NOTICE', (s) => `${s}\n== PMD (LicenseRef-PMD) ==\nBSD-style licence text\n`);
    }),
    [],
  );
  assert.match(
    withChange(RULE, (s) => s.replace('https://peps.python.org/pep-0249/', 'https://docs.astral.sh/ruff/rules/x/')).join('\n'),
    /cites another project's rules/,
  );
});
