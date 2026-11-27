// `npm run test:quality`: the ast-grep tests of every rule under quality/ pass, and the known limits
// in their todoValid/todoInvalid lists still hold. The rules and tests are staged into a temporary
// sgconfig.yml tree (ast-grep reads every YAML under a rule folder as a rule). Needs the ast-grep
// version package.json pins (AST_GREP names the binary), like tools/test-rules.mjs needs OpenGrep.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { astGrep, checkAstGrep, scan, stageQuality } from './astgrep.mjs';
import { QUALITY_LANGS } from './rules.mjs';

/** What `ast-grep test` output and exit status say is wrong, for the rule `ids` that must pass. */
export function qualityTestProblems({ status, stdout }, ids) {
  const lines = stdout.split(/\r?\n/);
  const word = (w) => new Set(lines.filter((l) => l.startsWith(`${w} `)).map((l) => l.split(/\s+/)[1]));
  const pass = word('PASS');
  const fail = word('FAIL');
  const skip = word('SKIP');
  const problems = [];
  for (const l of lines) if (l.startsWith('Configuration not found!')) problems.push(l);
  for (const id of ids) {
    if (fail.has(id)) problems.push(`${id}: ast-grep test failed (case details above)`);
    else if (skip.has(id) || !pass.has(id)) problems.push(`${id}: no passing test`);
  }
  if (status !== 0 && problems.length === 0) problems.push(`ast-grep test exited ${status}`);
  return problems;
}

/** The todoValid/todoInvalid snippets of `rules` (from stageQuality) as files: { id, kind, index, file, code }. */
export function todoCases(rules) {
  const cases = [];
  for (const rule of rules) {
    const name = rule.file.split('/').at(-1).replace(/\.yml$/, '');
    for (const kind of ['todoValid', 'todoInvalid']) {
      (rule.test?.[kind] ?? []).forEach((code, index) => {
        cases.push({ id: rule.id, kind, index, file: `${rule.lang}/${name}/${kind}-${index}${QUALITY_LANGS[rule.lang].ext}`, code });
      });
    }
  }
  return cases;
}

/** Cases whose limit is gone (a todoInvalid now reported, a todoValid no longer reported). */
export function todoProblems(matches, cases, dir) {
  const found = new Set(matches.map((m) => `${m.ruleId}|${path.resolve(m.file)}`));
  const problems = [];
  for (const c of cases) {
    const reported = found.has(`${c.id}|${path.resolve(dir, c.file)}`);
    if (c.kind === 'todoInvalid' && reported) problems.push(`${c.id}: todoInvalid case ${c.index} is now reported: move it to invalid`);
    if (c.kind === 'todoValid' && !reported) problems.push(`${c.id}: todoValid case ${c.index} is no longer reported: move it to valid`);
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const { version, bin } = astGrep(root);
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-quality-'));
  let problems = [];
  let count = 0;
  try {
    const staged = stageQuality(root, path.join(dir, 'cfg'), { tests: true });
    count = staged.rules.length;
    if (count === 0) {
      console.log('test-quality: no quality rules');
    } else {
      checkAstGrep(bin, version);
      const run = spawnSync(bin, ['test', '-c', staged.config, '--skip-snapshot-tests', '--color', 'never'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
      if (run.error) throw run.error;
      problems = qualityTestProblems({ status: run.status, stdout: run.stdout }, staged.rules.map((r) => r.id));
      if (problems.length > 0) process.stderr.write(run.stdout + run.stderr);
      const cases = todoCases(staged.rules);
      if (cases.length > 0) {
        const todo = path.join(dir, 'todo');
        for (const c of cases) {
          mkdirSync(path.dirname(path.join(todo, c.file)), { recursive: true });
          writeFileSync(path.join(todo, c.file), c.code);
        }
        problems.push(...todoProblems(scan(bin, staged.config, [todo]), cases, todo));
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  for (const p of problems) console.error(p);
  if (count > 0) console.log(problems.length === 0 ? `test-quality: ok (${count} rules, ast-grep ${version})` : `test-quality: ${problems.length} problem(s)`);
  process.exit(problems.length === 0 ? 0 : 1);
}
