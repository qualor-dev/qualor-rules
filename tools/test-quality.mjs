// `npm run test:quality`: the ast-grep tests of every rule under quality/ pass, and the known limits
// in their todoValid/todoInvalid lists still hold. The rules and tests are staged into a temporary
// sgconfig.yml tree (ast-grep reads every YAML under a rule folder as a rule). The rules tested are
// exactly the rule files under quality/: a file left out of the staging (its problems: npm run check)
// or one ast-grep cannot load fails the run, by name. Needs the ast-grep version package.json pins
// (AST_GREP names the binary), like tools/test-rules.mjs needs OpenGrep.
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { astGrep, checkAstGrep, scan, stageQuality } from './astgrep.mjs';
import { QUALITY_LANGS, qualityFiles, readQualityRule } from './rules.mjs';

/** The rule `files` under quality/ that are not among the staged `rules` (stageQuality leaves out a rule with problems), each with why. */
export function untestedProblems(root, files, rules) {
  const staged = new Set(rules.map((r) => r.file));
  return files
    .filter((f) => !staged.has(f))
    .map((f) => {
      const why = readQualityRule(root, f).problems.map((p) => (p.startsWith(`${f}: `) ? p.slice(f.length + 2) : p));
      return `${f}: not tested (${why.join('; ') || 'not a valid rule'}); npm run check lists its problems`;
    });
}

/**
 * The staged `rules` ast-grep refused to load, from its `Cannot parse rule <path>` lines in `output` (it
 * then tests no rule at all and exits 8); the path is the staged copy, `.../rules/<lang>/<category>/<name>.yml`.
 */
export function unloadedRules(output, rules) {
  const said = output
    .split(/\r?\n/)
    .filter((l) => l.includes('Cannot parse rule'))
    .map((l) => l.replaceAll('\\', '/'));
  return rules.filter((r) => said.some((l) => l.includes(`/rules/${r.file.slice('quality/'.length)}`)));
}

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
        cases.push({ id: rule.id, kind, index, file: `${rule.lang}/${name}/${kind}-${index}${QUALITY_LANGS[rule.lang].snippet}`, code });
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

/**
 * `ast-grep test` (with `bin`, of the pinned `version`) on every quality rule of `root` and its test, then
 * the todo cases. A snippet is parsed with its rule's language: a js rule's with tsx, so it may be JS, JSX
 * or TS. Every rule file under quality/ must be tested: one left out of the staging, or one ast-grep cannot
 * load, is a problem naming the file. Returns the problems, the number of rule files (`files`) and of
 * rules ast-grep ran (`count`), and ast-grep's output when a test failed.
 */
export function runQualityTests(root, bin, version) {
  const dir = mkdtempSync(path.join(tmpdir(), 'qualor-rules-quality-'));
  const problems = [];
  let output = '';
  try {
    const ruleFiles = qualityFiles(root).rules;
    const files = ruleFiles.length;
    const staged = stageQuality(root, path.join(dir, 'cfg'), { tests: true });
    problems.push(...untestedProblems(root, ruleFiles, staged.rules));
    if (staged.rules.length === 0) return { problems, files, count: 0, output };
    checkAstGrep(bin, version);
    const run = spawnSync(bin, ['test', '-c', staged.config, '--skip-snapshot-tests', '--color', 'never'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    if (run.error) throw run.error;
    const unloaded = unloadedRules(`${run.stdout}\n${run.stderr}`, staged.rules);
    if (unloaded.length > 0) {
      // ast-grep refuses the whole configuration: no rule ran.
      for (const r of unloaded) problems.push(`${r.file}: ast-grep cannot load this rule, so no quality rule was tested (its error is above)`);
      return { problems, files, count: 0, output: run.stdout + run.stderr };
    }
    const count = staged.rules.length;
    const before = problems.length;
    problems.push(...qualityTestProblems({ status: run.status, stdout: run.stdout }, staged.rules.map((r) => r.id)));
    if (problems.length > before) output = run.stdout + run.stderr;
    const cases = todoCases(staged.rules);
    if (cases.length > 0) {
      const todo = path.join(dir, 'todo');
      for (const c of cases) {
        mkdirSync(path.dirname(path.join(todo, c.file)), { recursive: true });
        writeFileSync(path.join(todo, c.file), c.code);
      }
      problems.push(...todoProblems(scan(bin, staged.config, [todo]), cases, todo));
    }
    return { problems, files, count, output };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const { version, bin } = astGrep(root);
  const { problems, files, count, output } = runQualityTests(root, bin, version);
  if (files === 0) console.log('test-quality: no quality rules');
  process.stderr.write(output);
  for (const p of problems) console.error(p);
  if (files > 0) {
    console.log(problems.length === 0 ? `test-quality: ok (${count} rules, ast-grep ${version})` : `test-quality: ${problems.length} problem(s), ${count} of ${files} rules tested`);
  }
  process.exit(problems.length === 0 ? 0 : 1);
}
