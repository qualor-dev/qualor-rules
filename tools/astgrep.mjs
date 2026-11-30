// Running ast-grep: which binary, a staged sgconfig.yml tree, and the JSON stream of a scan.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { QUALITY_LANGUAGE_GLOBS, qualityFiles, readQualityRule } from './rules.mjs';
import { AST_GREP_ASSETS, AST_GREP_VERSION, hostPlatform } from './install-ast-grep.mjs';

/** The pinned version and the binary to run: $AST_GREP, else the default install under `root`, else PATH. */
export function astGrep(root, env = process.env) {
  if (env.AST_GREP) return { version: AST_GREP_VERSION, bin: env.AST_GREP };
  const platform = hostPlatform();
  const pin = AST_GREP_ASSETS[platform];
  const dir = env.RUNNER_TEMP ? path.join(env.RUNNER_TEMP, 'ast-grep') : path.join(root, '.tmp', 'ast-grep', AST_GREP_VERSION, platform);
  const installed = pin === undefined ? undefined : path.join(dir, pin.binary);
  return { version: AST_GREP_VERSION, bin: installed !== undefined && existsSync(installed) ? installed : 'ast-grep' };
}

/** Throws unless `bin --version` prints `ast-grep <pinned>`. */
export function checkAstGrep(bin, pinned) {
  const r = spawnSync(bin, ['--version'], { encoding: 'utf8' });
  const got = r.error ? r.error.message : r.stdout.trim();
  if (got !== `ast-grep ${pinned}`) {
    throw new Error(`ast-grep ${pinned} is required, ${bin} gave "${got}"; run node tools/install-ast-grep.mjs and set AST_GREP to its path`);
  }
}

/**
 * Writes `rules` under dir/rules and `tests` under dir/tests (each `[relative path, text]`) with a
 * dir/sgconfig.yml that names them and, when given, `languageGlobs` (ast-grep language → file globs);
 * returns the sgconfig path.
 */
export function writeConfig(dir, { rules, tests = [], languageGlobs }) {
  const put = (sub, [rel, text]) => {
    const file = path.join(dir, sub, rel);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  };
  mkdirSync(dir, { recursive: true });
  for (const r of rules) put('rules', r);
  for (const t of tests) put('tests', t);
  const sg = path.join(dir, 'sgconfig.yml');
  // A JSON string is a YAML double-quoted scalar: a glob reads back as written.
  const globs = Object.entries(languageGlobs ?? {}).map(([l, g]) => `  ${JSON.stringify(l)}:\n${g.map((x) => `    - ${JSON.stringify(x)}\n`).join('')}`);
  writeFileSync(
    sg,
    `ruleDirs:\n  - rules\n${tests.length > 0 ? 'testConfigs:\n  - testDir: tests\n' : ''}${globs.length > 0 ? `languageGlobs:\n${globs.join('')}` : ''}`,
  );
  return sg;
}

/** One JSON object per non-empty line of `stdout`. */
export function parseStream(stdout) {
  return stdout
    .split('\n')
    .filter((l) => l.trim() !== '')
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch {
        throw new Error(`ast-grep output line is not JSON: ${l.slice(0, 120)}`);
      }
    });
}

/** Scans `paths` with the rules of `config` (an sgconfig.yml); exit 1 is accepted only with matches. */
export function scan(bin, config, paths, { cwd, extra = [] } = {}) {
  const args = ['scan', '--config', config, '--json=stream', '--include-metadata', '-j', '1', ...extra, ...paths];
  const r = spawnSync(bin, args, { cwd, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  if (r.error) throw new Error(`ast-grep: ${r.error.message}`);
  if (r.status === 0 || (r.status === 1 && r.stdout.trim() !== '')) return parseStream(r.stdout);
  throw new Error(`ast-grep scan exited ${r.status}: ${r.stderr.trim()}`);
}

/** The 1-based line of a match. */
export const matchLine = (m) => m.range.start.line + 1;

/**
 * Copies the valid quality rules of `root` (and with `tests` their test files, as tests/<lang>/<cat>/<name>.yml)
 * under `dir` via writeConfig; ast-grep reads every YAML under a rule folder as a rule, so the
 * repository's rules/tests-next-to-each-other layout cannot be used directly. `only`: rule files or
 * directories under quality/ to keep. The config maps every quality language's extensions to its
 * ast-grep language (QUALITY_LANGUAGE_GLOBS: `.js` and `.ts` to tsx), as Qualor's does. Returns the
 * config and each rule's id, lang, language, severity (its metadata severity), repository file, parsed test.
 */
export function stageQuality(root, dir, { tests = false, only } = {}) {
  const keep = (file) => only === undefined || only.some((o) => file === o || file.startsWith(`${o.replace(/\/+$/, '')}/`));
  const rules = [];
  const ruleFiles = [];
  const testFiles = [];
  for (const file of qualityFiles(root).rules.filter(keep)) {
    const r = readQualityRule(root, file);
    if (r.problems.length > 0 || r.rule === undefined) continue;
    const rel = file.slice('quality/'.length);
    ruleFiles.push([rel, readFileSync(path.join(root, file), 'utf8')]);
    if (tests && r.test !== undefined) testFiles.push([rel, readFileSync(path.join(root, r.testFile), 'utf8')]);
    rules.push({ id: r.rule.id, lang: r.lang, language: r.rule.language, severity: r.rule.metadata?.severity, file, test: r.test });
  }
  return { config: writeConfig(dir, { rules: ruleFiles, tests: testFiles, languageGlobs: QUALITY_LANGUAGE_GLOBS }), rules };
}
