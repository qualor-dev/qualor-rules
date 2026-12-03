// OpenGrep of package.json's version in a qualor/scanner image, for hosts without it (Windows).
//
//   node tools/scanner.mjs test                         (npm run test:docker)
//     `npm ci` and `npm test` on a copy of this tree inside the image (the tree is mounted read-only).
//   node tools/scanner.mjs probe [--recall] [--only a,b] <rule.yml|directory>...     (npm run probe --)
//     Runs the named rules on the REFERENCE.md projects of their languages (`use` noise; --recall adds
//     the recall sets) and on qualor-cc's local main, each cloned at its pinned commit into the main
//     tree's git-ignored .tmp/ (shared by all worktrees), leaving out Qualor's built-in excludes
//     (PRODUCT_EXCLUDES) and test code (TEST_GLOBS; qualor-cc: its own tests.include, as Qualor's
//     security rules analyse main code only since 0.13.0), and prints every finding. Exits 1 when a
//     security issue rule reports anything on qualor-cc (hotspots are printed for review), or when
//     PRODUCT_EXCLUDES / TEST_GLOBS no longer equal qualor-cc's schema defaults.
//     Quality rules (files or directories under quality/) run on the host's ast-grep on the clones of
//     their languages (js: every JavaScript and TypeScript file, parsed with tsx), without the
//     language's test code (TEST_GLOBS; qualor-cc: its own tests.include), and are reported per rule with
//     findings per 1 000 lines (qualityReport); a density over 1 for a severity other than info and low
//     fails the probe. qualor-cc's zero-findings rule is for security rules only.
//   node tools/scanner.mjs scan <rule.yml|directory>... -- <file|directory>...       (npm run scan --)
//     Runs the named rules on files of this tree (a reviewer's probe files under .tmp/, say) and
//     prints every finding; quality rules run on the host's ast-grep.
//
// Every scan runs in the taint mode package.json names ("taintIntrafile", tools/engine.mjs;
// QUALOR_TAINT_INTRAFILE=1|0 overrides it, also for `test`).
//
// JSON results go to .tmp/probe/<run>/ of this tree. QUALOR_SCANNER_IMAGE names the image (default
// qualor/scanner:6b1); QUALOR_CC names the qualor-cc repository (default ../qualor-cc next to the
// main tree). Containers are named qr-<mode>-<pid> and run with --rm. tools/measure.mjs reuses the
// exported parts.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { astGrep, checkAstGrep, matchLine, scan as astScan, stageQuality, writeConfig } from './astgrep.mjs';
import { referenceProjects } from './backlog.mjs';
import { engine, modeName } from './engine.mjs';
import { AST_GREP_VERSION } from './install-ast-grep.mjs';
import { LANGS, QUALITY_LANGUAGE_GLOBS, QUALITY_LANGS } from './rules.mjs';

export const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
/** The pinned OpenGrep and the taint mode the rules are tested in (package.json, tools/engine.mjs). */
export const ENGINE = engine(root);
const pinned = ENGINE.version;
const image = process.env.QUALOR_SCANNER_IMAGE || 'qualor/scanner:6b1';
// The engine scans main files up to 1 MiB (qualor-cc's MAX_ANALYZED_BYTES, matching Qualor since
// 0.13.0 where security rules leave out tests.include), in the rules' taint mode; git in the
// container must accept the mounted repositories.
const SCAN = [...ENGINE.args, '--json', '--disable-version-check', '--no-rewrite-rule-ids', '--quiet', '--x-ignore-semgrepignore-files', '--max-target-bytes', '1048576'];
const GIT_SAFE = ['-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', 'GIT_CONFIG_VALUE_0=*'];
/**
 * The paths a Qualor scan never gives to an analyzer: a copy of qualor-cc's BUILTIN_EXCLUDES
 * (packages/shared/src/config/schema.ts; keep the two equal). The probe leaves them out too, so it measures
 * what users run: minified and vendored bundles, installed dependencies and build output. OpenGrep's
 * --exclude takes these glob forms as written (checked for the directory, suffix and generated-file forms
 * the list uses). A reference project such as nopCommerce carries hundreds of vendored minified bundles
 * that no Qualor scan reaches. The probe fails when the two lists differ (builtinExcludesOf).
 */
export const PRODUCT_EXCLUDES = Object.freeze([
  '**/node_modules/**',
  '**/.git/**',
  '**/dist/**',
  '**/build/**',
  '**/target/**',
  '**/*.min.js',
  '**/*.min.css',
  '**/*.min.mjs',
  '**/*.min.cjs',
  '**/vendor/**',
  '.qualor/**',
  '**/obj/**',
  '**/bin/Debug/**',
  '**/bin/Release/**',
  '**/*.g.cs',
  '**/*.g.i.cs',
  '**/*.Designer.cs',
  '**/.venv/**',
  '**/venv/**',
  '**/.tox/**',
  '**/.nox/**',
  '**/__pycache__/**',
  '**/__pypackages__/**',
  '**/.eggs/**',
  '**/site-packages/**',
  '**/Pods/**',
  '**/Carthage/**',
  '**/.build/**',
  '**/.bundle/**',
  '**/db/schema.rb',
  '**/testdata/**',
  '**/*.pb.go',
  '**/CMakeFiles/**',
  '**/cmake-build-*/**',
  '**/_deps/**',
]);

/** A probe target's excludes: Qualor's built-in ones, then the target's own (qualor-cc's sources.exclude). */
export function targetExcludes(own = []) {
  return [...PRODUCT_EXCLUDES, ...own];
}

/**
 * Excludes for an OpenGrep security probe target: its built-in and project excludes plus test files
 * (`tests` for qualor-cc's own tests.include, else Qualor's default TEST_GLOBS), matching Qualor's
 * main-code-only security scans since 0.13.0.
 */
export function securityExcludes(t) {
  return [...t.excludes, ...(t.tests ?? TEST_GLOBS)];
}

/** Security issue findings on qualor-cc (hotspots are reviewed rather than failing the probe). */
export function qualorCcIssues(results = []) {
  return results.filter((f) => f.extra?.metadata?.kind !== 'hotspot');
}

// Test code, for the quality probe: a copy of qualor-cc's default `tests.include`
// (packages/shared/src/config/schema.ts, which cli/src/discovery/ applies to the files of every language), so
// the probe leaves out exactly the test files a Qualor scan without its own `tests.include` leaves out of the
// quality rules. One list for every language, as in Qualor: a glob naming another language's extension never
// matches. Matching is case-sensitive, as picomatch's is there. The quality probe fails when the copy differs
// (ccScopeProblems). The qualor-cc target uses qualor-cc's own `tests.include` instead, as Qualor's scan of it
// does. (COVERAGE.md "Test code" lists what the security rules skip with `paths: exclude`, a wider list.)
export const TEST_GLOBS = Object.freeze([
  '**/*.test.*',
  '**/*.spec.*',
  '**/__tests__/**',
  '**/src/test/**',
  '**/src/androidTest/**',
  '**/src/*Test/**',
  '**/*Tests/**',
  '**/test/**/*.cs',
  '**/tests/**/*.cs',
  '**/test_*.py',
  '**/*_test.py',
  '**/*_test.go',
  '**/conftest.py',
  '**/tests.py',
  '**/tests/**/*.py',
  '**/*Test.php',
  '**/*_spec.rb',
  '**/*_test.rb',
  '**/spec/**/*.rb',
  '**/test/**/*.rb',
]);

// A RegExp for a /-separated path from the glob forms PRODUCT_EXCLUDES and TEST_GLOBS use: `**/` (any
// directories, also none) at the start or inside, `/**` at the end (everything below), `*` (within one
// name), `?`. A glob without a leading `**/` is anchored at the root.
export function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; ) {
    if (glob.startsWith('**/', i)) {
      re += '(?:.*/)?';
      i += 3;
    } else if (glob.slice(i) === '/**') {
      re += '/.*';
      i += 3;
    } else if (glob.startsWith('**', i)) {
      re += '.*';
      i += 2;
    } else if (glob[i] === '*') {
      re += '[^/]*';
      i++;
    } else if (glob[i] === '?') {
      re += '[^/]';
      i++;
    } else {
      re += glob[i].replace(/[.+^${}()|[\]\\]/g, '\\$&');
      i++;
    }
  }
  return new RegExp(`^${re}$`);
}

/**
 * A path a Qualor scan reads by default: no segment starts with a dot (its `sources.include` `**` + `/*` is
 * matched without dotfiles, ruling C16), as ast-grep's own walk skips hidden files.
 */
const undotted = (f) => !f.split('/').some((s) => s.startsWith('.'));

/**
 * The lines of the git-tracked files of `dir` with one of `exts` in any case (as Qualor reads `.JS`), leaving
 * out dot paths (`.storybook/`, `.eslintrc.js`) and the paths the `excludes` globs match; a last line without a
 * newline counts.
 */
export function countLines(dir, exts, excludes) {
  const res = excludes.map(globToRegExp);
  const out = run('git', ['-C', dir, 'ls-files', '-z']);
  if (out.status !== 0) throw new Error(`git -C ${dir} ls-files: ${out.stderr.trim()}`);
  let n = 0;
  for (const f of out.stdout.split('\0')) {
    if (f === '' || !exts.some((e) => f.toLowerCase().endsWith(e)) || !undotted(f) || res.some((re) => re.test(f))) continue;
    let text;
    try {
      text = readFileSync(path.join(dir, f), 'utf8');
    } catch {
      continue;
    }
    if (text !== '') n += text.split('\n').length - (text.endsWith('\n') ? 1 : 0);
  }
  return n;
}

/**
 * The lines of a quality probe for one target: `matches` (ast-grep JSON objects), the staged `rules`
 * ({ id, severity }) and the `lines` of the scanned code. Every rule with findings gets its count and its
 * findings per 1 000 lines; `over` lists those above 1 per 1 000 unless the severity is info or low (design
 * 7.5). Findings alone are never a failure here (qualor-cc's zero-findings rule is for security rules).
 */
export function qualityReport(matches, rules, lines, label) {
  const out = [`${label}: ${matches.length} finding(s) in ${lines} lines`];
  const over = [];
  for (const r of rules) {
    const count = matches.filter((m) => m.ruleId === r.id).length;
    if (count === 0) continue;
    const density = lines === 0 ? 0 : Math.round((count * 100000) / lines) / 100;
    out.push(`  ${r.id} ${count} finding(s), ${density} per 1 000 lines`);
    if (density > 1 && !['info', 'low'].includes(r.severity)) over.push({ id: r.id, density });
  }
  return { lines: out, over };
}

/**
 * The quoted entries of `export const BUILTIN_EXCLUDES ... = [ ... ];` in the text of qualor-cc's
 * packages/shared/src/config/schema.ts, or undefined when the text has no such array. The probe compares them
 * with PRODUCT_EXCLUDES so the copy cannot drift unnoticed.
 */
export function builtinExcludesOf(schemaText) {
  const m = /export const BUILTIN_EXCLUDES\b[^=]*=\s*\[([\s\S]*?)\];/.exec(schemaText);
  if (!m) return undefined;
  return [...m[1].matchAll(/^\s*'([^']*)',?\s*$/gm)].map((x) => x[1]);
}

/**
 * The quoted entries of the default of `tests: z ... include: z ... .default([ ... ])` in the text of qualor-cc's
 * packages/shared/src/config/schema.ts (the test files of a scan without its own `tests.include`), or undefined
 * when the text has no such default. The probe compares them with TEST_GLOBS.
 */
export function testIncludeDefaultsOf(schemaText) {
  const m = /^\s*tests: z\b[\s\S]*?\binclude: z\b[\s\S]*?\.default\(\[([\s\S]*?)\]\)/m.exec(schemaText);
  if (!m) return undefined;
  return [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]);
}

const SCHEMA = 'packages/shared/src/config/schema.ts';

/**
 * Why a copy of qualor-cc's schema list (`copy`, named `name` in tools/scanner.mjs) cannot be trusted, or null:
 * the list `read` from the clone's schema differs, or could not be read at all (undefined: the schema moved or
 * changed its shape, and `reader` no longer finds the list).
 */
export function copyProblem(name, copy, read, what, reader) {
  if (read === undefined) return `could not read qualor-cc's ${what} from ${SCHEMA}: update ${reader} (tools/scanner.mjs) to its new shape, then compare ${name} with it.`;
  return JSON.stringify(read) === JSON.stringify(copy) ? null : `${name} (tools/scanner.mjs) differs from qualor-cc's ${what} (${SCHEMA}): copy it again.`;
}

/** The PRODUCT_EXCLUDES check of the qualor-cc target `cc` (its schema's BUILTIN_EXCLUDES), or null. */
export const excludesProblem = (cc) => copyProblem('PRODUCT_EXCLUDES', PRODUCT_EXCLUDES, cc.builtin, 'BUILTIN_EXCLUDES', 'builtinExcludesOf');

/**
 * The probe's targets: the REFERENCE.md projects `sel` selects ({ recall, only, langs }), cloned with
 * `clone(project)`, and qualor-cc's local main (`ccClone()`: { dir, sha, excludes, tests, builtin, testDefaults })
 * unless `only` leaves it out; each with the built-in excludes, qualor-cc's own sources.exclude after them.
 * qualor-cc's target also carries its own `tests.include` (`tests`), which replaces the default test globs
 * there as in Qualor's scan of it.
 */
export function probeTargets(projects, sel, clone, ccClone) {
  const { recall, only, langs } = sel;
  const targets = [];
  for (const p of projects) {
    if (!langs.has(p.lang) || (p.use === 'recall' && !recall && !only?.has(p.project)) || (only && !only.has(p.project))) continue;
    targets.push({ name: p.project, dir: clone(p), excludes: targetExcludes() });
  }
  if (!only || only.has('qualor-cc')) {
    const cc = ccClone();
    targets.push({
      name: 'qualor-cc',
      label: `qualor-cc (main ${cc.sha.slice(0, 12)})`,
      dir: cc.dir,
      excludes: targetExcludes(cc.excludes),
      ...(cc.tests !== undefined && { tests: cc.tests }),
      testsExclude: cc.testsExclude ?? [],
      builtin: cc.builtin,
      testDefaults: cc.testDefaults,
    });
  }
  return targets;
}
/** How many qualor-cc clones (one per main SHA) the probe keeps. */
const KEEP_QUALOR_CC = 2;

/** `s` quoted for sh. */
export const sq = (s) => `'${String(s).replaceAll("'", "'\\''")}'`;
/** `p` relative to `base`, with `/`. */
const relTo = (base, p) => path.relative(base, path.resolve(p)).split(path.sep).join('/');

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, ...opts });
  if (r.error) throw new Error(`${cmd}: ${r.error.message}`);
  return r;
}

export function git(args) {
  const r = run('git', args);
  if (r.status !== 0) throw new Error(`git ${args.join(' ')}: ${r.stderr.trim()}`);
  return r.stdout.trim();
}

function docker(args) {
  return spawnSync('docker', args, { stdio: ['ignore', 'inherit', 'inherit'] }).status;
}

/** The main working tree (the parent of the common .git directory), also from a linked worktree. */
export function mainTree() {
  return path.dirname(git(['-C', root, 'rev-parse', '--path-format=absolute', '--git-common-dir']));
}

export function checkImage() {
  const r = run('docker', ['run', '--rm', '--name', `qr-version-${process.pid}`, '--entrypoint', 'opengrep', image, '--version']);
  if (r.status !== 0 || r.stdout.trim() !== pinned) {
    throw new Error(
      `${image}: opengrep --version must print ${pinned}, got ${JSON.stringify(r.stdout.trim() || r.stderr.trim())}; ` +
        `set QUALOR_SCANNER_IMAGE to a qualor/scanner image with OpenGrep ${pinned}`,
    );
  }
}

/**
 * The rules named on the command line, as --config arguments, and their languages: files or
 * directories under rules/, or a scratch rule file (.yml) under .tmp/ such as a reviewer's mutant. A scratch
 * file with a top-level `language:` and no `rules:` is an ast-grep quality rule (`scratch`: its path and
 * language); any other scratch file is an OpenGrep config.
 */
export function configs(list, base = root) {
  if (list.length === 0) throw new Error('name at least one rule file or directory under rules/ or quality/ (or a .yml file under .tmp/)');
  const langs = new Set();
  const args = [];
  const quality = [];
  const scratch = [];
  for (const c of list) {
    const r = relTo(base, path.resolve(base, c));
    if (/^quality(\/|$)/.test(r)) {
      const lang = r.split('/')[1];
      if (lang !== undefined && !Object.hasOwn(QUALITY_LANGS, lang)) throw new Error(`${c}: quality/ holds ${Object.keys(QUALITY_LANGS).join(', ')}`);
      for (const l of lang ? [lang] : Object.keys(QUALITY_LANGS)) langs.add(l);
      quality.push(r);
      continue;
    }
    const full = path.join(base, r);
    const ok = /^rules(\/|$)/.test(r) ? existsSync(full) : /^\.tmp\/.+\.ya?ml$/.test(r) && existsSync(full) && statSync(full).isFile();
    if (!ok) throw new Error(`${c} is not a rule file or directory under rules/ or quality/, or a .yml file under .tmp/`);
    if (r.startsWith('.tmp/')) {
      const doc = parse(readFileSync(full, 'utf8'));
      if (doc !== null && typeof doc === 'object' && typeof doc.language === 'string' && !('rules' in doc)) {
        const l = Object.keys(QUALITY_LANGS).find((k) => QUALITY_LANGS[k].language === doc.language.toLowerCase());
        if (l === undefined) throw new Error(`${c}: ast-grep rule language ${doc.language} is not one of ${Object.values(QUALITY_LANGS).map((q) => q.language).join(', ')}`);
        langs.add(l);
        scratch.push({ file: r, lang: l });
        continue;
      }
    }
    const lang = r.startsWith('rules/') ? r.split('/')[1] : undefined;
    for (const l of lang ? [lang] : Object.keys(LANGS)) langs.add(l);
    args.push('--config', `/src/${r}`);
  }
  return { args, langs, quality, scratch };
}

/** The options of `probe`: --recall, --only a,b (each a REFERENCE.md project or qualor-cc), the rules. */
export function probeArgs(argv, projects) {
  let recall = false;
  let only;
  const list = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--recall') recall = true;
    else if (argv[i] === '--only') {
      only = new Set((argv[++i] ?? '').split(',').filter(Boolean));
      const known = new Set([...projects, 'qualor-cc']);
      const unknown = [...only].filter((p) => !known.has(p));
      if (only.size === 0 || unknown.length > 0) throw new Error(`--only: unknown project(s) ${unknown.join(', ') || '(none given)'}; known: ${[...known].join(', ')}`);
    } else list.push(argv[i]);
  }
  return { recall, only, list };
}

/** A fresh directory for this run's JSON results. */
export function outDir() {
  const out = path.join(root, '.tmp', 'probe', new Date().toISOString().replace(/[:.]/g, '-'));
  mkdirSync(out, { recursive: true });
  return out;
}

/** One OpenGrep JSON result, or undefined when the scan wrote none. */
export function readResult(file) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : undefined;
}

/** The lines `report` prints for one result: a summary, each finding, and the scan errors. */
export function reportLines(res, label) {
  if (res === undefined) return [`${label}: no result (see its .err file)`];
  const findings = res.results ?? [];
  const errors = res.errors ?? [];
  const lines = [`${label}: ${findings.length} finding(s), ${res.paths?.scanned?.length ?? 0} files scanned, ${errors.length} error(s)`];
  for (const f of findings) {
    const code = (f.extra?.lines ?? '').split('\n')[0].trim().slice(0, 120);
    lines.push(`  ${f.check_id}  ${f.path}:${f.start.line}  ${code}`);
  }
  for (const e of errors) lines.push(`  warning: ${e.type ?? 'error'} ${e.path ?? ''} (files OpenGrep could not analyse are not covered)`.trimEnd());
  return lines;
}

/** Moves a finished clone into place; a concurrent run may have done it first. */
function settle(tmp, dest) {
  try {
    renameSync(tmp, dest);
  } catch {
    rmSync(tmp, { recursive: true, force: true });
    if (!existsSync(dest)) throw new Error(`could not move ${tmp} to ${dest}`);
  }
}

/** A shallow clone of a REFERENCE.md project at its pinned commit in `cache/ref/<project>`. */
export function referenceClone(cache, p) {
  const dest = path.join(cache, 'ref', p.project);
  if (existsSync(dest)) {
    if (run('git', ['-C', dest, 'rev-parse', 'HEAD']).stdout.trim() === p.commit) return dest;
    rmSync(dest, { recursive: true, force: true });
  }
  const tmp = path.join(cache, 'ref', `.${p.project}-${process.pid}`);
  rmSync(tmp, { recursive: true, force: true });
  mkdirSync(path.dirname(tmp), { recursive: true });
  console.error(`cloning ${p.repository} at ${p.commit}`);
  git(['init', '-q', tmp]);
  git(['-C', tmp, 'fetch', '-q', '--depth', '1', `${p.repository}.git`, p.commit]);
  git(['-C', tmp, '-c', 'core.longpaths=true', '-c', 'advice.detachedHead=false', 'checkout', '-q', 'FETCH_HEAD']);
  settle(tmp, dest);
  return dest;
}

/** A clone of qualor-cc's local main in `cache/qualor-cc-<sha>`, and the paths Qualor excludes there. */
function qualorCcClone(cache, main) {
  const repo = path.resolve(process.env.QUALOR_CC || path.join(main, '..', 'qualor-cc'));
  const sha = git(['-C', repo, 'rev-parse', 'refs/heads/main']);
  const name = `qualor-cc-${sha.slice(0, 12)}`;
  const dest = path.join(cache, name);
  if (!existsSync(dest)) {
    const tmp = path.join(cache, `.qualor-cc-${process.pid}`);
    rmSync(tmp, { recursive: true, force: true });
    git(['clone', '-q', '--no-checkout', repo, tmp]);
    git(['-C', tmp, '-c', 'core.longpaths=true', '-c', 'advice.detachedHead=false', 'checkout', '-q', '--detach', sha]);
    settle(tmp, dest);
  }
  // Keep the newest clones only (one per qualor-cc main SHA).
  const old = readdirSync(cache)
    .filter((d) => /^qualor-cc-[0-9a-f]{12}$/.test(d) && d !== name)
    .map((d) => ({ d, t: statSync(path.join(cache, d)).mtimeMs }))
    .sort((a, b) => b.t - a.t)
    .slice(KEEP_QUALOR_CC - 1);
  for (const { d } of old) rmSync(path.join(cache, d), { recursive: true, force: true });
  return { dir: dest, sha, ...qualorCcScope(dest) };
}

/**
 * How Qualor scans the qualor-cc tree at `dir`, from its qualor.yml and its config schema:
 * - `excludes`: its `sources.exclude` (fixtures are vulnerable on purpose);
 * - `tests`: its own `tests.include` when it sets one, which replaces the default test globs for every
 *   language (its files are test code, which the quality rules never see); `testsExclude`: its
 *   `tests.exclude`, which the probe cannot apply (ast-grep's `--globs` cannot take a file back);
 * - `builtin` and `testDefaults`: the schema's BUILTIN_EXCLUDES and default `tests.include`, which the probe
 *   compares with PRODUCT_EXCLUDES and TEST_GLOBS.
 */
export function qualorCcScope(dir) {
  const config = parse(readFileSync(path.join(dir, 'qualor.yml'), 'utf8'));
  const schemaFile = path.join(dir, SCHEMA);
  const schema = existsSync(schemaFile) ? readFileSync(schemaFile, 'utf8') : '';
  const tests = config?.tests?.include;
  return {
    excludes: config?.sources?.exclude ?? [],
    ...(Array.isArray(tests) && { tests }),
    testsExclude: config?.tests?.exclude ?? [],
    builtin: builtinExcludesOf(schema),
    testDefaults: testIncludeDefaultsOf(schema),
  };
}

/** The container's shell script for scanTargets: one `opengrep scan` per target, with the target's excludes. */
export function scanScript(args, targets, cache) {
  const lines = ['set -u'];
  for (const t of targets) {
    const dir = `/cache/${relTo(cache, t.dir)}`;
    const scan = [...args, ...SCAN, ...t.excludes.flatMap((e) => ['--exclude', e]), '--output', `/out/${t.name}.json`, '.'];
    lines.push(`cd ${sq(dir)} && opengrep scan ${scan.map(sq).join(' ')} >/dev/null 2>/out/${t.name}.err || echo "${t.name}: opengrep exited $?" >&2`);
  }
  return lines;
}

/**
 * Scans `targets` ({ name, dir under cache, excludes }) with the --config `args` in one container;
 * each result lands in `<out>/<name>.json` (stderr in `.err`).
 */
export function scanTargets(args, targets, cache, out) {
  const lines = scanScript(args, targets, cache);
  // The script goes in a file: passed with -c, its excludes pushed docker's command line past
  // Windows' 32 767 characters (ENAMETOOLONG, "docker exited null").
  writeFileSync(path.join(out, 'scan.sh'), `${lines.join('\n')}\n`);
  const status = docker(['run', '--rm', '--name', `qr-probe-${process.pid}`, '-e', 'HOME=/tmp', ...GIT_SAFE, '-v', `${root}:/src:ro`, '-v', `${cache}:/cache:ro`, '-v', `${out}:/out`, '--entrypoint', 'sh', image, '/out/scan.sh']);
  if (status !== 0) throw new Error(`docker exited ${status}`);
}

function test() {
  checkImage();
  const astDir = path.join(root, '.tmp', 'ast-grep', AST_GREP_VERSION, 'linux-x64');
  if (!existsSync(path.join(astDir, 'ast-grep'))) throw new Error('run node tools/install-ast-grep.mjs --platform linux-x64');
  const script = [
    'set -e',
    'mkdir /tmp/r',
    'tar -C /src --exclude=./node_modules --exclude=./.tmp --exclude=./.git --exclude=./dist -cf - . | tar -C /tmp/r -xf -',
    'cd /tmp/r',
    'npm ci --ignore-scripts --no-audit --no-fund >/dev/null 2>&1',
    'npm test',
  ].join('\n');
  // A QUALOR_TAINT_INTRAFILE override reaches `npm test` in the container too.
  const mode = process.env.QUALOR_TAINT_INTRAFILE ? ['-e', 'QUALOR_TAINT_INTRAFILE'] : [];
  return docker(['run', '--rm', '--name', `qr-test-${process.pid}`, '-e', 'HOME=/tmp', '-e', 'AST_GREP=/opt/ast-grep/ast-grep', ...mode, '-v', `${root}:/src:ro`, '-v', `${astDir}:/opt/ast-grep:ro`, '--entrypoint', 'sh', image, '-c', script]) ?? 1;
}

/** `quality` (paths under quality/) narrowed to one language's rules, as stageQuality's `only`. */
function qualityOnly(quality, lang) {
  const dir = `quality/${lang}`;
  return quality.flatMap((q) => (q === 'quality' ? [dir] : q === dir || q.startsWith(`${dir}/`) ? [q] : []));
}

/** The languages the quality paths name. */
const qualityLangs = (quality, scratch = []) => new Set([...quality.flatMap((q) => (q === 'quality' ? Object.keys(QUALITY_LANGS) : [q.split('/')[1]])), ...scratch.map((x) => x.lang)]);

/**
 * The quality rules of `quality` (of the tree at `base`) staged per language under `tmp`: Map language →
 * { config, rules }, each config with QUALITY_LANGUAGE_GLOBS (js: every JavaScript and TypeScript file to
 * tsx); throws when none is valid.
 */
export function stagePerLanguage(quality, tmp, scratch = [], base = root) {
  const langs = qualityLangs(quality, scratch);
  const staged = new Map();
  for (const lang of Object.keys(QUALITY_LANGS)) {
    const only = qualityOnly(quality, lang);
    if (!langs.has(lang) || only.length === 0) continue;
    const s = stageQuality(base, path.join(tmp, lang), { only });
    if (s.rules.length > 0) staged.set(lang, s);
  }
  for (const x of scratch) {
    // A scratch rule runs next to the staged ones of its language, in the same temporary config.
    const dir = path.join(tmp, x.lang);
    if (!staged.has(x.lang)) staged.set(x.lang, { config: writeConfig(dir, { rules: [], languageGlobs: QUALITY_LANGUAGE_GLOBS }), rules: [] });
    const file = path.join(dir, 'rules', 'scratch', path.basename(x.file));
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, readFileSync(path.join(base, x.file), 'utf8'));
  }
  if (staged.size === 0) throw new Error(`no valid quality rule under ${quality.join(', ')}`);
  return staged;
}

/** The first line of a finding, `rule  path:line  code`. */
const findingLine = (m) => `  ${m.ruleId}  ${m.file.replaceAll('\\', '/').replace(/^\.\//, '')}:${matchLine(m)}  ${String(m.lines ?? m.text).split('\n')[0].trim().slice(0, 120)}`;

/**
 * What the quality probe says about the qualor-cc target `cc`: `problems` (the probe fails) when TEST_GLOBS no
 * longer equals qualor-cc's default `tests.include`, or that default could not be read; `warnings` when
 * qualor-cc sets a `tests.exclude` the probe cannot apply.
 */
export function ccScopeProblems(cc) {
  const problems = [];
  const warnings = [];
  const tests = copyProblem('TEST_GLOBS', TEST_GLOBS, cc.testDefaults, 'default tests.include', 'testIncludeDefaultsOf');
  if (tests !== null) problems.push(tests);
  if ((cc.testsExclude ?? []).length > 0) {
    warnings.push(`qualor-cc's tests.exclude (${cc.testsExclude.join(', ')}) is not applied: the probe counts those files as test code.`);
  }
  return { problems, warnings };
}

/**
 * One target ({ dir, excludes, tests? }) of the quality probe, scanned by ast-grep `bin` from its directory with
 * the `staged` rules (stagePerLanguage) of the language `own` (undefined: of every staged language), without the
 * target's excludes and its test code: its own `tests` (qualor-cc's tests.include) or else TEST_GLOBS (Qualor's
 * default). Returns the matches, the rules run and the lines of the scanned code (the language's extensions,
 * QUALITY_LANGS).
 */
export function scanQualityTarget(bin, staged, t, own) {
  const matches = [];
  const rules = [];
  let lines = 0;
  for (const [lang, s] of staged) {
    if (own !== undefined && own !== lang) continue;
    // qualor-cc's own tests.include replaces the defaults, for every language, as in Qualor's scan of it.
    const globs = [...t.excludes, ...(t.tests ?? TEST_GLOBS)];
    // `!.*`: no dot path, as a Qualor scan has none by default (ast-grep skips hidden directories, not files).
    const extra = ['--no-ignore', 'parent', '--globs', '!.*', ...globs.flatMap((g) => ['--globs', `!${g}`])];
    matches.push(...astScan(bin, s.config, ['.'], { cwd: t.dir, extra }));
    rules.push(...s.rules);
    lines += countLines(t.dir, QUALITY_LANGS[lang].exts, globs);
  }
  return { matches, rules, lines };
}

/**
 * The quality part of a probe: each target scanned by the host's ast-grep from its clone with the rules of its
 * language (qualor-cc: of every staged language), without the target's excludes and its test code (TEST_GLOBS,
 * Qualor's default; qualor-cc: its own tests.include).
 * Prints every finding and each rule's density; returns true when a rule is over the bar.
 */
function probeQuality(quality, projects, targets, scratch = []) {
  const ast = astGrep(root);
  checkAstGrep(ast.bin, ast.version);
  const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-quality-'));
  let failed = false;
  try {
    const staged = stagePerLanguage(quality, tmp, scratch);
    for (const t of targets) {
      const own = projects.find((p) => p.project === t.name)?.lang;
      const { matches, rules, lines } = scanQualityTarget(ast.bin, staged, t, own);
      const report = qualityReport(matches, rules, lines, `${t.label ?? t.name} (ast-grep ${ast.version})`);
      console.log(report.lines[0]);
      for (const m of matches) console.log(findingLine(m));
      for (const l of report.lines.slice(1)) console.log(l);
      for (const o of report.over) console.log(`  ${o.id}: over 1 finding per 1 000 lines (${o.density}): rework (REFERENCE.md)`);
      if (t.name === 'qualor-cc' && matches.length > 0) console.log('  fix it in qualor-cc before the release, or count it as a false positive (REFERENCE.md)');
      if (report.over.length > 0) failed = true;
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
  return failed;
}

function probe(argv) {
  const projects = referenceProjects(root);
  const { recall, only, list } = probeArgs(argv, projects.map((p) => p.project));
  const { args, langs, quality, scratch } = configs(list);
  if (args.length > 0) checkImage();
  const main = mainTree();
  const cache = path.join(main, '.tmp');
  let cc;
  const ccClone = () => (cc ??= qualorCcClone(cache, main));
  const clone = (p) => referenceClone(cache, p);
  let failed = false;
  if (args.length > 0) {
    const targets = probeTargets(projects, { recall, only, langs }, clone, ccClone);
    const ccTarget = targets.find((t) => t.name === 'qualor-cc');
    if (ccTarget) {
      const excluded = excludesProblem(ccTarget);
      const { problems, warnings } = ccScopeProblems(ccTarget);
      for (const l of [...(excluded === null ? [] : [excluded]), ...problems, ...warnings]) console.log(l);
      if (excluded !== null || problems.length > 0) failed = true;
    }
    const out = outDir();
    scanTargets(
      args,
      targets.map((t) => ({ ...t, excludes: securityExcludes(t) })),
      cache,
      out,
    );
    for (const t of targets) {
      const res = readResult(path.join(out, `${t.name}.json`));
      for (const l of reportLines(res, t.label ?? t.name)) console.log(l);
      if (res === undefined) failed = true;
      if (t.name === 'qualor-cc' && (res?.results?.length ?? 0) > 0) {
        const issues = qualorCcIssues(res.results);
        if (issues.length > 0) {
          console.log('  qualor-cc must have zero security issue findings: rework the rule (.claude/skills/write-rules/rule-procedure.md).');
          failed = true;
        } else {
          console.log('  qualor-cc security hotspot finding(s): review to confirm they are genuine hotspots (not FPs); hotspots do not fail the quality gate.');
        }
      }
    }
    console.log(`results: ${out} (OpenGrep ${pinned}, ${modeName(ENGINE.taintIntrafile)})`);
  }
  if (quality.length > 0 || scratch.length > 0) {
    // The quality part takes the projects of the quality rules' languages only, not those of the OpenGrep rules.
    const targets = probeTargets(projects, { recall, only, langs: qualityLangs(quality, scratch) }, clone, ccClone);
    const ccTarget = targets.find((t) => t.name === 'qualor-cc');
    if (ccTarget && args.length === 0) {
      // The OpenGrep part above has checked both lists already when args.length > 0.
      const excluded = excludesProblem(ccTarget);
      const { problems, warnings } = ccScopeProblems(ccTarget);
      for (const l of [...(excluded === null ? [] : [excluded]), ...problems, ...warnings]) console.log(l);
      if (excluded !== null || problems.length > 0) failed = true;
    }
    if (probeQuality(quality, projects, targets, scratch)) failed = true;
  }
  return failed ? 1 : 0;
}

function scan(argv) {
  const dash = argv.indexOf('--');
  if (dash < 0 || dash === argv.length - 1) throw new Error('scan: <rule.yml|directory>... -- <file|directory>...');
  const { args, quality, scratch } = configs(argv.slice(0, dash));
  const targets = argv.slice(dash + 1).map((t) => {
    const r = relTo(root, t);
    if (r.startsWith('..') || path.isAbsolute(r) || !existsSync(path.join(root, r))) throw new Error(`${t} is not a file or directory of this tree`);
    return r;
  });
  let failed = false;
  if (args.length > 0) {
    checkImage();
    const out = outDir();
    // Named targets under the git-ignored .tmp/ must still be scanned.
    const cmd = ['scan', ...args, ...SCAN, '--no-git-ignore', '--output', '/out/scan.json', ...targets];
    const script = `cd /src && opengrep ${cmd.map(sq).join(' ')} >/dev/null 2>/out/scan.err || echo "opengrep exited $?" >&2`;
    const status = docker(['run', '--rm', '--name', `qr-scan-${process.pid}`, '-e', 'HOME=/tmp', ...GIT_SAFE, '-v', `${root}:/src:ro`, '-v', `${out}:/out`, '--entrypoint', 'sh', image, '-c', script]);
    if (status !== 0) throw new Error(`docker exited ${status}`);
    const res = readResult(path.join(out, 'scan.json'));
    for (const l of reportLines(res, targets.join(' '))) console.log(l);
    if (res === undefined) failed = true;
  }
  if (quality.length > 0 || scratch.length > 0) {
    const ast = astGrep(root);
    checkAstGrep(ast.bin, ast.version);
    const tmp = mkdtempSync(path.join(tmpdir(), 'qualor-rules-quality-'));
    try {
      const staged = stagePerLanguage(quality, tmp, scratch);
      const matches = [];
      // Named targets under the git-ignored .tmp/ must still be scanned.
      const extra = ['--no-ignore', 'vcs', '--no-ignore', 'parent', '--no-ignore', 'hidden'];
      for (const s of staged.values()) matches.push(...astScan(ast.bin, s.config, targets, { cwd: root, extra }));
      console.log(`${targets.join(' ')}: ${matches.length} finding(s) (ast-grep ${ast.version})`);
      for (const m of matches) console.log(findingLine(m));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
  return failed ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [mode, ...rest] = process.argv.slice(2);
  try {
    if (mode === 'test') process.exit(test());
    else if (mode === 'probe') process.exit(probe(rest));
    else if (mode === 'scan') process.exit(scan(rest));
    else throw new Error('usage: node tools/scanner.mjs test | probe [--recall] [--only a,b] <rules|quality>... | scan <rules>... -- <paths>...');
  } catch (err) {
    console.error(`scanner: ${err.message}`);
    process.exit(1);
  }
}
