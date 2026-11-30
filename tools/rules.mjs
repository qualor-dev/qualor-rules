// The rule files of this repository and what each must satisfy (README "Layout", CLEAN-ROOM.md).
// Shared by check.mjs (the CI gate) and release.mjs (the tarball): a rule that fails here never
// reaches a release.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parseAllDocuments } from 'yaml';

/** `<lang>` directory → the OpenGrep `languages` of its rules and the extensions of its tests. */
export const LANGS = Object.freeze({
  js: { languages: ['javascript', 'typescript'], tests: ['.js', '.ts', '.jsx', '.tsx'] },
  python: { languages: ['python'], tests: ['.py'] },
  java: { languages: ['java'], tests: ['.java'] },
  go: { languages: ['go'], tests: ['.go'] },
  csharp: { languages: ['csharp'], tests: ['.cs'] },
});

/** Calendar versions YYYY.M.patch, month without a leading zero (npm semver forbids one). */
export const VERSION = /^\d{4}\.([1-9]|1[0-2])\.(0|[1-9]\d*)$/;
const NAME = /^[a-z0-9]+(-[a-z0-9]+)*$/;

/**
 * A test annotation: `ruleid:`, `ok:`, `todoruleid:` or `todook:` after a comment marker (`//`,
 * `#` or `/*`), so an `ok:` in code (`{ ok: true }`, `ok: bool = True`) is not one.
 */
const ANNOTATION = /(?:\/\/|#|\/\*)\s*(ruleid|ok|todoruleid|todook):\s*([\w.-]+)/g;

/**
 * CLEAN-ROOM.md: sources a rule may never cite (other vendors' rule sets and rule descriptions).
 * Matched against `host + path` of each `metadata.sources` URL, lower case.
 */
export const FORBIDDEN_SOURCES = Object.freeze([
  /^([a-z0-9-]+\.)*semgrep\.dev(\/|$)/,
  /^([a-z0-9-]+\.)*rules\.sonarsource\.com(\/|$)/,
  /^([a-z0-9-]+\.)*codeql\.github\.com(\/|$)/,
  /^([a-z0-9-]+\.)*sonarcloud\.io\/(.*\/)?(rules|coding_rules)(\/|$)/,
  /^[^/]+\/(.*\/)?coding_rules(\/|$)/, // the rule pages of any SonarQube server (next.sonarqube.com)
  // GitHub organisations and repositories, also as raw files and archives; an org root without a trailing slash too.
  /^(www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)\/(semgrep|returntocorp|sonarsource|pylint-dev|golangci|checkstyle|spotbugs|find-sec-bugs)(\/|$)/,
  /^(www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)\/opengrep\/opengrep-rules(\/|$)/,
  /^(www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)\/github\/codeql(\/|$)/,
  /^(www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)\/pycqa\/pylint(\/|$)/,
  /^(www\.)?(github\.com|raw\.githubusercontent\.com|codeload\.github\.com)\/trailofbits\/semgrep-rules(\/|$)/,
  // Copyleft projects (CLEAN-ROOM.md): their own sites, any subdomain.
  /^([a-z0-9-]+\.)*pylint\.readthedocs\.io(\/|$)/,
  /^([a-z0-9-]+\.)*pylint\.pycqa\.org(\/|$)/,
  /^([a-z0-9-]+\.)*golangci-lint\.run(\/|$)/,
  /^([a-z0-9-]+\.)*checkstyle\.org(\/|$)/,
  /^([a-z0-9-]+\.)*checkstyle\.sourceforge\.io(\/|$)/,
  /^([a-z0-9-]+\.)*spotbugs\.readthedocs\.io(\/|$)/,
  /^([a-z0-9-]+\.)*spotbugs\.github\.io(\/|$)/,
  /^([a-z0-9-]+\.)*find-sec-bugs\.github\.io(\/|$)/,
  // eslint-plugin-sonarjs through any package host.
  /^(www\.)?npmjs\.com\/package\/eslint-plugin-sonarjs([@/]|$)/,
  /^registry\.npmjs\.org\/eslint-plugin-sonarjs([@/]|$)/,
  /^unpkg\.com\/eslint-plugin-sonarjs([@/]|$)/,
  /^cdn\.jsdelivr\.net\/npm\/eslint-plugin-sonarjs([@/]|$)/,
]);

export function forbiddenSource(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  const where = `${u.host}${u.pathname}`.toLowerCase();
  return FORBIDDEN_SOURCES.some((re) => re.test(where));
}

/** The licences a quality rule's `metadata.origin` may name (equal to the schema's enum). */
export const ORIGIN_LICENCES = Object.freeze(['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'LicenseRef-PMD']);

/**
 * CLEAN-ROOM.md "Quality rules": the projects whose rules may be read and ported with attribution.
 * `urls`: lower-case `host/path` prefixes (without `www.`), matched like FORBIDDEN_SOURCES.
 */
export const ORIGIN_PROJECTS = Object.freeze({
  PMD: { licence: 'LicenseRef-PMD', urls: ['github.com/pmd/pmd/', 'docs.pmd-code.org/', 'pmd.github.io/'] },
  'Error Prone': { licence: 'Apache-2.0', urls: ['github.com/google/error-prone/', 'errorprone.info/'] },
  staticcheck: { licence: 'MIT', urls: ['github.com/dominikh/go-tools/', 'staticcheck.dev/', 'staticcheck.io/'] },
  revive: { licence: 'MIT', urls: ['github.com/mgechev/revive/', 'github.com/revive-lint/revive/', 'revive.run/'] },
  Roslynator: { licence: 'Apache-2.0', urls: ['github.com/dotnet/roslynator/', 'josefpihrt.github.io/docs/roslynator/'] },
  'Meziantou.Analyzer': { licence: 'MIT', urls: ['github.com/meziantou/meziantou.analyzer/'] },
  '.NET SDK analyzers': {
    licence: 'MIT',
    urls: ['github.com/dotnet/roslyn-analyzers/', 'learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/'],
  },
  'StyleCop.Analyzers': { licence: 'MIT', urls: ['github.com/dotnetanalyzers/stylecopanalyzers/'] },
  Ruff: { licence: 'MIT', urls: ['github.com/astral-sh/ruff/', 'docs.astral.sh/ruff/'] },
  ESLint: { licence: 'MIT', urls: ['github.com/eslint/eslint/', 'eslint.org/'] },
  'typescript-eslint': { licence: 'MIT', urls: ['github.com/typescript-eslint/typescript-eslint/', 'typescript-eslint.io/'] },
  'eslint-plugin-unicorn': { licence: 'MIT', urls: ['github.com/sindresorhus/eslint-plugin-unicorn/'] },
  Biome: { licence: 'Apache-2.0', urls: ['github.com/biomejs/biome/', 'biomejs.dev/'] },
  oxlint: { licence: 'MIT', urls: ['github.com/oxc-project/oxc/', 'oxc.rs/'] },
  'go vet': { licence: 'BSD-3-Clause', urls: ['github.com/golang/tools/', 'pkg.go.dev/golang.org/x/tools/go/analysis/'] },
});

/** `host + path` of a URL, lower case, without a leading `www.`; undefined for a non-URL. */
function wherePart(url) {
  try {
    const u = new URL(url);
    return `${u.host}${u.pathname}`.toLowerCase().replace(/^www\./, '');
  } catch {
    return undefined;
  }
}

/** NOTICE → Map of project → licence, from the lines `== <project> (<licence>) ==`. */
export function noticeProjects(text) {
  const out = new Map();
  for (const m of text.matchAll(/^== (.+) \(([^()\s]+)\) ==\s*$/gm)) out.set(m[1], m[2]);
  return out;
}

/** Problems of a quality rule's `metadata.origin` (CLEAN-ROOM.md "Quality rules"); `notice` is noticeProjects(NOTICE). */
export function originProblems(file, origin, notice) {
  const problems = [];
  if (forbiddenSource(origin.url)) problems.push(`${file}: origin not allowed (CLEAN-ROOM.md): ${origin.url}`);
  const project = Object.hasOwn(ORIGIN_PROJECTS, origin.project) ? ORIGIN_PROJECTS[origin.project] : undefined;
  if (project === undefined) {
    problems.push(`${file}: origin project ${origin.project} is not on CLEAN-ROOM.md's list (add it with its licence in the same change)`);
    return problems;
  }
  if (origin.licence !== project.licence) {
    problems.push(`${file}: origin licence of ${origin.project} must be ${project.licence}, not ${origin.licence}`);
  }
  const where = wherePart(origin.url);
  if (where !== undefined && !project.urls.some((p) => where.startsWith(p))) {
    problems.push(`${file}: origin.url is not a page of ${origin.project}`);
  }
  if (notice.get(origin.project) !== origin.licence) {
    problems.push(`${file}: NOTICE has no "== ${origin.project} (${origin.licence}) ==" block`);
  }
  return problems;
}

/** A security rule (rules/) may not cite another project's rules, even a permissive one (CLEAN-ROOM.md). */
export function securitySourceProblems(file, sources) {
  const problems = [];
  for (const url of sources ?? []) {
    const where = wherePart(url);
    if (where !== undefined && Object.values(ORIGIN_PROJECTS).some((p) => p.urls.some((u) => where.startsWith(u)))) {
      problems.push(`${file}: a security rule cites another project's rules (CLEAN-ROOM.md): ${url}`);
    }
  }
  return problems;
}

/** Every `.yml`/`.yaml`/`.json` file below `root/rules`, sorted, as `/`-separated paths. */
export function ruleFiles(root) {
  const out = [];
  const walk = (rel) => {
    for (const e of readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const child = `${rel}/${e.name}`;
      if (e.isSymbolicLink()) throw new Error(`${child}: symbolic links are not allowed`);
      if (e.isDirectory()) walk(child);
      else if (/\.(ya?ml|json)$/.test(e.name)) out.push(child);
    }
  };
  walk('rules');
  return out.sort();
}

/**
 * One rule file: parsed and checked against the layout. Returns the rule (its YAML object), the
 * Qualor id (`java/sql-injection`) and the problems found; never throws for a bad rule.
 */
export function readRule(root, file) {
  const problems = [];
  const parts = file.split('/');
  const [, lang, category, base] = parts;
  if (parts.length !== 4 || !Object.hasOwn(LANGS, lang) || !NAME.test(category ?? '')) {
    return { problems: [`${file}: must be rules/<${Object.keys(LANGS).join('|')}>/<category>/<name>.yml`] };
  }
  const name = base.replace(/\.yml$/, '');
  if (!base.endsWith('.yml') || !NAME.test(name)) {
    problems.push(`${file}: the file name must be <name>.yml, lower-case words joined by -`);
  }
  if (file.length > 100) problems.push(`${file}: the path is over 100 characters (tar)`);
  const text = readFileSync(path.join(root, file), 'utf8');
  if (text.includes('\r')) problems.push(`${file}: carriage return (the repository uses LF only)`);
  const docs = parseAllDocuments(text, { uniqueKeys: true });
  if (docs.length !== 1 || docs[0].errors.length > 0) {
    return { problems: [...problems, `${file}: not one valid YAML document`] };
  }
  const rules = docs[0].toJS()?.rules;
  if (!Array.isArray(rules) || rules.length !== 1) {
    return { problems: [...problems, `${file}: must hold exactly one rule`] };
  }
  const rule = rules[0];
  const opengrepId = `${lang}.${name}`;
  if (rule.id !== opengrepId) problems.push(`${file}: id must be ${opengrepId}`);
  const want = LANGS[lang].languages;
  if (JSON.stringify(rule.languages) !== JSON.stringify(want)) {
    problems.push(`${file}: languages must be [${want.join(', ')}]`);
  }
  if (rule.mode === 'join' || Object.hasOwn(rule, 'join')) {
    problems.push(`${file}: join rules are not allowed (they can load rules from elsewhere)`);
  }
  const tests = LANGS[lang].tests
    .map((ext) => `rules/${lang}/${category}/${name}${ext}`)
    .filter((t) => existsSync(path.join(root, t)));
  if (tests.length === 0) problems.push(`${file}: no test file ${name}{${LANGS[lang].tests}}`);
  for (const t of tests) {
    const source = readFileSync(path.join(root, t), 'utf8');
    const ids = [...source.matchAll(ANNOTATION)];
    if (!ids.some((m) => m[1] === 'ruleid' && m[2] === opengrepId)) {
      problems.push(`${t}: no "ruleid: ${opengrepId}" line`);
    }
    if (!ids.some((m) => m[1] === 'ok' && m[2] === opengrepId)) {
      problems.push(`${t}: no "ok: ${opengrepId}" line`);
    }
    for (const m of ids) {
      if (m[2] !== opengrepId) problems.push(`${t}: annotation for another rule: ${m[2]}`);
    }
  }
  for (const url of rule.metadata?.sources ?? []) {
    if (forbiddenSource(url)) problems.push(`${file}: source not allowed (CLEAN-ROOM.md): ${url}`);
  }
  return { rule, lang, qualorId: `${lang}/${name}`, problems };
}

/**
 * `<lang>` directory of `quality/` → the ast-grep `language` of its rules, the extensions (lower case) of
 * the files Qualor runs them on, and the extension a test snippet is written with. `js`: one rule per
 * defect for every JavaScript and TypeScript file, in ast-grep's tsx grammar, which parses JavaScript, JSX
 * and TypeScript (ast-grep refuses one rule id twice, so a defect cannot be a javascript, a typescript and
 * a tsx rule under one key). Inside a `.ts` generic arrow `<T>(x: T) => x`, and from an angle-bracket
 * assertion `<T>value` to the end of its block, tsx reads JSX: a rule may miss a match there.
 */
export const QUALITY_LANGS = Object.freeze({
  csharp: { language: 'csharp', exts: ['.cs'], snippet: '.cs' },
  java: { language: 'java', exts: ['.java'], snippet: '.java' },
  python: { language: 'python', exts: ['.py'], snippet: '.py' },
  go: { language: 'go', exts: ['.go'], snippet: '.go' },
  js: { language: 'tsx', exts: ['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx'], snippet: '.tsx' },
});

/** `*<ext>` in any case (`.js` → `*.[jJ][sS]`), as Qualor reads extensions (qualor-cc's `anyCase`). */
export const anyCase = (ext) => `*${[...ext].map((c) => (c.toLowerCase() === c.toUpperCase() ? c : `[${c.toLowerCase()}${c.toUpperCase()}]`)).join('')}`;

/**
 * ast-grep's `languageGlobs` for the quality rules: every extension of each quality language in any case, so
 * a `.js` or `.ts` file is parsed with tsx (ast-grep gives tsx only `.tsx` by itself) and `V.JAVA` is read
 * (ast-grep knows only lower-case extensions). Every staged sgconfig.yml names them, as Qualor's does.
 */
export const QUALITY_LANGUAGE_GLOBS = Object.freeze(
  Object.fromEntries(Object.values(QUALITY_LANGS).map((q) => [q.language, q.exts.map(anyCase)])),
);

/** The metadata severity → the `severity` of the ast-grep rule. */
export const QUALITY_SEVERITY = Object.freeze({ blocker: 'error', high: 'error', medium: 'warning', low: 'info', info: 'hint' });

/** Every file below `root/quality` (none without the directory): rules, their tests and anything else, sorted. */
export function qualityFiles(root) {
  const rules = [];
  const tests = [];
  const others = [];
  const walk = (rel) => {
    for (const e of readdirSync(path.join(root, rel), { withFileTypes: true })) {
      const child = `${rel}/${e.name}`;
      if (e.isSymbolicLink()) throw new Error(`${child}: symbolic links are not allowed`);
      if (e.isDirectory()) walk(child);
      else if (e.name.endsWith('.test.yml')) tests.push(child);
      else if (e.name.endsWith('.yml')) rules.push(child);
      else others.push(child);
    }
  };
  if (existsSync(path.join(root, 'quality'))) walk('quality');
  return { rules: rules.sort(), tests: tests.sort(), others: others.sort() };
}

const isStrings = (v) => Array.isArray(v) && v.every((s) => typeof s === 'string');
const TEST_KEYS = ['id', 'valid', 'invalid', 'todoValid', 'todoInvalid'];

/**
 * One quality rule and its `<name>.test.yml`: parsed and checked against the layout. Returns the rule
 * (its YAML object), the language directory, the Qualor id (`csharp/demo`), the test file's path,
 * the parsed test and the problems found; never throws for a bad rule.
 */
export function readQualityRule(root, file) {
  const problems = [];
  const parts = file.split('/');
  const [, lang, category, base] = parts;
  if (parts.length !== 4 || !Object.hasOwn(QUALITY_LANGS, lang) || !NAME.test(category ?? '')) {
    return { problems: [`${file}: must be quality/<${Object.keys(QUALITY_LANGS).join('|')}>/<category>/<name>.yml`] };
  }
  const name = base.replace(/\.yml$/, '');
  if (!base.endsWith('.yml') || !NAME.test(name)) {
    problems.push(`${file}: the file name must be <name>.yml, lower-case words joined by -`);
  }
  if (file.length > 100) problems.push(`${file}: the path is over 100 characters (tar)`);
  const qualorId = `${lang}/${name}`;
  const testFile = `quality/${lang}/${category}/${name}.test.yml`;
  const parse = (f) => {
    const text = readFileSync(path.join(root, f), 'utf8');
    if (text.includes('\r')) problems.push(`${f}: carriage return (the repository uses LF only)`);
    const docs = parseAllDocuments(text, { uniqueKeys: true });
    if (docs.length !== 1 || docs[0].errors.length > 0) {
      problems.push(`${f}: not one valid YAML document`);
      return undefined;
    }
    return docs[0].toJS();
  };
  const rule = parse(file);
  let test;
  if (existsSync(path.join(root, testFile))) test = parse(testFile);
  else problems.push(`${file}: no test file ${name}.test.yml`);
  if (rule === undefined || rule === null || typeof rule !== 'object') {
    return { lang, qualorId, testFile, test, problems };
  }
  const id = `${lang}.${name}`;
  if (rule.id !== id) problems.push(`${file}: id must be ${id}`);
  if (rule.language !== QUALITY_LANGS[lang].language) {
    const why = lang === 'js' ? ' (one rule for every JavaScript and TypeScript file: the tsx grammar parses JS, JSX and TS)' : '';
    problems.push(`${file}: language must be ${QUALITY_LANGS[lang].language}${why}`);
  }
  if (typeof rule.message !== 'string' || rule.message.trim() === '') problems.push(`${file}: message must not be empty`);
  const want = QUALITY_SEVERITY[rule.metadata?.severity];
  if (rule.severity === 'off' || (want !== undefined && rule.severity !== want)) {
    problems.push(`${file}: severity must be ${want ?? 'the one of metadata.severity'}, not ${rule.severity}`);
  }
  for (const key of ['files', 'ignores']) {
    if (Object.hasOwn(rule, key)) {
      problems.push(`${file}: ${key} is not allowed (its globs are relative to an sgconfig.yml Qualor writes elsewhere)`);
    }
  }
  if (test !== undefined) {
    if (test === null || typeof test !== 'object' || Array.isArray(test)) {
      problems.push(`${testFile}: must be a mapping`);
    } else {
      if (test.id !== id) problems.push(`${testFile}: id must be ${id}`);
      for (const key of ['valid', 'invalid']) {
        if (!isStrings(test[key]) || test[key].length === 0) problems.push(`${testFile}: ${key} must be a non-empty list of strings`);
      }
      for (const key of ['todoValid', 'todoInvalid']) {
        if (Object.hasOwn(test, key) && !isStrings(test[key])) problems.push(`${testFile}: ${key} must be a list of strings`);
      }
      for (const key of Object.keys(test)) {
        if (!TEST_KEYS.includes(key)) problems.push(`${testFile}: unknown key ${key}`);
      }
    }
  }
  for (const url of rule.metadata?.sources ?? []) {
    if (forbiddenSource(url)) problems.push(`${file}: source not allowed (CLEAN-ROOM.md): ${url}`);
  }
  return { rule, lang, qualorId, testFile, test, problems };
}
