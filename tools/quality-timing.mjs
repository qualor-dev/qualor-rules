// Timing of ast-grep against the editor budget (spec 7.6): all quality rules of a language on a
// 1 000-line file in at most BUDGET_P95_MS at the 95th percentile, and no rule alone above
// RULE_BUDGET_MS per 1 000 lines.
//
//   npm run time:quality -- --synthetic [--count 100] [--lines 1000] [--runs 30] [--langs a,b]
//   npm run time:quality -- <rule.yml|dir>... [--file path]
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { astGrep, checkAstGrep, writeConfig } from './astgrep.mjs';
import { QUALITY_LANGUAGE_GLOBS } from './rules.mjs';

/** The spike's languages, and tsx: the grammar of every JS/TS quality rule (quality/js). */
export const SPIKE_LANGUAGES = ['csharp', 'java', 'python', 'go', 'javascript', 'typescript', 'tsx'];
export const EXTENSIONS = { csharp: '.cs', java: '.java', python: '.py', go: '.go', javascript: '.js', typescript: '.ts', tsx: '.tsx' };
export const BUDGET_P95_MS = 300;
export const RULE_BUDGET_MS = 10;

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SHAPES = ['call', 'comparison', 'if-has', 'call-inside-method', 'identifier-regex'];
const METHOD_KIND = { csharp: 'method_declaration', java: 'method_declaration', python: 'function_definition', go: 'function_declaration', javascript: 'function_declaration', typescript: 'function_declaration', tsx: 'function_declaration' };
const IF_KIND = 'if_statement';
/** A bare `$A == x` is not a statement, so its pattern needs a context and a selector. */
const COMPARISON = {
  csharp: ['bool b = $A == lit_K;', 'binary_expression'],
  java: ['boolean b = $A == lit_K;', 'binary_expression'],
  python: ['b = $A == lit_K', 'comparison_operator'],
  go: ['_ = $A == lit_K', 'binary_expression'],
  javascript: ['const b = $A == lit_K;', 'binary_expression'],
  typescript: ['const b = $A == lit_K;', 'binary_expression'],
  tsx: ['const b = $A == lit_K;', 'binary_expression'],
};

/** `count` rules cycling the five shapes, each with its own identifiers (`name_k`, `lit_k`). */
export function syntheticRules(language, count) {
  const out = [];
  for (let k = 0; k < count; k++) {
    const id = `synthetic-${k}`;
    const head = `id: ${id}\nlanguage: ${language}\nseverity: hint\nmessage: synthetic rule ${k}\nrule:\n`;
    const shape = k % 5;
    let body;
    if (shape === 0) {
      // Go does not parse a selector call at the top of a file: it needs a function around it.
      body = language === 'go'
        ? `  pattern:\n    context: 'func _() { $X.name_${k}($$$) }'\n    selector: call_expression\n`
        : `  pattern: $X.name_${k}($$$)\n`;
    }
    else if (shape === 1) {
      const [context, selector] = COMPARISON[language];
      body = `  pattern:\n    context: ${context.replace('K', k)}\n    selector: ${selector}\n`;
    }
    else if (shape === 2) body = `  kind: ${IF_KIND}\n  has:\n    pattern: name_${k}\n    stopBy: end\n`;
    else if (shape === 3) body = `  pattern: name_${k}($$$)\n  inside:\n    kind: ${METHOD_KIND[language]}\n    stopBy: end\n`;
    else body = `  kind: identifier\n  regex: ^name_${k}$\n`;
    out.push([`${id}.yml`, head + body]);
  }
  return out;
}

/** The identifiers `syntheticFile` uses: a fifth of 0..99, the same share of each shape. */
const USED = Array.from({ length: 20 }, (_, j) => 25 * Math.floor(j / 5) + (j % 5));

const STATEMENTS = {
  csharp: (s, k) => [`o.name_${k}(1);`, `bool b${k} = o == lit_${k};`, `if (name_${k} > 1) { o.ToString(); }`, `name_${k}(o);`, `var name_${k} = 1;`][s],
  java: (s, k) => [`o.name_${k}(1);`, `boolean b${k} = o == lit_${k};`, `if (name_${k} > 1) { o.hashCode(); }`, `name_${k}(o);`, `int name_${k} = 1;`][s],
  python: (s, k) => [`o.name_${k}(1)`, `b${k} = o == lit_${k}`, `if name_${k} > 1: pass`, `name_${k}(o)`, `name_${k} = 1`][s],
  go: (s, k) => [`o.name_${k}(1)`, `_ = o == lit_${k}`, `if name_${k} > 1 { o.Z() }`, `name_${k}(o)`, `name_${k} := 1`][s],
  javascript: (s, k) => [`o.name_${k}(1);`, `const b${k} = o == lit_${k};`, `if (name_${k} > 1) { o.z(); }`, `name_${k}(o);`, `const name_${k} = 1;`][s],
  typescript: (s, k) => [`o.name_${k}(1);`, `const b${k} = o == lit_${k};`, `if (name_${k} > 1) { o.z(); }`, `name_${k}(o);`, `const name_${k} = 1;`][s],
  tsx: (s, k) => [`o.name_${k}(1);`, `const b${k} = o == lit_${k};`, `if (name_${k} > 1) { o.z(); }`, `name_${k}(o);`, `const name_${k} = 1;`][s],
};

const LAYOUT = {
  csharp: { pre: ['class Demo {'], post: ['}'], open: (i) => [`    void M${i}(object o) {`], close: ['    }'], indent: '        ', comment: '    //', ret: 'return;' },
  java: { pre: ['class Demo {'], post: ['}'], open: (i) => [`    void m${i}(Object o) {`], close: ['    }'], indent: '        ', comment: '    //', ret: 'return;' },
  python: { pre: [], post: [], open: (i) => [`def m${i}(o):`], close: [], indent: '    ', comment: '#', ret: 'return o' },
  go: { pre: ['package demo', ''], post: [], open: (i) => [`func m${i}(o T) {`], close: ['}'], indent: '\t', comment: '//', ret: 'return' },
  javascript: { pre: [], post: [], open: (i) => [`function m${i}(o) {`], close: ['}'], indent: '  ', comment: '//', ret: 'return o;' },
  typescript: { pre: [], post: [], open: (i) => [`function m${i}(o: any) {`], close: ['}'], indent: '  ', comment: '//', ret: 'return o;' },
  tsx: { pre: [], post: [], open: (i) => [`function m${i}(o: any) {`], close: ['}'], indent: '  ', comment: '//', ret: 'return o;' },
};

/** A source file of exactly `lines` lines (final newline included in the count) for `language`. */
export function syntheticFile(language, lines) {
  const L = LAYOUT[language];
  const stmt = STATEMENTS[language];
  const unit = (i) => {
    const j = USED[i % USED.length];
    const k = j;
    const s = k % 5;
    return [
      ...L.open(i),
      `${L.indent}${stmt(s, k)}`,
      `${L.indent}${L.ret}`,
      ...L.close,
      '',
    ];
  };
  const out = [...L.pre];
  const tail = L.post.length;
  for (let i = 0; ; i++) {
    const u = unit(i);
    if (out.length + u.length + tail > lines) break;
    out.push(...u);
  }
  while (out.length + tail < lines) out.push(`${L.comment} filler`);
  out.push(...L.post);
  return `${out.join('\n')}\n`;
}

/** The p-th percentile of `values` by nearest rank. */
export function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(1, Math.ceil((p / 100) * sorted.length)) - 1];
}

const lineCount = (text) => text.split('\n').length - 1;

/** Wall time in ms of `runs` whole scans of `file` (after `warmup` unmeasured ones). */
export function timeScan({ bin, config, file, runs = 30, warmup = 3 }) {
  const args = ['scan', '--config', config, '--json=stream', '--include-metadata', '-j', '1', file];
  const times = [];
  for (let i = 0; i < warmup + runs; i++) {
    const t0 = process.hrtime.bigint();
    const r = spawnSync(bin, args, { cwd: path.dirname(config), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
    const ms = Number(process.hrtime.bigint() - t0) / 1e6;
    if (r.error || (r.status !== 0 && r.status !== 1)) throw new Error(`ast-grep scan exited ${r.status}: ${r.error?.message ?? r.stderr}`);
    if (i >= warmup) times.push(ms);
  }
  return { p50: percentile(times, 50), p95: percentile(times, 95), max: Math.max(...times), runs: times };
}

const NEVER = (language) => `id: never\nlanguage: ${language}\nseverity: hint\nmessage: never\nrule:\n  pattern: neverMatches_zz($$$)\n`;

/**
 * `rules` of `language` in a temporary config. A quality language's rules get its languageGlobs, as in
 * Qualor (tsx: a `--file` of any JavaScript or TypeScript extension is parsed with tsx).
 */
export function stageTiming(rules, language) {
  const dir = mkdtempSync(path.join(tmpdir(), 'qr-timing-'));
  const globs = QUALITY_LANGUAGE_GLOBS[language];
  return { dir, config: writeConfig(dir, { rules, ...(globs !== undefined && { languageGlobs: { [language]: globs } }) }) };
}

/** Median cost in ms of one rule per 1 000 lines: `copies` renamed copies against one trivial rule. */
export function perRuleCost({ bin, ruleText, language, file, copies = 20, runs = 20 }) {
  const lines = lineCount(readFileSync(file, 'utf8'));
  const base = stageTiming([['never.yml', NEVER(language)]], language);
  const many = stageTiming(Array.from({ length: copies }, (_, c) => [`c${c}.yml`, ruleText.replace(/^id:.*$/m, `id: copy-${c}`)]), language);
  try {
    const b = timeScan({ bin, config: base.config, file, runs }).p50;
    const m = timeScan({ bin, config: many.config, file, runs }).p50;
    return ((m - b) / copies) * (1000 / lines);
  } finally {
    rmSync(base.dir, { recursive: true, force: true });
    rmSync(many.dir, { recursive: true, force: true });
  }
}

const fmt = (n) => n.toFixed(1);

function synthetic({ bin, count, lines, runs, langs }) {
  console.log('| language | rules | lines | p50 ms | p95 ms | max ms | per rule ms |');
  console.log('|---|---|---|---|---|---|---|');
  const shapeRows = [];
  for (const language of langs) {
    const work = mkdtempSync(path.join(tmpdir(), 'qr-timing-file-'));
    try {
      const file = path.join(work, `sample${EXTENSIONS[language]}`);
      writeFileSync(file, syntheticFile(language, lines));
      const all = stageTiming(syntheticRules(language, count), language);
      const none = stageTiming([['never.yml', NEVER(language)]], language);
      try {
        const t = timeScan({ bin, config: all.config, file, runs });
        const base = timeScan({ bin, config: none.config, file, runs }).p50;
        const per = ((t.p50 - base) / count) * (1000 / lines);
        console.log(`| ${language} | ${count} | ${lines} | ${fmt(t.p50)} | ${fmt(t.p95)} | ${fmt(t.max)} | ${per.toFixed(3)} (baseline ${fmt(base)}) |`);
      } finally {
        rmSync(all.dir, { recursive: true, force: true });
        rmSync(none.dir, { recursive: true, force: true });
      }
      const five = syntheticRules(language, 5);
      for (let s = 0; s < 5; s++) {
        const c = perRuleCost({ bin, ruleText: five[s][1], language, file, runs: Math.min(runs, 20) });
        shapeRows.push(`| ${language} | ${SHAPES[s]} | ${c.toFixed(3)} |`);
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }
  console.log('\n| language | shape | ms per rule per 1000 lines |');
  console.log('|---|---|---|');
  for (const r of shapeRows) console.log(r);
  console.log(`\nbudget: p95 <= ${BUDGET_P95_MS} ms; per rule <= ${RULE_BUDGET_MS} ms per 1000 lines`);
}

function ruleFiles(p) {
  if (!statSync(p).isDirectory()) return [p];
  return readdirSync(p, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(p, e.name);
    if (e.isDirectory()) return ruleFiles(full);
    return /\.ya?ml$/.test(e.name) && !/\.test\.ya?ml$/.test(e.name) ? [full] : [];
  });
}

function main(argv) {
  const opt = (flag, dflt) => {
    const i = argv.indexOf(flag);
    return i < 0 ? dflt : argv[i + 1];
  };
  const { version, bin } = astGrep(root);
  checkAstGrep(bin, version);
  const runs = Number(opt('--runs', 30));
  if (argv.includes('--synthetic')) {
    const langs = opt('--langs', SPIKE_LANGUAGES.join(',')).split(',');
    synthetic({ bin, count: Number(opt('--count', 100)), lines: Number(opt('--lines', 1000)), runs, langs });
    return;
  }
  const valueFlags = new Set(['--file', '--runs']);
  const targets = argv.filter((a, i) => !a.startsWith('--') && !valueFlags.has(argv[i - 1]));
  if (targets.length === 0) throw new Error('usage: --synthetic [...] | <rule.yml|dir>... [--file path]');
  const given = opt('--file', undefined);
  console.log('| rule | ms per 1000 lines | verdict |');
  console.log('|---|---|---|');
  for (const file of targets.flatMap(ruleFiles)) {
    const text = readFileSync(file, 'utf8');
    const { language } = parse(text);
    let sample = given;
    let work;
    if (sample === undefined) {
      work = mkdtempSync(path.join(tmpdir(), 'qr-timing-file-'));
      mkdirSync(work, { recursive: true });
      sample = path.join(work, `sample${EXTENSIONS[language] ?? '.txt'}`);
      writeFileSync(sample, syntheticFile(language, 1000));
    }
    try {
      const c = perRuleCost({ bin, ruleText: text, language, file: path.resolve(sample), runs: Math.min(runs, 20) });
      console.log(`| ${path.relative(root, path.resolve(file))} | ${c.toFixed(3)} | ${c > RULE_BUDGET_MS ? 'over budget' : 'ok'} |`);
    } finally {
      if (work !== undefined) rmSync(work, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    console.error(`quality-timing: ${err.message}`);
    process.exit(1);
  }
}
