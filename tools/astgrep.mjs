// Running ast-grep: which binary, a staged sgconfig.yml tree, and the JSON stream of a scan.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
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
 * dir/sgconfig.yml that names them; returns the sgconfig path.
 */
export function writeConfig(dir, { rules, tests = [] }) {
  const put = (sub, [rel, text]) => {
    const file = path.join(dir, sub, rel);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  };
  mkdirSync(dir, { recursive: true });
  for (const r of rules) put('rules', r);
  for (const t of tests) put('tests', t);
  const sg = path.join(dir, 'sgconfig.yml');
  writeFileSync(sg, `ruleDirs:\n  - rules\n${tests.length > 0 ? 'testConfigs:\n  - testDir: tests\n' : ''}`);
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
