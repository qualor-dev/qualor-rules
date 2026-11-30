# Per-rule procedure: code-quality rules

For one row of the `## Quality rules` table of `BACKLOG.md` (ast-grep, `quality/`), in your working
tree. Run every command from the tree's root. Security rows follow `rule-procedure.md`. There is
one shape, `quality`.

## 0. Read

- The row (id, category, quality, source, notes) and `COVERAGE.md` "Code-quality rules".
- `CLEAN-ROOM.md` "Quality rules".

## 1. Sources

- The language's own documentation: the defect and its correct form.
- If `source` names a project: its rule page, implementation and tests (allowed projects only).
  URLs go into `sources`, the project into `metadata.origin`, and its `NOTICE` block is added when
  this is the first rule from it. Never copy code from a reference project.

## 2. Test first

`quality/<lang>/<category>/<name>.test.yml` (the `ast-grep test` format):

- at least 5 `invalid` and 5 `valid` snippets; the `valid` ones are near misses;
- each snippet is a whole compilable unit (a class, a function);
- a limit goes into `todoInvalid` / `todoValid` and into a "Known limits" comment in the rule.

**RED:** write the rule with a never-matching pattern; `npm run test:quality` must fail every
`invalid` case.

## 3. The rule

`quality/<lang>/<category>/<name>.yml`:

- `id: <lang>.<name>`, `language`, `severity` by `QUALITY_SEVERITY` (`tools/rules.mjs`; COVERAGE.md
  table), `message`, `rule`, `metadata`;
- `rule`: prefer `kind` plus a `pattern`; `stopBy: end` only where needed;
- no `files` or `ignores`.

Pitfalls (from Task 1's timing spike):

| shape | fix |
|---|---|
| a bare comparison `$A == x` is not a statement (C# refuses it: "Rule must specify a set of AST kinds") | `context:` plus `selector:` (`binary_expression`; Python `comparison_operator`) |
| a Go call pattern `$X.name($$$)` never matches alone | `context: 'func _() { ... }'`, `selector: call_expression` |

The spike found no costly shape, so there is no list of costly shapes: calls, comparisons, `has`,
`inside` and identifier regexes each cost under 0.5 ms per rule per 1 000 lines.

### JS/TS

- `language: tsx`, always (`npm run check` refuses another): one rule per defect for every
  `.js .mjs .cjs .jsx .ts .mts .cts .tsx` file, which Qualor and the tools parse with tsx
  (`languageGlobs`). ast-grep refuses one rule id twice, so a defect cannot be three rules.
- Snippets may be JavaScript, JSX or TypeScript: write each kind the defect occurs in. They are
  parsed as tsx, so a generic arrow is written `<T,>(x: T) => x` and a type assertion `x as T`.
- Known limit, for every js page's "Known limits": inside a `.ts` generic arrow `<T>(…) =>`, or
  from an angle-bracket assertion `<T>value` to the end of its block, a rule may miss a match
  (tsx reads JSX there).
- Test code (`TEST_GLOBS`, Qualor's default `tests.include`, left out of the probe as a Qualor scan
  leaves it out): for JS/TS `*.test.*`, `*.spec.*`, `__tests__/`, `src/test/`, `src/androidTest/`,
  `src/*Test/`, `*Tests/`. On qualor-cc the probe takes qualor-cc's own `tests.include` instead (its
  `test/` and `ui/e2e/` too), and in every project it skips dot paths and reads upper-case
  extensions, as Qualor does.
- Page examples: a ```js, ```jsx, ```ts or ```tsx block; the probe takes the REFERENCE.md js
  projects and qualor-cc's `.ts` code.

## 4. Mutations

| mutation | expected |
|---|---|
| break the main pattern | `invalid` cases missing |
| drop one alternative | its case missing |
| widen a constraint | a `valid` case noisy |

Restore after each. A reviewer, who does not edit `quality/`, mutates a copy under `.tmp/review/<name>/`
and runs `npm run scan -- .tmp/review/<name>/mutant.yml -- <files>`.

## 5. Time

`npm run time:quality -- quality/<lang>/<category>/<name>.yml`: at most 10 ms per 1 000 lines;
also on a large real file of a reference clone (`--file <path>`). Above that the rule is reworked.

## 6. Probe and review

`npm run probe -- quality/<lang>/<category>/<name>.yml`; review per REFERENCE.md "Code-quality
rules" (the false-finding and density bars, and what qualor-cc true positives mean, are stated there).

## 7. Metadata and overlap

`title`, `quality`, `kind: issue`, `severity`, `confidence`, `frameworks` (`[stdlib]` for the
language and its standard library), `cwe` only when one CWE names the defect exactly, `sources`,
`origin` (`project`, `licence`, `url`), `since`.

Overlap: record in the row's notes (`Overlap:`, COVERAGE.md "Candidate rows") the equivalence pair
with the engines the scanner runs, or "none known". Do not check it against a forbidden source.

## 8. Page

`npm run docs` writes `docs/rules/<lang>/<name>.md`; replace its TODO sections (the five
hand-written sections between `begin`/`end` markers) as in `rule-procedure.md` step 7. The compliant
example gets no finding from any rule.

## 9. Commit

```sh
npm run test:quality
npm run check
git add quality/<lang>/<category>/<name>.yml quality/<lang>/<category>/<name>.test.yml docs/rules/<lang>/<name>.md docs/rules/README.md
git commit -s -m "feat(<lang>): <name> quality rule" -m "Backlog: <id>" -m "<docs used, limits, probe counts>"
```

Add `NOTICE` when this is the project's first rule. End the body with a plain sentence, not
`Key: value` lines.

## Report

One block per row, in this shape and nothing else:

```text
### <id>: DONE | BLOCKED
- shape: quality
- commit: <sha> <subject>
- test: <n> invalid, <n> valid, <n> todo
- red: every invalid case failed with the never-matching pattern
- mutations: <1> -> missing [<cases>]; <2> -> missing [<cases>]; <3> -> noisy [<cases>]
- perf: <ms> per 1 000 lines
- probe: <project> <n> (<tp> TP, <fp> FP: <reason>; "<k> of <n> reviewed" if sampled); ... (density <d> per 1 000 lines); qualor-cc <n>
- origin: <project or docs>
- overlap: <engine and rule id, or none known>
- limits: <one line per todo case>
- docs: <n> URLs in metadata.sources
- proposals: <or none>
- question: <BLOCKED only: one line ending in ?>
```
