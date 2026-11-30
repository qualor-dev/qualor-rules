# Clean-room process

Every rule here is our own work. This process is binding for people and for AI agents.

The sections below up to "Quality rules" are the process for the security rules (`rules/`), unchanged.

## Never open

- `semgrep-rules`, `opengrep-rules` and the semgrep.dev registry;
- CodeQL queries;
- SonarSource rule descriptions;
- SpotBugs and FindSecBugs (LGPL): their bug descriptions, detectors and tests;
- any other vendor's or project's rule set.

Not to compare, not to check coverage, not "just the list". If you saw one by accident, say so in
the pull request and do not write a rule for that topic yourself.

## Allowed sources

- CWE (cwe.mitre.org);
- OWASP: the Top 10, the Cheat Sheet Series, ASVS;
- the official documentation of frameworks, drivers and standard libraries (which APIs read
  untrusted input, which are dangerous sinks, which make data safe), for .NET learn.microsoft.com
  and the libraries' own docs;
- our own fixtures.

## Order of work

1. Write the test file first: vulnerable and safe code, taken from the framework's documentation,
   with `ruleid:` and `ok:` comments. Include the safe forms that apply: a parameterised call, a
   constant, the framework's sanitiser, an allow-list check.
2. Then write the rule until `opengrep scan --test` passes.
3. Put the URLs you used into `metadata.sources`. `npm run check` refuses URLs of the sets above.

## Quality rules

The code-quality rules (`quality/`, ast-grep) follow this section; the security rules keep the
process above unchanged.

- **May be read and ported, with attribution:** rule documentation, rule implementations and test
  cases of projects under MIT, Apache-2.0, BSD-2-Clause or BSD-3-Clause, or PMD's BSD-style
  licence. Starting list: PMD, Error Prone, staticcheck, revive, Roslynator, Meziantou.Analyzer,
  StyleCop.Analyzers, the .NET SDK analyzers (dotnet/roslyn-analyzers and the learn.microsoft.com
  code-analysis rule pages, MIT), Ruff, ESLint, typescript-eslint, eslint-plugin-unicorn, Biome, oxlint, go vet (the analyzers of
  golang/tools, BSD-3-Clause). A
  project not on the list needs its licence checked and added in the same pull request (here and
  in `ORIGIN_PROJECTS`, `tools/rules.mjs`).
- **Still never opened:** SonarSource rule texts and code under any licence (including LGPL-era
  versions and eslint-plugin-sonarjs), `semgrep-rules`, `opengrep-rules` and the semgrep.dev
  registry, CodeQL queries, any project under GPL, LGPL or AGPL (pylint, golangci-lint,
  Checkstyle, SpotBugs, FindSecBugs, Trail of Bits' rules), and any rule set not on the list above
  (proprietary vendors included).
- **Attribution:** the rule's `metadata.origin` (`project`, `licence` as an SPDX id, `url` of the
  project's rule or test it came from), and the project's copyright line and licence text in
  `NOTICE`, once per project, under `== <project> (<licence>) ==`. `npm run check` fails when a
  rule's `origin` names a project that `NOTICE` lacks, or a licence outside the list above.
- The check that refuses forbidden URLs in `sources` stays and also covers `origin`.

## Residual risk

The rules may be written by AI agents whose training data may include public rule sets. This
process and the source records reduce that risk; only a third party could compare the rules with
those sets, since we may not open them.
