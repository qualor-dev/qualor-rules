# ast-grep 0.51.3 spike: verbatim engine output

Recorded 2026-11-27 on Windows (`ast-grep.exe` 0.51.3, SHA-256 verified) for tasks 5, 7 and 10, which parse these formats. Linked from [LOG.md](LOG.md). Facts and timings are in the LOG entry "ast-grep timing spike (setup)".

Setup used: `cfg/sgconfig.yml` with `ruleDirs: [rules]` and `testConfigs: [{ testDir: tests }]`; rule `no-eval` (JavaScript, `severity: warning`, `pattern: eval($A)`, `metadata: { title: No eval, cwe: [CWE-95], origin: { project: PMD, nested: { a: 1, b: true } }, count: 3 }`); rule `no-console` (`severity: error`, no metadata); `src/a.js` holds `console.log(x);` on line 3 and `eval(x);` on line 5.

Stream notes: stdout carries only the JSON lines (one object per match); the "Error: 1 error(s) found in code." text goes to stderr. `range.start.line` is 0-based. The metadata object comes back with its keys re-ordered (`origin.nested` before `origin.project`), values unchanged, types kept (number, boolean, list, nested map). A rule without `metadata` has no `metadata` key in its object. `note` is `null` when the rule has none.

## scan (JSON stream, --include-metadata)

```text
$ ast-grep scan --config cfg/sgconfig.yml --json=stream --include-metadata -j 1 src/a.js   (rules no-eval: warning, with metadata; no-console: severity error, no metadata)
{"text":"console.log(x)","range":{"byteOffset":{"start":36,"end":50},"start":{"line":2,"column":4},"end":{"line":2,"column":18}},"file":"src/a.js","lines":"    console.log(x);","charCount":{"leading":4,"trailing":1},"language":"JavaScript","metaVariables":{"single":{"A":{"text":"x","range":{"byteOffset":{"start":48,"end":49},"start":{"line":2,"column":16},"end":{"line":2,"column":17}}}},"multi":{},"transformed":{}},"ruleId":"no-console","severity":"error","note":null,"message":"No console.","labels":[{"text":"console.log(x)","range":{"byteOffset":{"start":36,"end":50},"start":{"line":2,"column":4},"end":{"line":2,"column":18}},"style":"primary"}]}
{"text":"eval(x)","range":{"byteOffset":{"start":58,"end":65},"start":{"line":4,"column":2},"end":{"line":4,"column":9}},"file":"src/a.js","lines":"  eval(x);","charCount":{"leading":2,"trailing":1},"language":"JavaScript","metaVariables":{"single":{"A":{"text":"x","range":{"byteOffset":{"start":63,"end":64},"start":{"line":4,"column":7},"end":{"line":4,"column":8}}}},"multi":{},"transformed":{}},"ruleId":"no-eval","severity":"warning","note":"Use a parser.","message":"Do not call eval.","labels":[{"text":"eval(x)","range":{"byteOffset":{"start":58,"end":65},"start":{"line":4,"column":2},"end":{"line":4,"column":9}},"style":"primary"}],"metadata":{"origin":{"nested":{"a":1,"b":true},"project":"PMD"},"title":"No eval","cwe":["CWE-95"],"count":3}}
Error: 1 error(s) found in code.
Help: Scan succeeded and found error level diagnostics in the codebase.

[exit 1]
```

## test, passing (test file also has todoValid and todoInvalid lists)

```text
$ ast-grep test -c cfg/sgconfig.yml --skip-snapshot-tests --color never   (test file with todoValid/todoInvalid lists)
Running 1 tests

----------- Case Details -----------
PASS no-eval  ..

test result: ok. 1 passed; 0 failed;
[exit 0]
```

## everything else (failing test, CRLF, exit codes, test file under rules/)

```text
## test, failing cases
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe test -c cfg/sgconfig.yml --skip-snapshot-tests --color never
Running 1 tests

----------- Case Details -----------
[Noisy] Expect no-eval to report no issue, but some issues found in:

  eval(x)

[Missing] Expect rule no-eval to report issues, but none found in:

  foo(x)

FAIL no-eval  NM

Error: test failed. 0 passed; 1 failed;
Help: You can use ast-grep playground to debug your rules and test cases.
See also: https://ast-grep.github.io/playground.html

[exit 4]

## test, passing, no todo keys
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe test -c cfg/sgconfig.yml --skip-snapshot-tests --color never
Running 1 tests

----------- Case Details -----------
PASS no-eval  ..

test result: ok. 1 passed; 0 failed;
[exit 0]

0000000   i   d   :       n   o   -   e   v   a   l  \r  \n   v   a   l
0000020   i   d   :  \r  \n           -       "   f   o   o   (   x   )
0000040   "  \r  \n   i   n   v   a   l   i   d   :  \r  \n           -
## test, CRLF
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe test -c cfg/sgconfig.yml --skip-snapshot-tests --color never
Running 1 tests

----------- Case Details -----------
PASS no-eval  ..

test result: ok. 1 passed; 0 failed;
[exit 0]

## test, CRLF with block scalars
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe test -c cfg/sgconfig.yml --skip-snapshot-tests --color never
Running 1 tests

----------- Case Details -----------
PASS no-eval  ..

test result: ok. 1 passed; 0 failed;
[exit 0]

## scan exit codes
### ok
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe scan --config d/ok/cfg/sgconfig.yml --json=stream --include-metadata -j 1 d/ok/a.js
[exit 0]

### warn
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe scan --config d/warn/cfg/sgconfig.yml --json=stream --include-metadata -j 1 d/warn/a.js
{"text":"eval(1)","range":{"byteOffset":{"start":0,"end":7},"start":{"line":0,"column":0},"end":{"line":0,"column":7}},"file":"d/warn/a.js","lines":"eval(1);","charCount":{"leading":0,"trailing":1},"language":"JavaScript","metaVariables":{"single":{"A":{"text":"1","range":{"byteOffset":{"start":5,"end":6},"start":{"line":0,"column":5},"end":{"line":0,"column":6}}}},"multi":{},"transformed":{}},"ruleId":"r","severity":"warning","note":null,"message":"m","labels":[{"text":"eval(1)","range":{"byteOffset":{"start":0,"end":7},"start":{"line":0,"column":0},"end":{"line":0,"column":7}},"style":"primary"}]}
[exit 0]

### err
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe scan --config d/err/cfg/sgconfig.yml --json=stream --include-metadata -j 1 d/err/a.js
{"text":"eval(1)","range":{"byteOffset":{"start":0,"end":7},"start":{"line":0,"column":0},"end":{"line":0,"column":7}},"file":"d/err/a.js","lines":"eval(1);","charCount":{"leading":0,"trailing":1},"language":"JavaScript","metaVariables":{"single":{"A":{"text":"1","range":{"byteOffset":{"start":5,"end":6},"start":{"line":0,"column":5},"end":{"line":0,"column":6}}}},"multi":{},"transformed":{}},"ruleId":"r","severity":"error","note":null,"message":"m","labels":[{"text":"eval(1)","range":{"byteOffset":{"start":0,"end":7},"start":{"line":0,"column":0},"end":{"line":0,"column":7}},"style":"primary"}]}
Error: 1 error(s) found in code.
Help: Scan succeeded and found error level diagnostics in the codebase.

[exit 1]

### broken
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe scan --config d/broken/cfg/sgconfig.yml --json=stream --include-metadata -j 1 d/broken/a.js
Error: Cannot parse rule \\?\E:\Personal\qualor\worktrees\qualor-rules-quality-plumbing\.tmp\spike\d\broken\cfg\rules\rule.yml
Help: The file is not a valid ast-grep rule. Please refer to doc and fix the error.
See also: https://ast-grep.github.io/guide/rule-config.html

✖ Caused by
╰▻ Fail to parse yaml as RuleConfig
╰▻ error: line 5 column 1: unknown field `bogus`, expected one of pattern, kind, regex, nthChild, range, inside, has, precedes, follows, all, any, not, matches
 --> <input>:5:1
  |
3 | severity: warning
4 | message: m
5 | rule:
  | ^ unknown field `bogus`, expected one of pattern, kind, regex, nthChild, range, inside, has, precedes, follows, all, any, not, matches
6 |   pattern: eval($A)
7 |   bogus: 1
  |

[exit 8]

## (c) test yaml under rules/
$ ../ast-grep/0.51.3/win32-x64/ast-grep.exe scan --config c/cfg/sgconfig.yml --json=stream --include-metadata -j 1 src/a.js
Error: Cannot parse rule \\?\E:\Personal\qualor\worktrees\qualor-rules-quality-plumbing\.tmp\spike\c\cfg\rules\q\no-eval-test.yml
Help: The file is not a valid ast-grep rule. Please refer to doc and fix the error.
See also: https://ast-grep.github.io/guide/rule-config.html

✖ Caused by
╰▻ Fail to parse yaml as RuleConfig
╰▻ error: line 4 column 1: missing field `language`
 --> <input>:4:1
  |
2 | valid:
3 |   - "foo(x)"
4 | invalid:
  | ^ missing field `language`
5 |   - "eval(x)"
  |

[exit 8]
```
