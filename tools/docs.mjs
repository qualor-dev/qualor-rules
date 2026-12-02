// `npm run docs`: the public rule pages, docs/rules/<lang>/<name>.md, and their index,
// docs/rules/README.md. Qualor links each finding to its page on GitHub, so the paths are fixed.
//
// A page has two kinds of text. Generated from the rule's YAML: the title, the header line (key,
// quality, kind, severity, CWE and OWASP links), the hotspot note, the frameworks, the references and the
// link to the test file. Hand-written: the sections between `<!-- begin: <section> -->` and
// `<!-- end: <section> -->` (what it finds, why it matters, example, how to fix, known limits),
// which `npm run docs` keeps from the existing page. A new rule gets a page with TODO lines in
// those sections.
//
//   node tools/docs.mjs           write every page and the index
//   node tools/docs.mjs --check   (part of `npm run check`) exit 1 when a rule has no page, a page
//                                 has no rule, a section is not written, or a page is out of date
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { LANGS, qualityFiles, readQualityRule, readRule, ruleFiles } from './rules.mjs';

export const DOCS = 'docs/rules';
export const REPOSITORY = 'https://github.com/qualor-dev/qualor-rules';

/** The hand-written sections of a page, in page order, and where each one goes. */
export const SECTIONS = Object.freeze([
  { id: 'what-it-finds', heading: 'What it finds' },
  { id: 'why-it-matters', heading: 'Why it matters' },
  { id: 'example', heading: 'Example' },
  { id: 'how-to-fix', heading: 'How to fix' },
  { id: 'known-limits', heading: 'Known limits' },
]);
export const TODO = 'TODO: write this section (see .claude/skills/write-rules/rule-procedure.md, step 7).';

export const LANG_NAMES = Object.freeze({ js: 'JavaScript and TypeScript', python: 'Python', java: 'Java', go: 'Go', csharp: 'C#' });

/**
 * Fence languages of the examples and the file extension of the example file: OpenGrep reads a security
 * rule's example by it; ast-grep reads every JS/TS extension of a quality rule's example with tsx.
 */
export const FENCES = Object.freeze({
  js: { javascript: '.js', js: '.js', jsx: '.jsx', typescript: '.ts', ts: '.ts', tsx: '.tsx' },
  python: { python: '.py' },
  java: { java: '.java' },
  go: { go: '.go' },
  csharp: { csharp: '.cs' },
});

/** OWASP Top 10 categories that rules name (metadata.owasp), with their pages. */
export const OWASP = Object.freeze({
  'A01:2021': ['Broken Access Control', 'https://top10.owasp.org/2021/A01_2021-Broken_Access_Control/'],
  'A02:2021': ['Cryptographic Failures', 'https://top10.owasp.org/2021/A02_2021-Cryptographic_Failures/'],
  'A03:2021': ['Injection', 'https://top10.owasp.org/2021/A03_2021-Injection/'],
  'A04:2021': ['Insecure Design', 'https://top10.owasp.org/2021/A04_2021-Insecure_Design/'],
  'A05:2021': ['Security Misconfiguration', 'https://top10.owasp.org/2021/A05_2021-Security_Misconfiguration/'],
  'A06:2021': ['Vulnerable and Outdated Components', 'https://top10.owasp.org/2021/A06_2021-Vulnerable_and_Outdated_Components/'],
  'A07:2021': ['Identification and Authentication Failures', 'https://top10.owasp.org/2021/A07_2021-Identification_and_Authentication_Failures/'],
  'A08:2021': ['Software and Data Integrity Failures', 'https://top10.owasp.org/2021/A08_2021-Software_and_Data_Integrity_Failures/'],
  'A09:2021': ['Security Logging and Monitoring Failures', 'https://top10.owasp.org/2021/A09_2021-Security_Logging_and_Monitoring_Failures/'],
  'A10:2021': ['Server-Side Request Forgery', 'https://top10.owasp.org/2021/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/'],
  'A01:2025': ['Broken Access Control', 'https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/'],
  'A02:2025': ['Security Misconfiguration', 'https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/'],
  'A03:2025': ['Software Supply Chain Failures', 'https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/'],
  'A04:2025': ['Cryptographic Failures', 'https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/'],
  'A05:2025': ['Injection', 'https://top10.owasp.org/2025/A05_2025-Injection/'],
  'A06:2025': ['Insecure Design', 'https://top10.owasp.org/2025/A06_2025-Insecure_Design/'],
  'A07:2025': ['Authentication Failures', 'https://top10.owasp.org/2025/A07_2025-Authentication_Failures/'],
  'A08:2025': ['Software or Data Integrity Failures', 'https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/'],
  'A09:2025': ['Security Logging and Alerting Failures', 'https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/'],
  'A10:2025': ['Mishandling of Exceptional Conditions', 'https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/'],
});

/**
 * Readable names of metadata.frameworks entries. A name not listed here (a package path such as
 * `net/http` or `java.util.zip`) is shown as code.
 */
export const FRAMEWORKS = Object.freeze({
  'adm-zip': 'adm-zip',
  'ado-net': 'ADO.NET',
  aiohttp: 'aiohttp',
  aspnetcore: 'ASP.NET Core',
  'aspnetcore-antiforgery': 'ASP.NET Core Antiforgery',
  'aspnetcore-mvc': 'ASP.NET Core MVC and Web API',
  authlib: 'Authlib',
  axios: 'axios',
  binaryformatter: 'BinaryFormatter and other .NET formatters',
  bleach: 'bleach',
  bluemonday: 'bluemonday',
  'bouncy-castle': 'Bouncy Castle',
  browser: 'Browser DOM APIs',
  chi: 'chi',
  'classic-aspnet': 'Classic ASP.NET (System.Web, MVC 5, Web API 2)',
  'commons-codec': 'Apache Commons Codec',
  'commons-compress': 'Apache Commons Compress',
  'commons-io': 'Apache Commons IO',
  'commons-lang': 'Apache Commons Lang',
  console: 'console',
  cors: 'cors (Express middleware)',
  cryo: 'cryo',
  cryptography: 'cryptography (Python)',
  dapper: 'Dapper',
  dbapi: 'Python DB-API (PEP 249) drivers',
  defusedxml: 'defusedxml',
  dill: 'dill',
  django: 'Django',
  'django-cors-headers': 'django-cors-headers',
  'django-hosts': 'django-hosts',
  dom4j: 'dom4j',
  dompurify: 'DOMPurify',
  'dynamic-linq': 'System.Linq.Dynamic.Core',
  echo: 'Echo',
  ef6: 'Entity Framework 6',
  'ef-core': 'Entity Framework Core',
  ejs: 'EJS',
  'escape-html': 'escape-html',
  'escape-string-regexp': 'escape-string-regexp',
  express: 'Express',
  fastapi: 'FastAPI',
  fastify: 'Fastify',
  'fastify-cors': '@fastify/cors',
  fetch: 'fetch()',
  fiber: 'Fiber (Go)',
  flask: 'Flask',
  'flask-cors': 'Flask-CORS',
  'flask-wtf': 'Flask-WTF',
  fontoxpath: 'fontoxpath',
  freemarker: 'Apache FreeMarker',
  gin: 'Gin',
  'gin-contrib-cors': 'gin-contrib/cors',
  'gin-sessions': 'gin-contrib/sessions',
  'go-ldap': 'go-ldap',
  'golang-jwt': 'golang-jwt/jwt',
  'gorilla/mux': 'gorilla/mux',
  'gorilla-sessions': 'gorilla/sessions',
  gorm: 'GORM',
  got: 'Got',
  groovy: 'Apache Groovy',
  guava: 'Guava',
  handlebars: 'Handlebars',
  hashlib: 'hashlib',
  httpclient: 'HttpClient (System.Net.Http)',
  httpx: 'HTTPX',
  identitymodel: 'Microsoft.IdentityModel (JWT)',
  ilogger: 'Microsoft.Extensions.Logging (ILogger)',
  jackson: 'Jackson (jackson-databind)',
  'jakarta-el': 'Jakarta Expression Language',
  'java-jwt': 'Auth0 java-jwt',
  'java-net': 'java.net (URL, URLConnection)',
  'java-net-http': 'java.net.http (HttpClient)',
  'java-serialization': 'Java serialization (ObjectInputStream)',
  'java-util-logging': 'java.util.logging',
  'javax-script': 'javax.script (ScriptEngine)',
  'jax-rs': 'Jakarta REST (JAX-RS)',
  javascriptserializer: 'JavaScriptSerializer (System.Web.Script.Serialization)',
  jaxp: 'JAXP (javax.xml parsers and transformers)',
  jdbc: 'JDBC',
  'jdk-zipfs': 'JDK Zip FileSystem (jdk.zipfs)',
  jdom: 'JDOM',
  jexl: 'Apache Commons JEXL',
  jinja2: 'Jinja',
  jjwt: 'JJWT (io.jsonwebtoken)',
  jndi: 'JNDI (javax.naming.directory)',
  jose: 'jose',
  joserfc: 'joserfc',
  jpa: 'Jakarta Persistence (JPA)',
  'js-yaml': 'js-yaml',
  'js-yaml-js-types': 'js-yaml-js-types',
  'json-net': 'Json.NET (Newtonsoft.Json)',
  jsonpickle: 'jsonpickle',
  jsonwebtoken: 'jsonwebtoken',
  jszip: 'JSZip',
  jwx: 'lestrrat-go/jwx',
  knex: 'Knex.js',
  koa: 'Koa',
  'koa-cors': '@koa/cors',
  ldap3: 'ldap3',
  ldapjs: 'ldapjs',
  ldapts: 'ldapts',
  libxmljs: 'libxmljs',
  libxmljs2: 'libxmljs2',
  lodash: 'Lodash',
  log4j: 'Apache Log4j 2',
  logging: 'Python logging',
  logrus: 'logrus',
  lxml: 'lxml',
  mako: 'Mako',
  markupsafe: 'MarkupSafe',
  'microsoft-data-sqlite': 'Microsoft.Data.Sqlite',
  'minimal-apis': 'ASP.NET Core Minimal APIs',
  mongodb: 'MongoDB Node.js driver',
  'mongodb-csharp': 'MongoDB C#/.NET driver',
  'mongodb-go': 'MongoDB Go driver',
  'mongodb-java': 'MongoDB Java driver',
  mongoengine: 'MongoEngine',
  mongoose: 'Mongoose',
  mvel: 'MVEL',
  mysql2: 'mysql2',
  mysqlconnector: 'MySqlConnector',
  nestjs: 'NestJS',
  nextjs: 'Next.js',
  nh3: 'nh3',
  'nimbus-jose-jwt': 'Nimbus JOSE + JWT',
  'node-child-process': 'Node.js child_process',
  'node-crypto': 'Node.js crypto',
  'node-fs': 'Node.js fs',
  'node-http': 'Node.js http',
  'node-http2': 'Node.js http2',
  'node-https': 'Node.js https',
  'node-serialize': 'node-serialize',
  'node-tls': 'Node.js tls',
  'node-vm': 'Node.js vm',
  npgsql: 'Npgsql',
  nunjucks: 'Nunjucks',
  ognl: 'OGNL',
  pg: 'node-postgres (pg)',
  pino: 'Pino',
  prisma: 'Prisma',
  psycopg: 'psycopg',
  pug: 'Pug',
  pycryptodome: 'PyCryptodome',
  pyjwt: 'PyJWT',
  pymongo: 'PyMongo',
  'python-jose': 'python-jose',
  'python-ldap': 'python-ldap',
  pyyaml: 'PyYAML',
  r2dbc: 'Spring R2DBC',
  razor: 'Razor views (.cshtml)',
  'razor-pages': 'ASP.NET Core Razor Pages',
  razorlight: 'RazorLight',
  react: 'React',
  regex: 'regex (Python)',
  requests: 'Requests',
  'roslyn-scripting': 'Roslyn C# Scripting',
  'rs-cors': 'rs/cors',
  'sanitize-html': 'sanitize-html',
  scriban: 'Scriban',
  secrets: 'Python secrets',
  sequelize: 'Sequelize',
  servicepointmanager: 'ServicePointManager',
  servlet: 'Jakarta Servlet',
  slf4j: 'SLF4J',
  slog: 'log/slog',
  snakeyaml: 'SnakeYAML',
  'spring-data-mongodb': 'Spring Data MongoDB',
  'spring-expression': 'Spring Expression Language (SpEL)',
  'spring-jdbc': 'Spring JDBC (JdbcTemplate)',
  'spring-ldap': 'Spring LDAP',
  'spring-mvc': 'Spring MVC',
  'spring-security': 'Spring Security',
  'spring-web-client': 'Spring RestTemplate, RestClient and WebClient',
  'spring-webflux': 'Spring WebFlux',
  sqlalchemy: 'SQLAlchemy',
  sslstream: 'SslStream',
  starlette: 'Starlette',
  stdlib: 'The language and its standard library',
  'system-diagnostics-process': 'System.Diagnostics.Process',
  'system-directoryservices': 'System.DirectoryServices',
  'system-io': 'System.IO',
  'system-io-compression': 'System.IO.Compression',
  'system-security-cryptography': 'System.Security.Cryptography',
  'system-text-regularexpressions': 'System.Text.RegularExpressions',
  'system-web': 'System.Web (Classic ASP.NET)',
  'system-xml': 'System.Xml',
  tar: 'node-tar',
  thymeleaf: 'Thymeleaf',
  typeorm: 'TypeORM',
  undici: 'undici',
  unzipper: 'unzipper',
  urllib3: 'urllib3',
  velocity: 'Apache Velocity',
  'web-crypto': 'Web Crypto API (SubtleCrypto)',
  werkzeug: 'Werkzeug',
  winston: 'Winston',
  wtforms: 'WTForms',
  'xml-decoder': 'java.beans.XMLDecoder',
  xpath: 'xpath (npm)',
  yauzl: 'yauzl',
  zap: 'Uber Zap',
});

const KINDS = { issue: 'Issue', hotspot: 'Hotspot' };

/** Readable names of metadata.quality. */
export const QUALITIES = Object.freeze({ security: 'Security', reliability: 'Reliability', maintainability: 'Maintainability' });
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const cweUrl = (cwe) => `https://cwe.mitre.org/data/definitions/${cwe.replace(/^CWE-/, '')}.html`;
const pagePath = (lang, name) => `${DOCS}/${lang}/${name}.md`;

/** Every rule with what its page needs, sorted by language (LANGS order) and name. */
export function docRules(root) {
  const out = [];
  for (const file of ruleFiles(root)) {
    const r = readRule(root, file);
    if (r.rule === undefined) continue;
    const [, lang, category, base] = file.split('/');
    const name = base.replace(/\.yml$/, '');
    const tests = LANGS[lang].tests
      .map((ext) => `rules/${lang}/${category}/${name}${ext}`)
      .filter((t) => existsSync(path.join(root, t)));
    out.push({ file, lang, name, key: `qualor:${lang}/${name}`, id: r.rule.id, meta: r.rule.metadata ?? {}, engine: 'opengrep', tests, page: pagePath(lang, name) });
  }
  for (const file of qualityFiles(root).rules) {
    const r = readQualityRule(root, file);
    if (r.rule === undefined || r.rule === null || typeof r.rule !== 'object') continue;
    const [, lang, , base] = file.split('/');
    const name = base.replace(/\.yml$/, '');
    out.push({ file, lang, name, key: `qualor:${lang}/${name}`, id: r.rule.id, meta: r.rule.metadata ?? {}, engine: 'ast-grep', tests: [r.testFile], page: pagePath(lang, name) });
  }
  const order = Object.keys(LANGS);
  return out.sort((a, b) => order.indexOf(a.lang) - order.indexOf(b.lang) || a.name.localeCompare(b.name));
}

/** The hand-written sections of a page's text, by id (undefined for a section it lacks). */
export function handWritten(text) {
  const out = {};
  for (const { id } of SECTIONS) {
    const m = text?.match(new RegExp(`<!-- begin: ${id} -->\\n([\\s\\S]*?)\\n?<!-- end: ${id} -->`));
    if (m) out[id] = m[1].trim();
  }
  return out;
}

function owaspLinks(list) {
  return list.map((o) => {
    const known = OWASP[o];
    return known ? `[${o} ${known[0]}](${known[1]})` : o;
  });
}

const frameworkName = (f) => FRAMEWORKS[f] ?? `\`${f}\``;

/** The page of `rule`, keeping the hand-written sections of `existing` (the current page, if any). */
export function renderPage(rule, existing) {
  const { meta } = rule;
  const prose = handWritten(existing);
  const header = [
    `\`${rule.key}\``,
    QUALITIES[meta.quality] ?? meta.quality,
    KINDS[meta.kind] ?? meta.kind,
    `Severity: ${cap(meta.severity ?? '')}`,
  ];
  if ((meta.cwe ?? []).length > 0) header.push(meta.cwe.map((c) => `[${c}](${cweUrl(c)})`).join(', '));
  if ((meta.owasp ?? []).length > 0) header.push(`OWASP Top 10: ${owaspLinks(meta.owasp).join(', ')}`);
  const section = (id, heading) => [`## ${heading}`, '', `<!-- begin: ${id} -->`, prose[id] || TODO, `<!-- end: ${id} -->`, ''];
  const lines = [
    `<!-- Generated by tools/docs.mjs from ${rule.file}.`,
    '     Edit only the text between the begin and end markers: `npm run docs` rewrites the rest. -->',
    '',
    `# ${meta.title}`,
    '',
    header.join(' · '),
    '',
  ];
  if (meta.kind === 'hotspot') {
    lines.push(
      '> **Security hotspot.** This rule asks for a review: it marks code that is often safe and',
      '> sometimes not, and a person decides which. A hotspot never fails the quality gate.',
      '',
    );
  }
  for (const s of SECTIONS.slice(0, 4)) lines.push(...section(s.id, s.heading));
  lines.push('## Frameworks and APIs covered', '', ...(meta.frameworks ?? []).map((f) => `- ${frameworkName(f)}`), '');
  lines.push(...section('known-limits', 'Known limits'));
  lines.push('## References', '', ...(meta.sources ?? []).map((u) => `- <${u}>`));
  if (meta.origin) lines.push(`- Ported from [${meta.origin.project}](${meta.origin.url}) (${meta.origin.licence}); see \`NOTICE\``);
  lines.push('');
  const tests = rule.tests.map((t) => `[\`${t}\`](../../../${t})`);
  const many = tests.length > 1;
  lines.push('## Tests', '');
  if (rule.engine === 'ast-grep') {
    lines.push(
      `The test file ${tests[0]} holds every case the rule reports (\`invalid\`) or accepts (\`valid\`); its known limits`,
      'are listed as `todoInvalid` (missed) and `todoValid` (wrongly reported). `npm test` runs it with ast-grep,',
      'and checks the example above as well.',
    );
  } else {
    lines.push(
      `The test file${many ? 's' : ''} ${tests.join(' and ')} ${many ? 'hold' : 'holds'} every case the rule reports or accepts:`,
      'lines marked `ruleid:` must be reported and lines marked `ok:` must not. The known limits are',
      'marked `todoruleid:` (missed) and `todook:` (wrongly reported). `npm test` runs them with OpenGrep,',
      'and checks the example above as well.',
    );
  }
  lines.push(
    '',
    `The rule: [\`${rule.file}\`](../../../${rule.file}), added in version ${meta.since}.`,
    '',
  );
  return lines.join('\n');
}

/** The per-language tables of `rules`, each under a `###` heading, with `header` and `row`. */
function languageTables(rules, header, row) {
  const lines = [];
  for (const lang of Object.keys(LANGS)) {
    const list = rules.filter((r) => r.lang === lang);
    if (list.length === 0) continue;
    lines.push(`### ${LANG_NAMES[lang]}`, '', ...header, ...list.map(row), '');
  }
  return lines;
}

/** docs/rules/README.md: the index of every page. */
export function renderIndex(rules) {
  const security = rules.filter((r) => r.engine !== 'ast-grep');
  const quality = rules.filter((r) => r.engine === 'ast-grep');
  const link = (r) => `[\`${r.key}\`](${r.lang}/${r.name}.md)`;
  const lines = [
    '<!-- Generated by tools/docs.mjs from rules/ and quality/: run `npm run docs` after changing a rule. -->',
    '',
    '# Qualor rules',
    '',
    `The rules of Qualor's \`qualor\` engine: ${security.length} security rules and ${quality.length} code quality rules. Each page says what the rule finds, why`,
    'it matters, how to fix it, what the rule misses or may wrongly report, and shows a short example.',
    'Qualor links every finding to its page.',
    '',
    'The key `qualor:<lang>/<name>` is how Qualor names a rule. A security rule is',
    '`rules/<lang>/<category>/<name>.yml` (OpenGrep) with id `<lang>.<name>`; a code quality rule is',
    '`quality/<lang>/<category>/<name>.yml` (ast-grep) with the same id scheme.',
    '',
    '## Security rules',
    '',
    '- An **issue** is a finding the code should not keep: data from the request reaching a dangerous',
    '  call, or an unsafe setting. Issues count in the quality gate.',
    '- A **hotspot** asks a person to review a use that is often safe and sometimes not. It',
    '  never fails the quality gate.',
    '',
    ...languageTables(security, ['| Rule | Title | Kind | Severity | CWE |', '|---|---|---|---|---|'], (r) => {
      const cwe = (r.meta.cwe ?? []).map((c) => `[${c}](${cweUrl(c)})`).join(', ');
      return `| ${link(r)} | ${r.meta.title} | ${KINDS[r.meta.kind] ?? r.meta.kind} | ${cap(r.meta.severity ?? '')} | ${cwe} |`;
    }),
  ];
  if (quality.length > 0) {
    lines.push(
      '## Code quality rules',
      '',
      'Reliability rules find code that does not do what it says; maintainability rules find code that is harder to read or change than it needs to be.',
      '',
      ...languageTables(quality, ['| Rule | Title | Quality | Severity |', '|---|---|---|---|'], (r) =>
        `| ${link(r)} | ${r.meta.title} | ${QUALITIES[r.meta.quality] ?? r.meta.quality} | ${cap(r.meta.severity ?? '')} |`,
      ),
    );
  }
  return lines.join('\n');
}

/**
 * The two code blocks of a page's example section: `{ noncompliant, compliant }`, each
 * `{ fence, code }` (the first fenced block after a line that starts with `**Noncompliant` or
 * `**Compliant`), or undefined when missing.
 */
export function examples(text) {
  const example = handWritten(text).example ?? '';
  const out = {};
  const re = /^\*\*(Noncompliant|Compliant)\b[^\n]*\n(?:(?!```)[^\n]*\n)*?```(\w+)\n([\s\S]*?)\n```/gm;
  for (const m of example.matchAll(re)) {
    const key = m[1].toLowerCase();
    if (out[key] === undefined) out[key] = { fence: m[2], code: `${m[3]}\n` };
  }
  return out;
}

/** The problems of the docs of `root`, and the files `npm run docs` would write (path → text). */
export function docsState(root) {
  const rules = docRules(root);
  const problems = [];
  const files = new Map();
  for (const rule of rules) {
    const full = path.join(root, rule.page);
    const existing = existsSync(full) ? readFileSync(full, 'utf8') : undefined;
    const text = renderPage(rule, existing);
    files.set(rule.page, text);
    if (existing === undefined) {
      problems.push(`${rule.file}: no page ${rule.page} (run npm run docs, then write its sections)`);
      continue;
    }
    if (existing !== text) problems.push(`${rule.page}: out of date with ${rule.file} (run npm run docs)`);
    const prose = handWritten(existing);
    const todo = SECTIONS.filter(({ id }) => !prose[id] || prose[id].includes(TODO)).map(({ id }) => id);
    if (todo.length > 0) problems.push(`${rule.page}: write the section(s) ${todo.join(', ')}`);
    if (todo.includes('example')) continue;
    const ex = examples(existing);
    for (const key of ['noncompliant', 'compliant']) {
      if (ex[key] === undefined) problems.push(`${rule.page}: the example has no **${cap(key)}** code block`);
      else if (!Object.hasOwn(FENCES[rule.lang], ex[key].fence)) {
        problems.push(`${rule.page}: the ${key} example is \`\`\`${ex[key].fence}; use one of ${Object.keys(FENCES[rule.lang]).join(', ')}`);
      }
    }
  }
  const index = `${DOCS}/README.md`;
  const indexText = renderIndex(rules);
  files.set(index, indexText);
  const current = existsSync(path.join(root, index)) ? readFileSync(path.join(root, index), 'utf8') : undefined;
  if (current !== indexText) problems.push(`${index}: out of date (run npm run docs)`);
  // Pages without a rule, and anything else in docs/rules/.
  const docs = path.join(root, DOCS);
  if (existsSync(docs)) {
    for (const e of readdirSync(docs, { withFileTypes: true })) {
      const rel = `${DOCS}/${e.name}`;
      if (e.isFile() && e.name === 'README.md') continue;
      if (!e.isDirectory() || !Object.hasOwn(LANGS, e.name)) {
        problems.push(`${rel}: not a language directory (${Object.keys(LANGS).join(', ')})`);
        continue;
      }
      for (const f of readdirSync(path.join(docs, e.name), { withFileTypes: true })) {
        const page = `${rel}/${f.name}`;
        if (!files.has(page)) problems.push(`${page}: no rule rules/${e.name}/<category>/${f.name.replace(/\.md$/, '')}.yml or quality/${e.name}/<category>/${f.name.replace(/\.md$/, '')}.yml has this page`);
      }
    }
  }
  return { problems, files };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const check = process.argv.includes('--check');
  const { problems, files } = docsState(root);
  if (check) {
    for (const p of problems) console.error(p);
    console.log(problems.length === 0 ? `docs: ok (${files.size - 1} pages)` : `docs: ${problems.length} problem(s)`);
    process.exit(problems.length === 0 ? 0 : 1);
  }
  for (const [rel, text] of files) {
    mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    writeFileSync(path.join(root, rel), text);
  }
  // What only a person can fix: sections to write, pages without a rule.
  const left = docsState(root).problems;
  for (const p of left) console.error(p);
  console.log(`docs: wrote ${files.size - 1} pages and ${DOCS}/README.md${left.length > 0 ? `; ${left.length} problem(s) left` : ''}`);
  process.exit(left.length === 0 ? 0 : 1);
}
