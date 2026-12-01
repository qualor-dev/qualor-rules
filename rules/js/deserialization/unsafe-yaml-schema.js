const YAML = require('yaml');
const otherLib = require('./other-yaml');

// Explicit DEFAULT_FULL_SCHEMA (js-yaml v3) via module object require.
function unsafeFullSchemaMod(doc, customType) {
  const yaml = require('js-yaml');
  // ruleid: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  yaml.loadAll(doc, () => {}, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  yaml.safeLoad(doc, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  yaml.safeLoadAll(doc, () => {}, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  yaml.DEFAULT_FULL_SCHEMA.extend([customType]);
  // ruleid: js.unsafe-yaml-schema
  yaml.Schema.create([yaml.DEFAULT_FULL_SCHEMA], [customType]);
  // ruleid: js.unsafe-yaml-schema
  require('js-yaml').load(doc, { schema: require('js-yaml').DEFAULT_FULL_SCHEMA });
  const schema = yaml.DEFAULT_FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  yaml.load(doc, { schema });
  const sch = yaml.DEFAULT_FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  yaml.load(doc, { schema: sch });
  // ruleid: js.unsafe-yaml-schema
  const sharedOpts = { schema: yaml.DEFAULT_FULL_SCHEMA };
  yaml.dump({ a: 1 }, sharedOpts);
  yaml.load(doc, sharedOpts);
}

// Explicit DEFAULT_FULL_SCHEMA via destructured require (shorthand and renamed).
function unsafeFullSchemaDestructured(doc, customType) {
  const { load, loadAll, DEFAULT_FULL_SCHEMA, DEFAULT_FULL_SCHEMA: FULL_SCHEMA, Schema } = require('js-yaml');
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  loadAll(doc, () => {}, { schema: FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  FULL_SCHEMA.extend([customType]);
  // ruleid: js.unsafe-yaml-schema
  Schema.create([FULL_SCHEMA], [customType]);
  const localFull = DEFAULT_FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: localFull });
  const localAlias = FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: localAlias });
}

// Schemas extended with js-yaml-js-types via module object require and inline require.
function unsafeJsTypesMod(doc) {
  const yaml = require('js-yaml');
  const jsTypes = require('js-yaml-js-types');
  // ruleid: js.unsafe-yaml-schema
  const s1 = yaml.DEFAULT_SCHEMA.extend(jsTypes.all);
  // ruleid: js.unsafe-yaml-schema
  const s2 = yaml.DEFAULT_SCHEMA.extend(jsTypes.function);
  // ruleid: js.unsafe-yaml-schema
  const s3 = yaml.CORE_SCHEMA.withTags(jsTypes.all);
  // ruleid: js.unsafe-yaml-schema
  const s4 = yaml.CORE_SCHEMA.withTags(jsTypes.function);
  // ruleid: js.unsafe-yaml-schema
  const s5 = yaml.DEFAULT_SCHEMA.extend(require('js-yaml-js-types').all);
  // ruleid: js.unsafe-yaml-schema
  const s6 = yaml.DEFAULT_SCHEMA.extend(require('js-yaml-js-types').function);
  // ruleid: js.unsafe-yaml-schema
  const s7 = yaml.DEFAULT_SCHEMA.extend(require('js-yaml-js-types/function'));
  // ruleid: js.unsafe-yaml-schema
  const s8 = yaml.CORE_SCHEMA.withTags(require('js-yaml-js-types/function'));
  // ruleid: js.unsafe-yaml-schema
  const s9 = yaml.CORE_SCHEMA.withTags(require('js-yaml-js-types').all);
  // ruleid: js.unsafe-yaml-schema
  const s10 = yaml.CORE_SCHEMA.withTags(require('js-yaml-js-types').function);
  // ruleid: js.unsafe-yaml-schema
  const s11 = yaml.Schema.create([yaml.DEFAULT_SCHEMA], jsTypes.all);
  // ruleid: js.unsafe-yaml-schema
  const s12 = new yaml.Schema({ include: [yaml.DEFAULT_SCHEMA], explicit: jsTypes.all });
  // ruleid: js.unsafe-yaml-schema
  const s13 = new yaml.Schema({ include: [yaml.DEFAULT_SCHEMA], explicit: [jsTypes.function] });
  return [s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13].map((schema) => yaml.load(doc, { schema }));
}

// Schemas extended with js-yaml-js-types via destructured require and direct /function require.
function unsafeJsTypesDestructured(doc, otherTypes) {
  const { DEFAULT_SCHEMA, CORE_SCHEMA, Schema, load } = require('js-yaml');
  const { all: allJsTypes, function: jsFunctionType } = require('js-yaml-js-types');
  const jsFunctionDirect = require('js-yaml-js-types/function');
  // ruleid: js.unsafe-yaml-schema
  const s1 = DEFAULT_SCHEMA.extend(allJsTypes);
  // ruleid: js.unsafe-yaml-schema
  const s2 = CORE_SCHEMA.extend([jsFunctionType]);
  // ruleid: js.unsafe-yaml-schema
  const s3 = CORE_SCHEMA.extend(jsFunctionDirect);
  // ruleid: js.unsafe-yaml-schema
  const s4 = CORE_SCHEMA.withTags(jsFunctionDirect);
  // ruleid: js.unsafe-yaml-schema
  const s5 = Schema.create([DEFAULT_SCHEMA], allJsTypes);
  // ruleid: js.unsafe-yaml-schema
  const s6 = new Schema({ include: [DEFAULT_SCHEMA], explicit: [jsFunctionType] });
  // ok: js.unsafe-yaml-schema
  const safeOther = DEFAULT_SCHEMA.extend(otherTypes);
  return [s1, s2, s3, s4, s5, s6, safeOther].map((schema) => load(doc, { schema }));
}

// Custom !!js/function / tag:yaml.org,2002:js/function tags (module require).
function unsafeCustomTagMod(resolveFn) {
  const yaml = require('js-yaml');
  const fnTag = 'tag:yaml.org,2002:js/function';
  // ruleid: js.unsafe-yaml-schema
  const t1 = new yaml.Type('tag:yaml.org,2002:js/function', { kind: 'scalar', construct: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t2 = new yaml.Type('!!js/function', { kind: 'scalar', construct: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t3 = yaml.defineScalarTag('tag:yaml.org,2002:js/function', { resolve: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t4 = new yaml.Type(fnTag, { kind: 'scalar', construct: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t5 = yaml.defineScalarTag(fnTag, { resolve: resolveFn });
  return [t1, t2, t3, t4, t5];
}

// Custom !!js/function tags via destructured require.
function unsafeCustomTagDestructured(resolveFn) {
  const { Type, defineScalarTag } = require('js-yaml');
  // ruleid: js.unsafe-yaml-schema
  const t1 = new Type('tag:yaml.org,2002:js/function', { kind: 'scalar', construct: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t2 = new Type('!!js/function', { kind: 'scalar', construct: resolveFn });
  // ruleid: js.unsafe-yaml-schema
  const t3 = defineScalarTag('!!js/function', { resolve: resolveFn });
  return [t1, t2, t3];
}

// Safe usage: bare load() (safe in js-yaml v4/v5), safe schemas, dump(), non-function js-types,
// custom data tags, eemeli/yaml, and look-alike libraries.
function safeUsage(doc, data) {
  const yaml = require('js-yaml');
  const jsTypes = require('js-yaml-js-types');
  // ok: js.unsafe-yaml-schema
  yaml.load(doc);
  // ok: js.unsafe-yaml-schema
  yaml.loadAll(doc);
  // ok: js.unsafe-yaml-schema
  yaml.safeLoad(doc);
  // ok: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.DEFAULT_SCHEMA });
  // ok: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.CORE_SCHEMA });
  // ok: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.JSON_SCHEMA });
  // ok: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.FAILSAFE_SCHEMA });

  // Serializing (dumping) with DEFAULT_FULL_SCHEMA does not deserialize untrusted input.
  // ok: js.unsafe-yaml-schema
  yaml.dump(data, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ok: js.unsafe-yaml-schema
  yaml.safeDump(data, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ok: js.unsafe-yaml-schema
  const dumpOpts = { schema: yaml.DEFAULT_FULL_SCHEMA };
  yaml.dump(data, dumpOpts);
  // ok: js.unsafe-yaml-schema
  const safeDumpOpts = { schema: yaml.DEFAULT_FULL_SCHEMA };
  yaml.safeDump(data, safeDumpOpts);

  // Non-executable types from js-yaml-js-types (regexp, undefined).
  // ok: js.unsafe-yaml-schema
  const reSchema = yaml.DEFAULT_SCHEMA.extend(jsTypes.regexp);
  // ok: js.unsafe-yaml-schema
  const undefSchema = yaml.DEFAULT_SCHEMA.extend([jsTypes.undefined]);
  // ok: js.unsafe-yaml-schema
  const safeV3Schema = yaml.Schema.create([yaml.DEFAULT_SCHEMA], [jsTypes.regexp]);
  // ok: js.unsafe-yaml-schema
  const safeNewSchema = new yaml.Schema({ include: [yaml.DEFAULT_SCHEMA], explicit: [jsTypes.undefined] });

  // Custom non-function tags.
  // ok: js.unsafe-yaml-schema
  const pointType = new yaml.Type('!point', { kind: 'sequence', construct: (d) => d });
  // ok: js.unsafe-yaml-schema
  const labelTag = yaml.defineScalarTag('!label', { resolve: (v) => String(v) });

  // eemeli/yaml parses safe data by default.
  // ok: js.unsafe-yaml-schema
  const parsed = YAML.parse(doc);

  // Look-alike library with the same method/property names.
  // ok: js.unsafe-yaml-schema
  otherLib.load(doc, { schema: otherLib.DEFAULT_FULL_SCHEMA });
  // ok: js.unsafe-yaml-schema
  otherLib.DEFAULT_FULL_SCHEMA.extend([]);
  // ok: js.unsafe-yaml-schema
  otherLib.Schema.create([otherLib.DEFAULT_FULL_SCHEMA], []);
  // ok: js.unsafe-yaml-schema
  const otherSchema = new otherLib.Schema({ include: [otherLib.DEFAULT_SCHEMA], explicit: otherLib.all });
  // ok: js.unsafe-yaml-schema
  otherLib.DEFAULT_SCHEMA.withTags(otherLib.customTypes);
  // ok: js.unsafe-yaml-schema
  const otherType = new otherLib.Type('!!js/function', { kind: 'scalar' });
  // ok: js.unsafe-yaml-schema
  const otherTag = otherLib.defineScalarTag('tag:yaml.org,2002:js/function', {});

  return [reSchema, undefSchema, safeV3Schema, safeNewSchema, pointType, labelTag, parsed, otherSchema, otherType, otherTag];
}

// Known limits:
// - Bare `yaml.load(doc)` in legacy js-yaml v3 (where load() defaulted to DEFAULT_FULL_SCHEMA)
//   cannot be distinguished statically from safe js-yaml v4/v5 load() without package.json.
function legacyV3BareLoad(doc) {
  const yaml = require('js-yaml');
  // todoruleid: js.unsafe-yaml-schema
  return yaml.load(doc);
}

// - A custom tag under an arbitrary name whose construct/resolve invokes eval/Function directly
//   is not reported by this rule.
function customEvalTag() {
  const yaml = require('js-yaml');
  // todoruleid: js.unsafe-yaml-schema
  return new yaml.Type('!eval', { kind: 'scalar', construct: (src) => new Function(src) });
}

module.exports = {
  unsafeFullSchemaMod,
  unsafeFullSchemaDestructured,
  unsafeJsTypesMod,
  unsafeJsTypesDestructured,
  unsafeCustomTagMod,
  unsafeCustomTagDestructured,
  safeUsage,
  legacyV3BareLoad,
  customEvalTag,
};
