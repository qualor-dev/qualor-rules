import yaml, {
  load,
  DEFAULT_FULL_SCHEMA,
  DEFAULT_FULL_SCHEMA as FULL,
  DEFAULT_SCHEMA,
  CORE_SCHEMA,
  Schema,
  Type,
  Type as YamlType,
  defineScalarTag,
  defineScalarTag as defTag,
} from 'js-yaml';
import * as yamlNs from 'js-yaml';
import jsTypes, { all, all as allTypes, function as fnType } from 'js-yaml-js-types';
import * as jsTypesNs from 'js-yaml-js-types';
import jsFn from 'js-yaml-js-types/function';
import { parse } from 'yaml';

export function unsafeEsImports(doc: string, customType: unknown) {
  // ruleid: js.unsafe-yaml-schema
  yaml.load(doc, { schema: yaml.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  yamlNs.load(doc, { schema: yamlNs.DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: DEFAULT_FULL_SCHEMA });
  // ruleid: js.unsafe-yaml-schema
  DEFAULT_FULL_SCHEMA.extend([customType]);
  // ruleid: js.unsafe-yaml-schema
  yaml.Schema.create([DEFAULT_FULL_SCHEMA], [customType]);
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: FULL });
  const schema = yaml.DEFAULT_FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  yaml.load(doc, { schema });
  const localFull = DEFAULT_FULL_SCHEMA;
  // ruleid: js.unsafe-yaml-schema
  load(doc, { schema: localFull });
  // ruleid: js.unsafe-yaml-schema
  const s1 = DEFAULT_SCHEMA.extend(jsTypes.all);
  // ruleid: js.unsafe-yaml-schema
  const s2 = DEFAULT_SCHEMA.extend(jsTypesNs.function);
  // ruleid: js.unsafe-yaml-schema
  const s3 = CORE_SCHEMA.extend(all);
  // ruleid: js.unsafe-yaml-schema
  const s4 = CORE_SCHEMA.withTags(all);
  // ruleid: js.unsafe-yaml-schema
  const s5 = CORE_SCHEMA.extend(allTypes);
  // ruleid: js.unsafe-yaml-schema
  const s6 = CORE_SCHEMA.extend([fnType]);
  // ruleid: js.unsafe-yaml-schema
  const s7 = CORE_SCHEMA.withTags(jsFn);
  // ruleid: js.unsafe-yaml-schema
  const s8 = yaml.Schema.create([DEFAULT_SCHEMA], jsTypes.all);
  // ruleid: js.unsafe-yaml-schema
  const s9 = new Schema({ include: [DEFAULT_SCHEMA], explicit: all });
  const fnTag = 'tag:yaml.org,2002:js/function';
  // ruleid: js.unsafe-yaml-schema
  const t1 = new yaml.Type('!!js/function', { kind: 'scalar' });
  // ruleid: js.unsafe-yaml-schema
  const t2 = new yamlNs.Type('tag:yaml.org,2002:js/function', { kind: 'scalar' });
  // ruleid: js.unsafe-yaml-schema
  const t3 = new Type('!!js/function', { kind: 'scalar' });
  // ruleid: js.unsafe-yaml-schema
  const t4 = new YamlType(fnTag, { kind: 'scalar' });
  // ruleid: js.unsafe-yaml-schema
  const t5 = yaml.defineScalarTag('tag:yaml.org,2002:js/function', { resolve: () => null });
  // ruleid: js.unsafe-yaml-schema
  const t6 = defineScalarTag('!!js/function', { resolve: () => null });
  // ruleid: js.unsafe-yaml-schema
  const t7 = defTag(fnTag, { resolve: () => null });
  return [Schema, s1, s2, s3, s4, s5, s6, s7, s8, s9, t1, t2, t3, t4, t5, t6, t7];
}

export function safeEsImports(doc: string, data: unknown) {
  // ok: js.unsafe-yaml-schema
  yaml.load(doc);
  // ok: js.unsafe-yaml-schema
  load(doc, { schema: CORE_SCHEMA });
  // ok: js.unsafe-yaml-schema
  yaml.dump(data, { schema: DEFAULT_FULL_SCHEMA });
  // ok: js.unsafe-yaml-schema
  const s = DEFAULT_SCHEMA.extend(jsTypes.regexp);
  // ok: js.unsafe-yaml-schema
  const t = new Type('!custom', { kind: 'scalar' });
  // ok: js.unsafe-yaml-schema
  const parsed = parse(doc);
  return [s, t, parsed];
}
