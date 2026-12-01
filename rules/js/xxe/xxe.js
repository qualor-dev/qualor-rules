const libxmljs = require('libxmljs');
const libxmljs2 = require('libxmljs2');
const {
  parseXml,
  parseXmlString: parseStr,
  parseXmlAsync,
  parseSchema,
  XMLParseFlags,
} = require('libxmljs');
const { XMLParser } = require('fast-xml-parser');
const xml2js = require('xml2js');
const customXml = require('./custom-xml');

const EXPAND = true;

// libxmljs and libxmljs2: explicit entity-substitution and DTD-loading options in place.
function unsafeInline(xml, xsd) {
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { noent: true });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { replaceEntities: true });
  // ruleid: js.xxe
  libxmljs.parseXmlString(xml, { dtdload: true });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { dtdvalid: true });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { validateEntities: true });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { huge: true });
  // ruleid: js.xxe
  libxmljs2.parseXml(xml, { noent: true, nonet: true });
  // ruleid: js.xxe
  libxmljs2.parseXmlString(xml, { dtdload: true, noblanks: true });
  // ruleid: js.xxe
  libxmljs.parseSchema(xsd, { dtdload: true });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { noent: EXPAND });
}

// Async parsing and destructured / renamed CommonJS imports.
async function unsafeDestructured(xml, xsd) {
  // ruleid: js.xxe
  const doc = await libxmljs.parseXmlAsync(xml, { noent: true });
  // ruleid: js.xxe
  parseXml(xml, { dtdload: true });
  // ruleid: js.xxe
  parseStr(xml, { dtdvalid: true });
  // ruleid: js.xxe
  await parseXmlAsync(xml, { replaceEntities: true });
  // ruleid: js.xxe
  parseSchema(xsd, { validateEntities: true });
  return doc;
}

// Inline require with options in place.
function unsafeInlineRequire(xml) {
  // ruleid: js.xxe
  require('libxmljs').parseXml(xml, { noent: true });
  // ruleid: js.xxe
  require('libxmljs2').parseXmlString(xml, { dtdload: true });
}

// Options object built in a variable first, mutated before the call, or merged via Object.assign.
async function unsafeOptionVariables(xml) {
  // ruleid: js.xxe
  const opts = { noblanks: true, noent: true };
  libxmljs.parseXml(xml, opts);

  // ruleid: js.xxe
  const opts2 = { dtdload: true };
  libxmljs2.parseXml(xml, opts2);

  // ruleid: js.xxe
  const asyncOpts = { dtdvalid: true };
  await libxmljs.parseXmlAsync(xml, asyncOpts);

  const mut1 = { noblanks: true };
  // ruleid: js.xxe
  mut1.noent = true;
  libxmljs.parseXml(xml, mut1);

  const mut2 = {};
  // ruleid: js.xxe
  mut2.replaceEntities = true;
  libxmljs.parseXml(xml, mut2);

  const mut3 = { nonet: true };
  // ruleid: js.xxe
  mut3.dtdload = true;
  libxmljs2.parseXml(xml, mut3);

  const mut4 = {};
  // ruleid: js.xxe
  mut4.dtdvalid = true;
  parseStr(xml, mut4);

  const mut5 = {};
  // ruleid: js.xxe
  mut5.validateEntities = true;
  libxmljs.parseXml(xml, mut5);

  const mut6 = {};
  // ruleid: js.xxe
  mut6.huge = true;
  libxmljs.parseXml(xml, mut6);

  const merged = { nonet: true };
  // ruleid: js.xxe
  Object.assign(merged, { validateEntities: true });
  libxmljs.parseXml(xml, merged);

  const merged2 = { nonet: true };
  // ruleid: js.xxe
  Object.assign(merged2, { noent: true });
  libxmljs2.parseXml(xml, merged2);
}

// libxmljs XMLParseFlags enum flags (inline, module-qualified, and held in variables).
function unsafeFlags(xml) {
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { flags: [libxmljs.XMLParseFlags.XML_PARSE_NOENT] });
  // ruleid: js.xxe
  libxmljs2.parseXml(xml, { flags: [XMLParseFlags.XML_PARSE_DTDLOAD, XMLParseFlags.XML_PARSE_NONET] });
  // ruleid: js.xxe
  libxmljs.parseXmlString(xml, { flags: [XMLParseFlags.XML_PARSE_DTDVALID] });
  // ruleid: js.xxe
  libxmljs.parseXml(xml, { flags: [XMLParseFlags.XML_PARSE_HUGE] });
  // ruleid: js.xxe
  require('libxmljs').parseXml(xml, { flags: [XMLParseFlags.XML_PARSE_NOENT] });

  // ruleid: js.xxe
  const flagOpts = { flags: [XMLParseFlags.XML_PARSE_NOENT] };
  libxmljs.parseXml(xml, flagOpts);

  // ruleid: js.xxe
  const flagOpts2 = { flags: [XMLParseFlags.XML_PARSE_DTDVALID] };
  libxmljs2.parseXml(xml, flagOpts2);

  // ruleid: js.xxe
  const flagList1 = [XMLParseFlags.XML_PARSE_NOENT];
  libxmljs.parseXml(xml, { flags: flagList1 });

  // ruleid: js.xxe
  const flagList2 = [XMLParseFlags.XML_PARSE_DTDLOAD];
  libxmljs2.parseXml(xml, { flags: flagList2 });

  // ruleid: js.xxe
  const flagList3 = [XMLParseFlags.XML_PARSE_DTDVALID];
  parseXml(xml, { flags: flagList3 });

  // ruleid: js.xxe
  const flagList4 = [libxmljs.XMLParseFlags.XML_PARSE_HUGE];
  libxmljs.parseXml(xml, { flags: flagList4 });

  // ruleid: js.xxe
  const singleFlag = XMLParseFlags.XML_PARSE_NOENT;
  libxmljs.parseXml(xml, { flags: [singleFlag] });
}

// Safe usage: defaults, explicit disabling, safe flags, dynamic config, pure-JS parsers, look-alikes.
async function safeUsage(xml, xsd, config) {
  // ok: js.xxe
  libxmljs.parseXml(xml);
  // ok: js.xxe
  libxmljs.parseXmlString(xml);
  // ok: js.xxe
  await libxmljs.parseXmlAsync(xml);
  // ok: js.xxe
  libxmljs.parseSchema(xsd);
  // ok: js.xxe
  libxmljs2.parseXml(xml);
  // ok: js.xxe
  libxmljs.parseXml(xml, { noent: false, dtdload: false, dtdvalid: false, nonet: true });
  // ok: js.xxe
  libxmljs.parseXml(xml, { replaceEntities: false, validateEntities: false, noblanks: true });
  // ok: js.xxe
  libxmljs.parseXml(xml, { flags: [XMLParseFlags.XML_PARSE_NONET, XMLParseFlags.XML_PARSE_NOBLANKS] });
  // ok: js.xxe
  libxmljs.parseXml(xml, { noent: config.expandEntities });

  // ok: js.xxe
  const safeOpts = { noent: false, dtdload: false, nonet: true };
  libxmljs.parseXml(xml, safeOpts);

  // Pure-JS parsers do not resolve external entities by default.
  // ok: js.xxe
  const fastParser = new XMLParser({ ignoreAttributes: false });
  fastParser.parse(xml);
  // ok: js.xxe
  xml2js.parseString(xml, () => {});

  // Look-alike library or local helper: not libxmljs/libxmljs2 (one per option and flag).
  // ok: js.xxe
  customXml.parseXml(xml, { noent: true });
  // ok: js.xxe
  customXml.parseXml(xml, { replaceEntities: true });
  // ok: js.xxe
  customXml.parseXml(xml, { dtdload: true });
  // ok: js.xxe
  customXml.parseXml(xml, { dtdvalid: true });
  // ok: js.xxe
  customXml.parseXml(xml, { validateEntities: true });
  // ok: js.xxe
  customXml.parseXml(xml, { huge: true });

  const om1 = {};
  // ok: js.xxe
  om1.noent = true;
  customXml.parseXml(xml, om1);
  const om2 = {};
  // ok: js.xxe
  om2.replaceEntities = true;
  customXml.parseXml(xml, om2);
  const om3 = {};
  // ok: js.xxe
  om3.dtdload = true;
  customXml.parseXml(xml, om3);
  const om4 = {};
  // ok: js.xxe
  om4.dtdvalid = true;
  customXml.parseXml(xml, om4);
  const om5 = {};
  // ok: js.xxe
  om5.validateEntities = true;
  customXml.parseXml(xml, om5);
  const om6 = {};
  // ok: js.xxe
  om6.huge = true;
  customXml.parseXml(xml, om6);

  // ok: js.xxe
  customXml.parseXml(xml, { flags: [customXml.Flags.XML_PARSE_NOENT] });
  // ok: js.xxe
  customXml.parseXml(xml, { flags: [customXml.Flags.XML_PARSE_DTDLOAD] });
  // ok: js.xxe
  customXml.parseXml(xml, { flags: [customXml.Flags.XML_PARSE_DTDVALID] });
  // ok: js.xxe
  customXml.parseXml(xml, { flags: [customXml.Flags.XML_PARSE_HUGE] });

  // ok: js.xxe
  const of1 = [customXml.Flags.XML_PARSE_NOENT];
  customXml.parseXml(xml, { flags: of1 });
  // ok: js.xxe
  const of2 = [customXml.Flags.XML_PARSE_DTDLOAD];
  customXml.parseXml(xml, { flags: of2 });
  // ok: js.xxe
  const of3 = [customXml.Flags.XML_PARSE_DTDVALID];
  customXml.parseXml(xml, { flags: of3 });
  // ok: js.xxe
  const of4 = [customXml.Flags.XML_PARSE_HUGE];
  customXml.parseXml(xml, { flags: of4 });

  // Filtering out an unsafe flag is not enabling it.
  // ok: js.xxe
  const filtered = config.flags.filter((f) => f !== XMLParseFlags.XML_PARSE_NOENT);
  return filtered;
}

// Known limits:
// - Options spread into the call (`{ ...SHARED_UNSAFE }`) or passed to inline `require(...).parseXml(xml, opts)` are not followed.
const SHARED_UNSAFE = { noent: true };
function knownLimits(xml) {
  // todoruleid: js.xxe
  libxmljs.parseXml(xml, { ...SHARED_UNSAFE });
  // todoruleid: js.xxe
  const opts = { noent: true };
  require('libxmljs').parseXml(xml, opts);
  // Raw numeric bitmask values instead of XMLParseFlags constants are not followed.
  // todoruleid: js.xxe
  libxmljs.parseXml(xml, { flags: [2] });
}

module.exports = {
  unsafeInline,
  unsafeDestructured,
  unsafeInlineRequire,
  unsafeOptionVariables,
  unsafeFlags,
  safeUsage,
  knownLimits,
};
