import lx, {
  parseXml,
  parseXmlAsync as parseAsync,
  XMLParseFlags as Flags,
} from 'libxmljs';
import * as lx2 from 'libxmljs2';
import { XMLParser } from 'fast-xml-parser';

export async function unsafeEsImports(xml: string) {
  // ES default import under a non-package local name (`lx`).
  // ruleid: js.xxe
  lx.parseXml(xml, { noent: true });
  // ruleid: js.xxe
  const defaultOpts = { dtdload: true };
  lx.parseXml(xml, defaultOpts);

  const defaultAssigned: Record<string, boolean> = {};
  // ruleid: js.xxe
  Object.assign(defaultAssigned, { replaceEntities: true });
  lx.parseXml(xml, defaultAssigned);

  const defaultMut: Record<string, boolean> = {};
  // ruleid: js.xxe
  defaultMut.dtdvalid = true;
  lx.parseXml(xml, defaultMut);

  // ruleid: js.xxe
  lx.parseXml(xml, { flags: [Flags.XML_PARSE_NOENT] });
  // ruleid: js.xxe
  const defaultFlagOpts = { flags: [Flags.XML_PARSE_DTDLOAD] };
  lx.parseXml(xml, defaultFlagOpts);
  // ruleid: js.xxe
  const defaultFlagList = [Flags.XML_PARSE_HUGE];
  lx.parseXml(xml, { flags: defaultFlagList });

  // Namespace, named, and renamed ES imports.
  // ruleid: js.xxe
  lx2.parseXmlString(xml, { dtdload: true });
  // ruleid: js.xxe
  parseXml(xml, { dtdvalid: true });
  // ruleid: js.xxe
  await parseAsync(xml, { replaceEntities: true });
  // ruleid: js.xxe
  parseXml(xml, { flags: [Flags.XML_PARSE_HUGE] });
}

// Local function with the original name of a renamed ES import (parseXmlAsync was aliased to parseAsync).
function parseXmlAsync(_xml: string, _opts: Record<string, unknown>) {
  return null;
}

export async function safeEsImports(xml: string, expand: boolean) {
  // ok: js.xxe
  parseXmlAsync(xml, { noent: true });
  // ok: js.xxe
  lx.parseXml(xml);
  // ok: js.xxe
  lx2.parseXml(xml, { noent: false, dtdload: false, nonet: true });
  // ok: js.xxe
  await parseAsync(xml, { noent: expand });
  // ok: js.xxe
  parseXml(xml, { flags: [Flags.XML_PARSE_NONET] });
  // ok: js.xxe
  const parser = new XMLParser();
  return parser.parse(xml);
}
