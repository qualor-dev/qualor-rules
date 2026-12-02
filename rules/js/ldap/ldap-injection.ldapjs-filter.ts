// Standalone fixture for @ldapjs/filter (named, aliased, default, namespace, and CJS forms).
import express, { Request as ExpressRequest, Response } from 'express';
import {
  Filter,
  Filter as BaseFilter,
  EqualityFilter,
  EqualityFilter as EqFilter,
  ExtensibleFilter,
  ExtensibleFilter as ExtFilter,
  PresenceFilter,
  AndFilter,
  parseFilter,
  parseFilter as parseLdapFilter,
} from '@ldapjs/filter';
import lf from '@ldapjs/filter';
import * as lfNs from '@ldapjs/filter';
import otherLib from './other-lib';

declare const require: NodeRequire;
declare const client: { search: (base: string, opts: any) => Promise<any> };

const app = express();
const BASE_DN = 'dc=example,dc=com';

app.get('/ldapjs-filter', async (req: ExpressRequest, res: Response) => {
  const user = String(req.query.user);
  const filter = `(uid=${user})`;

  // parseFilter sinks across all @ldapjs/filter import/require forms
  // ruleid: js.ldap-injection
  parseFilter(filter);
  // ruleid: js.ldap-injection
  parseLdapFilter(filter);
  // ruleid: js.ldap-injection
  lf.parseFilter(filter);
  // ruleid: js.ldap-injection
  lfNs.parseFilter(filter);
  const cjsLf = require('@ldapjs/filter');
  // ruleid: js.ldap-injection
  cjsLf.parseFilter(filter);
  // ruleid: js.ldap-injection
  require('@ldapjs/filter').parseFilter(filter);

  // Tainted attribute / matchType / rule MUST still fire
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new EqualityFilter({ attribute: user, value: 'fixed' }) });
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new PresenceFilter({ attribute: user }) });
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: user, value: 'fixed' }) });
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', rule: user, value: 'fixed' }) });
  await client.search(BASE_DN, {
    // ruleid: js.ldap-injection
    filter: new AndFilter({ filters: [new EqualityFilter({ attribute: user, value: 'fixed' })] }),
  });

  // Base Filter class (not a value-escaping subclass) must NOT sanitize
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new Filter({ attribute: 'uid', value: user }) });
  // ruleid: js.ldap-injection
  await client.search(BASE_DN, { filter: new BaseFilter({ attribute: 'uid', value: user }) });

  // Safe structured filters from @ldapjs/filter (constant attribute / matchType / rule)
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new EqFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new lf.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new lfNs.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new cjsLf.EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new ExtensibleFilter({ matchType: 'cn', rule: '2.5.13.5', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new ExtFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new lf.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new lfNs.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, { filter: new cjsLf.ExtensibleFilter({ matchType: 'cn', value: user }) });
  // ok: js.ldap-injection
  await client.search(BASE_DN, {
    filter: new AndFilter({ filters: [new EqualityFilter({ attribute: 'uid', value: user })] }),
  });

  // Unrelated parseFilter stays quiet
  // ok: js.ldap-injection
  otherLib.parseFilter(filter);

  res.end();
});
