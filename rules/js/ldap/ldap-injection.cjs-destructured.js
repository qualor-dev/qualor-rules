// Standalone CommonJS file (no ESM imports): verifies CJS destructured ldapts, ldapjs, and
// @ldapjs/filter sinks and sanitizers.
const express = require('express');
const { Client, escapeFilter, Filter, FilterParser, EqualityFilter } = require('ldapts');
const { createClient, parseFilter } = require('ldapjs');
const {
  parseFilter: pkgParseFilter,
  EqualityFilter: PkgEqFilter,
  ExtensibleFilter: PkgExtFilter,
} = require('@ldapjs/filter');

const app = express();
const BASE_DN = 'dc=example,dc=com';

app.get('/cjs-ldap', async (req, res) => {
  const user = String(req.query.user);
  const ou = String(req.query.ou);
  const filter = `(uid=${user})`;
  const baseDn = `ou=${ou},dc=example,dc=com`;

  const tsClient = new Client({ url: 'ldap://localhost:1389' });
  // ruleid: js.ldap-injection
  await tsClient.search(BASE_DN, { filter });
  // ruleid: js.ldap-injection
  await tsClient.search(baseDn);
  // ruleid: js.ldap-injection
  await tsClient.del(baseDn);
  // ruleid: js.ldap-injection
  FilterParser.parseString(filter);

  const jsClient = createClient({ url: 'ldap://127.0.0.1:389' });
  // ruleid: js.ldap-injection
  jsClient.search(baseDn, {}, () => {});
  // ruleid: js.ldap-injection
  parseFilter(filter);
  // ruleid: js.ldap-injection
  pkgParseFilter(filter);

  // Safe CJS destructured sanitizers
  // ok: js.ldap-injection
  await tsClient.search(BASE_DN, { filter: escapeFilter`(uid=${user})` });
  // ok: js.ldap-injection
  await tsClient.search(BASE_DN, { filter: `(uid=${Filter.escape(user)})` });
  // ok: js.ldap-injection
  await tsClient.search(BASE_DN, { filter: new EqualityFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await tsClient.search(BASE_DN, { filter: new PkgEqFilter({ attribute: 'uid', value: user }) });
  // ok: js.ldap-injection
  await tsClient.search(BASE_DN, { filter: new PkgExtFilter({ matchType: 'cn', value: user }) });

  res.end();
});

module.exports = { app };
