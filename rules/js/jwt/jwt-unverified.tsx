import React, { useState } from 'react';
import jwt, { decode as namedDecode } from 'jsonwebtoken';
import * as jose from 'jose';
import { decodeJwt } from 'jose/util/decode_jwt';

// Browser React UI components displaying token claims stay quiet for decode/decodeJwt,
// while explicit alg:none / UnsecuredJWT misuse is still reported.
export function TokenInspector({
  displayToken,
  rawToken,
  secret,
}: {
  displayToken: string;
  rawToken: string;
  secret: string;
}) {
  // ok: js.jwt-unverified
  const [claims] = useState(() => jose.decodeJwt(displayToken));
  // ok: js.jwt-unverified
  const fallback = decodeJwt(displayToken);
  // ok: js.jwt-unverified
  const legacyDefault = jwt.decode(displayToken);
  // ok: js.jwt-unverified
  const legacyNamed = namedDecode(displayToken);
  // ruleid: js.jwt-unverified
  const unsecured = jose.UnsecuredJWT.decode(rawToken);
  // ruleid: js.jwt-unverified
  const verifiedNone = jwt.verify(rawToken, secret, { algorithms: ['none'] });
  return React.createElement(
    'pre',
    null,
    JSON.stringify({ claims, fallback, legacyDefault, legacyNamed, unsecured, verifiedNone }),
  );
}
