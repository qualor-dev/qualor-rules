import React from 'react';
import { cookies } from 'next/headers';
import jwt, { decode as namedDecode } from 'jsonwebtoken';
import * as jose from 'jose';
import { decodeJwt } from 'jose/util/decode_jwt';

// Next.js App Router React Server Component importing server APIs (`next/headers`):
// unverified JWT decoding MUST still be reported even though `'react'` is imported.
export async function AdminPanel() {
  const token = (await cookies()).get('session')?.value || '';
  // ruleid: js.jwt-unverified
  const rootClaims = jose.decodeJwt(token);
  // ruleid: js.jwt-unverified
  const subpathClaims = decodeJwt(token);
  // ruleid: js.jwt-unverified
  const defaultClaims = jwt.decode(token);
  // ruleid: js.jwt-unverified
  const namedClaims = namedDecode(token);

  const isAdmin =
    rootClaims.role === 'admin' ||
    subpathClaims.role === 'admin' ||
    defaultClaims?.role === 'admin' ||
    namedClaims?.role === 'admin';
  return React.createElement('div', null, isAdmin ? 'admin' : 'guest');
}

export async function SafeAdminPanel({ jwks }) {
  const token = (await cookies()).get('session')?.value || '';
  // ok: js.jwt-unverified
  const verified = await jose.jwtVerify(token, jwks);
  return React.createElement('div', null, verified.payload.role === 'admin' ? 'admin' : 'guest');
}
