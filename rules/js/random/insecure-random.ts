import { randomBytes, randomInt, randomUUID } from 'node:crypto';

export class AuthService {
  // ruleid: js.insecure-random
  #secret = Math.random().toString(36).slice(2);

  rotate(): string {
    // ruleid: js.insecure-random
    this.#secret = Math.random().toString(36).slice(2);
    return this.#secret;
  }

  issueVerificationCode(): string {
    // ruleid: js.insecure-random
    return String(Math.floor(100000 + Math.random() * 900000));
  }

  createInviteToken(): string {
    // ruleid: js.insecure-random
    const inviteToken: string = Math.random().toString(36).slice(2);
    return inviteToken;
  }

  buildCsrfState(): { csrfState: string; jti: string } {
    return {
      // ruleid: js.insecure-random
      csrfState: Math.random().toString(36).slice(2),
      // ruleid: js.insecure-random
      jti: Math.random().toString(16).slice(2),
    };
  }

  generateSecureToken(): string {
    // ok: js.insecure-random
    const token: string = randomBytes(32).toString('base64url');
    return token;
  }

  generateSecureOtp(): string {
    // ok: js.insecure-random
    return String(randomInt(100000, 1000000));
  }

  generateSecureSessionId(): string {
    // ok: js.insecure-random
    return randomUUID();
  }
}

export function generateBrowserNonce(): string {
  const bytes = new Uint8Array(16);
  // ok: js.insecure-random
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function pickAnimationJitter(maxMs: number): number {
  // ok: js.insecure-random
  return Math.random() * maxMs;
}
