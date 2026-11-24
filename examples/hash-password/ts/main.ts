// Task `hash-password`: store a password, then check login attempts against it (TypeScript).
//
// The same scenario as examples/hash-password/rust/main.rs. The stored value is an ASCII PHC
// string that holds the salt and the costs.
//
// Secrets: the passwords are Uint8Array copies overwritten with fill(0) before the program ends;
// nothing secret is printed. A password is never compared, only passed to passwordVerify. The
// stored string is not secret, so checking its prefix is fine.
import init, * as lc from 'lunecrypto';

await init();

const encoder = new TextEncoder();

function check(condition: boolean, what: string): void {
  if (!condition) {
    throw new Error(`hash-password: ${what}`);
  }
}

/** Runs `f` and returns the code of the LunecryptoError it throws; fails if it does not throw. */
function codeOf(f: () => unknown): number {
  try {
    f();
  } catch (error) {
    const { name, code } = error as { name: string; code: number };
    check(name === 'LunecryptoError', `the error is named ${name}, expected LunecryptoError`);
    return code;
  }
  throw new Error('hash-password: expected a LunecryptoError, but the call succeeded');
}

const attempt = encoder.encode('correct horse battery staple'); // from a form field, in real code
const wrong = encoder.encode('Correct horse battery staple');
try {
  // At sign-up: hash, and store the returned string (ASCII) with the user record.
  const stored = lc.passwordHash(attempt);
  check(stored.startsWith('$argon2id$v=19$m=19456,t=2,p=1$'), 'unexpected PHC string');

  // At login: verify the attempt against the stored string (it throws if it does not match).
  lc.passwordVerify(attempt, stored);
  check(
    codeOf(() => lc.passwordVerify(wrong, stored)) === lc.ErrorCode.Rejected,
    'a wrong password must be Rejected',
  );

  // A stored string that is malformed, another algorithm or too costly is refused the same
  // way, before any hashing.
  const argon2i = stored.replace('$argon2id$', '$argon2i$');
  check(
    codeOf(() => lc.passwordVerify(attempt, argon2i)) === lc.ErrorCode.Rejected,
    'another algorithm must be Rejected',
  );
  console.log('hash-password: ok');
} finally {
  attempt.fill(0);
  wrong.fill(0);
}
