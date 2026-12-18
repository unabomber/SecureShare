// Optional passkey protection of the recipient's vault using the WebAuthn PRF extension.
// The passkey never leaves the authenticator; its PRF output is turned into an AES key
// that wraps the vault stored in this browser's localStorage. If PRF is unsupported the
// caller falls back to the passphrase-protected recovery file.
import { b64u, rand, keyFromPrf, sealVault, openVault } from './crypto.js';

const CRED_KEY = 'sealdrop:pk:cred';
const PREFIX = 'sealdrop:pk:';
const storeKey = (dropId) => `${PREFIX}${dropId}`;

export const passkeySupported = () => !!(globalThis.PublicKeyCredential && navigator.credentials);

export function pruneExpiredPasskeyVaults(nowSec = Math.floor(Date.now() / 1000)) {
  try {
    const toDelete = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k || !k.startsWith(PREFIX) || k === CRED_KEY) continue;
      try {
        const rec = JSON.parse(localStorage.getItem(k) || 'null');
        if (!rec || (typeof rec.expiresAt === 'number' && rec.expiresAt <= nowSec)) toDelete.push(k);
      } catch {
        toDelete.push(k);
      }
    }
    for (const k of toDelete) localStorage.removeItem(k);
  } catch {}
}

export function hasPasskeyVault(dropId) {
  pruneExpiredPasskeyVaults();
  try {
    return !!localStorage.getItem(storeKey(dropId));
  } catch {
    return false;
  }
}

async function prfAssertion(credId, salt) {
  const cred = await navigator.credentials.get({
    publicKey: {
      challenge: rand(32),
      allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: salt } } },
    },
  });
  const out = cred.getClientExtensionResults().prf?.results?.first;
  if (!out) throw new Error('This passkey or browser does not support the PRF extension.');
  return new Uint8Array(out);
}

async function createDevicePasskey(salt) {
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Sealdrop' },
      user: { id: rand(16), name: 'sealdrop-device', displayName: 'Sealdrop (this device)' },
      challenge: rand(32),
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: { eval: { first: salt } } },
    },
  });
  const credId = new Uint8Array(cred.rawId);
  // Many authenticators only return PRF output on assertion, not creation.
  const created = cred.getClientExtensionResults().prf?.results?.first;
  const prf = created ? new Uint8Array(created) : await prfAssertion(credId, salt);
  try {
    localStorage.setItem(CRED_KEY, b64u.enc(credId));
  } catch {}
  return { credId, prf };
}

export async function protectWithPasskey(vault) {
  pruneExpiredPasskeyVaults();
  const salt = rand(32);
  let credId = null;
  let prf = null;
  let stored = null;
  try {
    stored = localStorage.getItem(CRED_KEY);
  } catch {}

  if (stored) {
    try {
      credId = b64u.dec(stored);
      prf = await prfAssertion(credId, salt);
    } catch (e) {
      if (e?.name === 'AbortError' || e?.name === 'NotAllowedError') throw e;
      credId = null;
      prf = null;
      try {
        localStorage.removeItem(CRED_KEY);
      } catch {}
    }
  }

  if (!prf) {
    ({ credId, prf } = await createDevicePasskey(salt));
  }

  const sealed = await sealVault(vault, await keyFromPrf(prf));
  try {
    localStorage.setItem(
      storeKey(vault.dropId),
      JSON.stringify({ credId: b64u.enc(credId), salt: b64u.enc(salt), expiresAt: vault.expiresAt, ...sealed }),
    );
  } catch {
    throw new Error('Could not save passkey vault in browser storage.');
  }
}

export async function unlockWithPasskey(dropId) {
  let rec = null;
  try {
    rec = JSON.parse(localStorage.getItem(storeKey(dropId)) || 'null');
  } catch {}
  if (!rec) throw new Error('No passkey-protected key for this drop in this browser.');
  const prf = await prfAssertion(b64u.dec(rec.credId), b64u.dec(rec.salt));
  return openVault(rec, await keyFromPrf(prf));
}

export function forgetPasskeyVault(dropId) {
  try {
    localStorage.removeItem(storeKey(dropId));
  } catch {}
}
