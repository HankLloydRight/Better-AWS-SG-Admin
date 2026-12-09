// Passkey ceremonies for the page. The server sends binary values (challenge,
// ids) as base64url; the browser API wants ArrayBuffers, and back again.

const b64d = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)).buffer;
const b64e = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function passkeysSupported() {
  return !!(window.PublicKeyCredential && navigator.credentials);
}

/** Signs in with a registered passkey. `api` is the page's API caller. */
export async function signIn(api) {
  const o = await api('login-options', { body: {} });
  const pk = o.publicKey;
  pk.challenge = b64d(pk.challenge);
  for (const c of pk.allowCredentials || []) c.id = b64d(c.id);
  const cred = await navigator.credentials.get({ publicKey: pk });
  if (!cred) throw new Error('No passkey was chosen.');
  const r = cred.response;
  return api('login-finish', {
    body: {
      challengeId: o.challengeId,
      id: b64e(cred.rawId),
      clientDataJSON: b64e(r.clientDataJSON),
      authenticatorData: b64e(r.authenticatorData),
      signature: b64e(r.signature),
    },
  });
}

/** Registers a new passkey with a one-time token from bin/passkey.php add. */
export async function enroll(api, token) {
  const o = await api('enroll-options', { body: { token } });
  const pk = o.publicKey;
  pk.challenge = b64d(pk.challenge);
  pk.user.id = b64d(pk.user.id);
  for (const c of pk.excludeCredentials || []) c.id = b64d(c.id);
  const cred = await navigator.credentials.create({ publicKey: pk });
  if (!cred) throw new Error('No passkey was created.');
  const res = await api('enroll-finish', {
    body: {
      token,
      challengeId: o.challengeId,
      clientDataJSON: b64e(cred.response.clientDataJSON),
      attestationObject: b64e(cred.response.attestationObject),
    },
  });
  return { ...res, name: o.name };
}

/** A readable message for errors from the browser's passkey prompt. */
export function passkeyError(e) {
  switch (e?.name) {
    case 'NotAllowedError': return 'The passkey prompt was cancelled or timed out.';
    case 'InvalidStateError': return 'This password manager already holds a passkey for this site.';
    case 'SecurityError': return 'The browser refused: this page must be opened at its own https address.';
    default: return e?.message || String(e);
  }
}
