// Pure JS zero-dependency core for Obsidian VaultGuard (works in Node & Obsidian Electron/Mobile WebCrypto)

const PLACEHOLDER_RE = /(example|sample|dummy|your_key|replace_me|placeholder|redacted|\*{4,}|•{4,})/i;

const RULES = [
  { id: 'aws-key', label: 'AWS Access Key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'stripe-live', label: 'Stripe Live Key', regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g },
  { id: 'openai-key', label: 'OpenAI API Key', regex: /\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b/g },
  { id: 'github-pat', label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs)_[0-9a-zA-Z]{30,}\b/g },
  { id: 'db-uri', label: 'Database URI', regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+?:[^@\s"']+@[^\s"']+/gi },
  { id: 'jwt', label: 'JWT Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { id: 'private-key', label: 'Private Key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
];

function maskStr(s) {
  if (!s || s.length <= 8) return '••••••••';
  return `${s.slice(0, 4)}••••${s.slice(-4)}`;
}

function scanMarkdownSecrets(md) {
  const text = String(md || '');
  const hits = [];
  const seen = new Set();
  for (const r of RULES) {
    r.regex.lastIndex = 0;
    let m;
    while ((m = r.regex.exec(text)) !== null) {
      const val = m[0];
      if (PLACEHOLDER_RE.test(val) || seen.has(val)) continue;
      seen.add(val);
      hits.push({ ruleId: r.id, label: r.label, raw: val, masked: maskStr(val) });
    }
  }
  return hits;
}

function redactMarkdown(md) {
  const hits = scanMarkdownSecrets(md);
  let out = String(md || '');
  let count = 0;
  for (const h of hits) {
    const esc = h.raw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(esc, 'g');
    const matches = out.match(re);
    if (matches) {
      out = out.replace(re, `[REDACTED:${h.ruleId}]`);
      count += matches.length;
    }
  }
  return { text: out, count, hits };
}

function bytesToB64(bytes) {
  if (typeof Buffer !== 'undefined') return Buffer.from(bytes).toString('base64');
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(b64, 'base64'));
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function deriveKey(passphrase, salt, cryptoObj) {
  const enc = new TextEncoder();
  const baseKey = await cryptoObj.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return cryptoObj.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptBlock(plaintext, passphrase, cryptoObj = globalThis.crypto) {
  const salt = cryptoObj.getRandomValues(new Uint8Array(16));
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt, cryptoObj);
  const cipherBuf = await cryptoObj.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(String(plaintext))
  );
  const payload = JSON.stringify({
    v: 1,
    s: bytesToB64(salt),
    i: bytesToB64(iv),
    c: bytesToB64(new Uint8Array(cipherBuf)),
  });
  return `<!--VAULTGUARD:${bytesToB64(new TextEncoder().encode(payload))}-->`;
}

async function decryptBlock(wrapped, passphrase, cryptoObj = globalThis.crypto) {
  const m = String(wrapped || '').match(/<!--VAULTGUARD:([A-Za-z0-9+/=]+)-->/);
  if (!m) throw new Error('No VaultGuard encrypted block found in selection.');
  const jsonStr = new TextDecoder().decode(b64ToBytes(m[1]));
  const parsed = JSON.parse(jsonStr);
  const salt = b64ToBytes(parsed.s);
  const iv = b64ToBytes(parsed.i);
  const cipher = b64ToBytes(parsed.c);
  const key = await deriveKey(passphrase, salt, cryptoObj);
  const plainBuf = await cryptoObj.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
  return new TextDecoder().decode(plainBuf);
}

module.exports = {
  scanMarkdownSecrets,
  redactMarkdown,
  encryptBlock,
  decryptBlock,
};
