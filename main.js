/* VaultGuard — Obsidian Community Plugin (Zero Dependencies) */
'use strict';

const obsidian = require('obsidian');
const POLAR_ORG_ID = '851767e0-8e67-4d0e-aa95-508a41d0eb48';
const PRO_CHECKOUT_URL = 'https://buy.polar.sh/polar_cl_bvyy52UcAZfsUzJOFNPJmvsxYfc5XuAdnyeDZ34v3jv';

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
  return !s || s.length <= 8 ? '••••••••' : `${s.slice(0, 4)}••••${s.slice(-4)}`;
}
function scanMarkdownSecrets(md) {
  const text = String(md || '');
  const hits = [];
  const seen = new Set();
  for (const r of RULES) {
    r.regex.lastIndex = 0;
    let m;
    while ((m = r.regex.exec(text)) !== null) {
      if (PLACEHOLDER_RE.test(m[0]) || seen.has(m[0])) continue;
      seen.add(m[0]);
      hits.push({ ruleId: r.id, label: r.label, raw: m[0], masked: maskStr(m[0]) });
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
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function deriveKey(passphrase, salt) {
  const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function encryptBlock(plaintext, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(String(plaintext)));
  const payload = JSON.stringify({ v: 1, s: bytesToB64(salt), i: bytesToB64(iv), c: bytesToB64(new Uint8Array(cipherBuf)) });
  return `<!--VAULTGUARD:${bytesToB64(new TextEncoder().encode(payload))}-->`;
}
async function decryptBlock(wrapped, passphrase) {
  const m = String(wrapped || '').match(/<!--VAULTGUARD:([A-Za-z0-9+/=]+)-->/);
  if (!m) throw new Error('No VaultGuard encrypted block found in selection.');
  const parsed = JSON.parse(new TextDecoder().decode(b64ToBytes(m[1])));
  const key = await deriveKey(passphrase, b64ToBytes(parsed.s));
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64ToBytes(parsed.i) }, key, b64ToBytes(parsed.c));
  return new TextDecoder().decode(plainBuf);
}

class PassphraseModal extends obsidian.Modal {
  constructor(app, title, onSubmit) {
    super(app);
    this.titleText = title;
    this.onSubmit = onSubmit;
  }
  onOpen() {
    const { contentEl } = this;
    contentEl.addClass('vaultguard-modal');
    contentEl.createEl('h3', { text: this.titleText });
    const input = contentEl.createEl('input', { type: 'password', placeholder: 'Enter passphrase (never saved)' });
    input.style.width = '100%';
    input.style.marginBottom = '12px';
    const btn = contentEl.createEl('button', { text: 'Confirm', cls: 'mod-cta' });
    btn.onclick = () => {
      const val = input.value;
      this.close();
      if (val) this.onSubmit(val);
    };
    input.focus();
  }
}

class VaultGuardSettingTab extends obsidian.PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
  }
  display() {
    const { containerEl } = this;
    containerEl.empty();
    containerEl.createEl('h2', { text: 'VaultGuard — Secret Masker & Local Encryption' });
    new obsidian.Setting(containerEl)
      .setName('Pro License Status')
      .setDesc(this.plugin.settings.proActive ? 'Active (AES-256-GCM encryption + Vault Audit unlocked forever)' : `Free tier active. Upgrade ($9 Lifetime) at ${PRO_CHECKOUT_URL}`)
      .addText((t) =>
        t.setPlaceholder('VAULTG-XXXX-XXXX-XXXX')
          .setValue(this.plugin.settings.licenseKey || '')
          .onChange((v) => { this.plugin.settings.licenseKey = v.trim(); })
      )
      .addButton((b) =>
        b.setButtonText('Validate Key').setCta().onClick(async () => {
          const ok = await this.plugin.validateProKey(this.plugin.settings.licenseKey);
          new obsidian.Notice(ok ? 'VaultGuard Pro activated!' : 'Invalid Polar license key.');
          this.display();
        })
      );
  }
}

class VaultGuardPlugin extends obsidian.Plugin {
  async onload() {
    this.settings = Object.assign({ proActive: false, licenseKey: '' }, await this.loadData());
    this.addSettingTab(new VaultGuardSettingTab(this.app, this));

    this.addCommand({
      id: 'scan-current-note',
      name: 'Scan current note for leaked secrets',
      editorCallback: (editor) => {
        const hits = scanMarkdownSecrets(editor.getValue());
        if (!hits.length) {
          new obsidian.Notice('VaultGuard: Clean note — 0 leaked secrets found.');
        } else {
          new obsidian.Notice(`VaultGuard: Found ${hits.length} secret(s): ${hits.map((h) => h.label).join(', ')}`);
        }
      },
    });

    this.addCommand({
      id: 'redact-current-note',
      name: '1-Click redact all leaked secrets in current note',
      editorCallback: (editor) => {
        const res = redactMarkdown(editor.getValue());
        if (!res.count) {
          new obsidian.Notice('VaultGuard: No secrets found to redact.');
          return;
        }
        editor.setValue(res.text);
        new obsidian.Notice(`VaultGuard: Redacted ${res.count} secret(s) safely.`);
      },
    });

    this.addCommand({
      id: 'encrypt-selection',
      name: 'Encrypt selected text locally (AES-256-GCM, Pro)',
      editorCallback: (editor) => {
        if (!this.settings.proActive) {
          new obsidian.Notice(`AES-256-GCM Encryption is a VaultGuard Pro feature ($9 Lifetime): ${PRO_CHECKOUT_URL}`);
          return;
        }
        const sel = editor.getSelection();
        if (!sel) { new obsidian.Notice('Select text to encrypt first.'); return; }
        new PassphraseModal(this.app, 'VaultGuard Pro — Encrypt Selection (AES-256-GCM)', async (pass) => {
          try {
            const wrapped = await encryptBlock(sel, pass);
            editor.replaceSelection(wrapped);
            new obsidian.Notice('Selection encrypted locally with AES-256-GCM.');
          } catch (e) {
            new obsidian.Notice('Encryption failed: ' + e.message);
          }
        }).open();
      },
    });

    this.addCommand({
      id: 'decrypt-selection',
      name: 'Decrypt selected VaultGuard block (Pro)',
      editorCallback: (editor) => {
        if (!this.settings.proActive) {
          new obsidian.Notice(`AES-256-GCM Decryption is a VaultGuard Pro feature ($9 Lifetime): ${PRO_CHECKOUT_URL}`);
          return;
        }
        const sel = editor.getSelection();
        new PassphraseModal(this.app, 'VaultGuard Pro — Decrypt Block', async (pass) => {
          try {
            const plain = await decryptBlock(sel, pass);
            editor.replaceSelection(plain);
            new obsidian.Notice('Decrypted cleanly.');
          } catch (_) {
            new obsidian.Notice('Wrong passphrase or invalid VaultGuard block.');
          }
        }).open();
      },
    });

    this.addCommand({
      id: 'audit-vault',
      name: 'Audit entire vault for leaked secrets (Pro)',
      callback: async () => {
        if (!this.settings.proActive) {
          new obsidian.Notice(`Vault-wide Secret Audit is a VaultGuard Pro feature ($9 Lifetime): ${PRO_CHECKOUT_URL}`);
          return;
        }
        const files = this.app.vault.getMarkdownFiles();
        let total = 0;
        let riskyFiles = 0;
        for (const f of files) {
          const hits = scanMarkdownSecrets(await this.app.vault.cachedRead(f));
          if (hits.length) {
            riskyFiles++;
            total += hits.length;
          }
        }
        new obsidian.Notice(`VaultGuard Audit: ${total} secret(s) across ${riskyFiles}/${files.length} note(s).`);
      },
    });
  }

  async validateProKey(key) {
    if (!key || key.length < 8) return false;
    try {
      const res = await obsidian.requestUrl({
        url: 'https://api.polar.sh/v1/customer-portal/license-keys/validate',
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ key, organization_id: POLAR_ORG_ID }),
        throw: false,
      });
      if (res.status >= 200 && res.status < 300 && res.json && res.json.id) {
        this.settings.proActive = true;
        this.settings.licenseKey = key;
        await this.saveData(this.settings);
        return true;
      }
    } catch (_) {}
    return false;
  }
}

module.exports = VaultGuardPlugin;
