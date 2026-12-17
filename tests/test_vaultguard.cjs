const assert = require('assert');
const { webcrypto } = require('crypto');
const { scanMarkdownSecrets, redactMarkdown, encryptBlock, decryptBlock } = require('../src/core');

(async () => {
  const aws = 'AKIA' + 'Z9X8C7V6B5N4M3K2';
  const note = `# Prod Notes\nAWS=${aws}\nExample=AKIAIOSFODNN7EXAMPLE\n`;
  const hits = scanMarkdownSecrets(note);
  assert.strictEqual(hits.length, 1);
  assert.strictEqual(hits[0].ruleId, 'aws-key');

  const red = redactMarkdown(note);
  assert.strictEqual(red.count, 1);
  assert.ok(red.text.includes('[REDACTED:aws-key]') && !red.text.includes(aws));

  const secretText = 'My super private recovery phrase 2026';
  const wrapped = await encryptBlock(secretText, 'strong-pass-123', webcrypto);
  assert.ok(wrapped.startsWith('<!--VAULTGUARD:') && wrapped.endsWith('-->'));
  const plain = await decryptBlock(wrapped, 'strong-pass-123', webcrypto);
  assert.strictEqual(plain, secretText);

  let failedWrongPass = false;
  try {
    await decryptBlock(wrapped, 'wrong-pass', webcrypto);
  } catch (_) {
    failedWrongPass = true;
  }
  assert.strictEqual(failedWrongPass, true);

  console.log('VAULTGUARD_OBSIDIAN_ALL_TESTS_PASSED');
})();
