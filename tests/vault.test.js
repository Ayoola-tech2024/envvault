import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

import { encrypt, decrypt, hashPassword, verifyPassword } from '../src/crypto.js';
import {
  initVault,
  setSecret,
  getSecret,
  listSecrets,
  deleteSecret,
  exportSecrets,
  getDecryptedEnv,
  auditSecurity,
  VAULT_FILE,
} from '../src/vault.js';

test('Crypto Module - Encryption & Decryption Roundtrip', () => {
  const secret = 'postgres://admin:secret123@localhost:5432/mydb';
  const masterPassword = 'super-secret-password-123';

  const encrypted = encrypt(secret, masterPassword);
  assert.ok(typeof encrypted === 'string');
  assert.ok(encrypted.includes('ciphertext'));

  const decrypted = decrypt(encrypted, masterPassword);
  assert.equal(decrypted, secret);
});

test('Crypto Module - Rejects Decryption with Wrong Password', () => {
  const secret = 'API_KEY_998877';
  const masterPassword = 'correct-password';
  const wrongPassword = 'wrong-password';

  const encrypted = encrypt(secret, masterPassword);
  assert.throws(
    () => decrypt(encrypted, wrongPassword),
    /Authentication failed/
  );
});

test('Crypto Module - Password Hashing & Verification', () => {
  const password = 'my-vault-pass';
  const hash = hashPassword(password);

  assert.ok(verifyPassword(password, hash));
  assert.equal(verifyPassword('incorrect-pass', hash), false);
});

test('Vault Storage Lifecycle Integration', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-test-'));
  const masterPassword = 'test-master-password';

  try {
    // 1. Init
    const vaultPath = initVault(masterPassword, tempDir);
    assert.ok(fs.existsSync(vaultPath));

    // 2. Set
    setSecret('DATABASE_URL', 'postgres://localhost:5432/db', masterPassword, tempDir);
    setSecret('PORT', '3000', masterPassword, tempDir);

    // 3. Get
    const dbUrl = getSecret('DATABASE_URL', masterPassword, tempDir);
    assert.equal(dbUrl, 'postgres://localhost:5432/db');

    // 4. List
    const secrets = listSecrets(masterPassword, tempDir);
    assert.equal(secrets.length, 2);
    assert.equal(secrets[0].key, 'DATABASE_URL');

    // 5. Decrypted Env
    const envObj = getDecryptedEnv(masterPassword, tempDir);
    assert.deepEqual(envObj, {
      DATABASE_URL: 'postgres://localhost:5432/db',
      PORT: '3000',
    });

    // 6. Exports
    const envExport = exportSecrets('env', masterPassword, tempDir);
    assert.ok(envExport.includes('DATABASE_URL=postgres://localhost:5432/db'));

    const jsonExport = exportSecrets('json', masterPassword, tempDir);
    assert.ok(jsonExport.includes('"PORT": "3000"'));

    const ghExport = exportSecrets('github-actions', masterPassword, tempDir);
    assert.ok(ghExport.includes('echo "::add-mask::3000"'));

    // 7. Delete
    deleteSecret('PORT', masterPassword, tempDir);
    const updatedSecrets = listSecrets(masterPassword, tempDir);
    assert.equal(updatedSecrets.length, 1);
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Security Audit Feature', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-audit-test-'));
  try {
    initVault('password123', tempDir);
    fs.writeFileSync(path.join(tempDir, '.env'), 'SECRET=123');

    const audit = auditSecurity(tempDir);
    assert.equal(audit.vaultExists, true);
    assert.equal(audit.isVaultGitignored, true);
    assert.equal(audit.foundUnencrypted.length, 1);
    assert.equal(audit.foundUnencrypted[0].filename, '.env');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Crypto Module - Rejects Tampered Ciphertext (GCM Integrity)', () => {
  const encrypted = JSON.parse(encrypt('TOP_SECRET_VALUE', 'master-pass'));
  // Flip one hex character in ciphertext
  const firstChar = encrypted.ciphertext[0] === 'a' ? 'b' : 'a';
  encrypted.ciphertext = firstChar + encrypted.ciphertext.slice(1);

  assert.throws(
    () => decrypt(JSON.stringify(encrypted), 'master-pass'),
    /Authentication failed/
  );
});

test('Crypto Module - Rejects Tampered AuthTag (GCM Tag Verification)', () => {
  const encrypted = JSON.parse(encrypt('TOP_SECRET_VALUE', 'master-pass'));
  const firstChar = encrypted.authTag[0] === '0' ? '1' : '0';
  encrypted.authTag = firstChar + encrypted.authTag.slice(1);

  assert.throws(
    () => decrypt(JSON.stringify(encrypted), 'master-pass'),
    /Authentication failed/
  );
});

test('Crypto Module - Rejects Tampered IV', () => {
  const encrypted = JSON.parse(encrypt('TOP_SECRET_VALUE', 'master-pass'));
  const firstChar = encrypted.iv[0] === '0' ? '1' : '0';
  encrypted.iv = firstChar + encrypted.iv.slice(1);

  assert.throws(
    () => decrypt(JSON.stringify(encrypted), 'master-pass'),
    /Authentication failed/
  );
});

test('Crypto Module - Rejects Non-JSON and Incomplete Payloads', () => {
  assert.throws(
    () => decrypt('not-valid-json{{{', 'master-pass'),
    /Invalid vault payload format/
  );
  assert.throws(
    () => decrypt(JSON.stringify({ v: 1, salt: 'abcd' }), 'master-pass'),
    /Malformed vault payload structure/
  );
});

test('Crypto Module - Input Type Validation on Encrypt & Decrypt', () => {
  assert.throws(() => encrypt(null, 'pass'), /Plaintext must be a string/);
  assert.throws(() => encrypt('secret', ''), /Password must be a non-empty string/);
  assert.throws(() => decrypt('', 'pass'), /Encrypted payload must be a JSON string/);
  assert.throws(() => decrypt('{}', ''), /Password must be a non-empty string/);
});

test('Crypto Module - Produces Unique Salt and IV per Encryption', () => {
  const first = JSON.parse(encrypt('same-secret', 'same-password'));
  const second = JSON.parse(encrypt('same-secret', 'same-password'));

  assert.notEqual(first.salt, second.salt);
  assert.notEqual(first.iv, second.iv);
  assert.notEqual(first.ciphertext, second.ciphertext);
});

test('Crypto Module - verifyPassword Handles Malformed Stored Hash Safely', () => {
  assert.equal(verifyPassword('pass', ''), false);
  assert.equal(verifyPassword('pass', null), false);
  assert.equal(verifyPassword('pass', 'no-colon-separator'), false);
});

test('Vault - Rejects Double Initialization in Same Directory', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-double-init-'));
  try {
    initVault('pass123', tempDir);
    assert.throws(
      () => initVault('pass123', tempDir),
      /already exists/
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Vault - Throws Clear Error When Reading Uninitialized Directory', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-uninit-'));
  try {
    assert.throws(
      () => getSecret('ANY_KEY', 'pass123', tempDir),
      /Run 'envvault init' first/
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Vault - Throws on Missing Key in getSecret and deleteSecret', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-missing-key-'));
  try {
    initVault('pass123', tempDir);
    assert.throws(
      () => getSecret('NON_EXISTENT', 'pass123', tempDir),
      /not found in vault/
    );
    assert.throws(
      () => deleteSecret('NON_EXISTENT', 'pass123', tempDir),
      /not found in vault/
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Vault - Escapes Special Characters in .env Export Format', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-export-escape-'));
  try {
    initVault('pass123', tempDir);
    setSecret('GREETING', 'hello "world" #1', 'pass123', tempDir);
    const exported = exportSecrets('env', 'pass123', tempDir);
    assert.equal(exported, 'GREETING="hello \\"world\\" #1"');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Vault - Masks Both Short and Long Secrets in listSecrets', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-mask-'));
  try {
    initVault('pass123', tempDir);
    setSecret('SHORT_KEY', 'abc', 'pass123', tempDir);
    setSecret('LONG_KEY', 'sk_test_1234567890abcdef', 'pass123', tempDir);
    const list = listSecrets('pass123', tempDir);
    const shortItem = list.find((i) => i.key === 'SHORT_KEY');
    const longItem = list.find((i) => i.key === 'LONG_KEY');
    assert.equal(shortItem.masked, '•••');
    assert.ok(longItem.masked.startsWith('sk_'));
    assert.ok(longItem.masked.endsWith('f'));
    assert.ok(longItem.masked.includes('•'));
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Vault - Appends .envvault to Existing .gitignore Without Duplicating', () => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'envvault-gitignore-'));
  try {
    const gitignorePath = path.join(tempDir, '.gitignore');
    fs.writeFileSync(gitignorePath, 'node_modules/\n', 'utf8');
    initVault('pass123', tempDir);
    const content = fs.readFileSync(gitignorePath, 'utf8');
    assert.ok(content.includes('node_modules/'));
    assert.ok(content.includes(VAULT_FILE));
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }
});
