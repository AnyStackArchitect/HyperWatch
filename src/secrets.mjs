// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const dataDir = process.env.HYPERWATCH_DATA_DIR || path.resolve('data');
fs.mkdirSync(dataDir, {recursive: true});
const keyPath = path.join(dataDir, '.secret-key');

function getKey() {
  if (process.env.HYPERWATCH_SECRET_KEY) {
    return crypto.createHash('sha256').update(process.env.HYPERWATCH_SECRET_KEY).digest();
  }
  if (fs.existsSync(keyPath)) {
    const key = fs.readFileSync(keyPath);
    if (key.length !== 32) throw new Error('HyperWatch secret key file is invalid');
    return key;
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, key, {mode: 0o600});
  return key;
}

export function protect(value) {
  if (!value) return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(String(value), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ciphertext]).toString('base64');
}

export function unprotect(token) {
  if (!token) return '';
  try {
    const buffer = Buffer.from(token, 'base64');
    if (buffer.length < 29) throw new Error('ciphertext is too short');
    const iv = buffer.subarray(0, 12);
    const tag = buffer.subarray(12, 28);
    const ciphertext = buffer.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', getKey(), iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch (error) {
    throw new Error(`HyperWatch could not decrypt a stored secret. The secret key may have changed or the credential data may be corrupt: ${error.message}`);
  }
}
