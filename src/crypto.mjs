import { createCipheriv, createDecipheriv, createHash, createHmac, pbkdf2 as nodePbkdf2, randomBytes, scrypt as nodeScrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(nodeScrypt);
const pbkdf2 = promisify(nodePbkdf2);

export const pinWrapIterations = 310000;

export function deriveBookStorageKey(secret) {
  return createHmac('sha256', secret).update('learnly:book-pages:v1').digest();
}

export function encryptAesGcm(plaintext, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([iv, encrypted, cipher.getAuthTag()]);
}

export function decryptAesGcm(envelope, key) {
  if (!Buffer.isBuffer(envelope) || envelope.length < 28) throw new Error('Invalid encrypted book data.');
  const iv = envelope.subarray(0, 12);
  const tag = envelope.subarray(envelope.length - 16);
  const ciphertext = envelope.subarray(12, envelope.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export async function derivePinWrapKey(pin, saltHex) {
  return pbkdf2(String(pin), Buffer.from(saltHex, 'hex'), pinWrapIterations, 32, 'sha256');
}

export function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}

export function hashToken(value) {
  return createHash('sha256').update(value).digest('hex');
}

export async function hashSecret(value, salt = randomBytes(16).toString('hex')) {
  const key = await scrypt(value, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return { salt, hash: Buffer.from(key).toString('hex') };
}

export async function verifySecret(value, salt, expectedHex) {
  if (!salt || !expectedHex || !/^[0-9a-f]{128}$/i.test(expectedHex)) return false;
  const candidate = await scrypt(value, salt, 64, { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return timingSafeEqual(Buffer.from(candidate), Buffer.from(expectedHex, 'hex'));
}

export function secureTextEqual(left, right) {
  const a = Buffer.from(String(left ?? ''));
  const b = Buffer.from(String(right ?? ''));
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function paystackSignatureValid(rawBody, signature, legacySecret, webhookSecret) {
  if (!Buffer.isBuffer(rawBody) || typeof signature !== 'string') return false;
  if (signature.includes('t=') && signature.includes('v1=')) {
    const pieces = signature.split(',').map(part => part.trim());
    const timestamp = pieces.find(part => part.startsWith('t='))?.slice(2);
    const timestampNumber = Number(timestamp);
    if (!Number.isInteger(timestampNumber) || Math.abs(Date.now() / 1000 - timestampNumber) > 300) return false;
    const signedValues = pieces.filter(part => part.startsWith('v1=')).map(part => part.slice(3));
    if (!webhookSecret || signedValues.length === 0) return false;
    const expected = createHmac('sha512', webhookSecret).update(`${timestamp}.`).update(rawBody).digest();
    return signedValues.some(value => {
      const signatureHex = value.split(':').at(-1);
      if (!/^[0-9a-f]{128}$/i.test(signatureHex || '')) return false;
      return timingSafeEqual(expected, Buffer.from(signatureHex, 'hex'));
    });
  }
  if (!legacySecret || !/^[0-9a-f]{128}$/i.test(signature)) return false;
  const expected = createHmac('sha512', legacySecret).update(rawBody).digest();
  return timingSafeEqual(expected, Buffer.from(signature, 'hex'));
}
