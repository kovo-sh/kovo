// What a service of the lab gives out and reads again itself: sealed with a key of its own (AES-256-GCM), for one purpose, so that
// a text made for one is worth nothing for another.
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { fromBase64Url } from './jwt.mjs'

/** @param {Buffer} key @param {string} purpose @param {unknown} value */
export function seal(key, purpose, value) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 }).setAAD(Buffer.from(purpose))
  const sealed = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()])
  return Buffer.concat([iv, cipher.getAuthTag(), sealed]).toString('base64url')
}

/** @param {Buffer} key @param {string} purpose @param {string} text @returns {any} null for anything {@link seal} did not make */
export function unseal(key, purpose, text) {
  const bytes = fromBase64Url(text)
  if (bytes === null || bytes.length < 28) return null
  const opener = createDecipheriv('aes-256-gcm', key, bytes.subarray(0, 12), { authTagLength: 16 })
  opener.setAAD(Buffer.from(purpose)).setAuthTag(bytes.subarray(12, 28))
  try {
    return JSON.parse(Buffer.concat([opener.update(bytes.subarray(28)), opener.final()]).toString('utf8'))
  } catch {
    return null
  }
}
