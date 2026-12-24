// The fake's objects, held in memory for the life of the container (as Emulate holds its own data): buckets, objects
// with the headers S3 keeps for them, multipart uploads, and S3's list order and paging.
import { createHash, randomBytes } from 'node:crypto'

/**
 * @typedef {{ bytes: Buffer, etag: string, modified: number, headers: Record<string, string>, publicRead: boolean }}
 *   StoredObject `etag` without quotes; `headers`: Content-Type, Cache-Control and the like, and `x-amz-meta-*`
 * @typedef {Pick<StoredObject, 'headers' | 'publicRead'>} ObjectSettings
 * @typedef {{ key: string, settings: ObjectSettings, parts: Map<number, { bytes: Buffer, etag: string, modified: number }> }}
 *   Upload
 * @typedef {{ name: string, created: number, publicRead: boolean, objects: Map<string, StoredObject>,
 *   uploads: Map<string, Upload> }} Bucket
 * @typedef {{ prefix: string, delimiter: string, after: string, max: number }} ListQuery `after`: the last key or
 *   common prefix already listed ('' from the start)
 * @typedef {{ entries: ({ kind: 'object', key: string, object: StoredObject } | { kind: 'prefix', prefix: string })[],
 *   next: string | null }} ListPage `next`: the `after` of the next page, null on the last one
 */

/** S3's own limit: every part but the last holds at least 5 MiB. */
const MIN_PART_BYTES = 5 * 1024 * 1024

const md5 = data => createHash('md5').update(data).digest()
/** S3 lists keys in UTF-8 byte order. */
const byteOrder = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))

/** @param {string} name @param {boolean} publicRead @param {number} now @returns {Bucket} */
export const newBucket = (name, publicRead, now) => ({ name, created: now, publicRead, objects: new Map(), uploads: new Map() })

/** @param {Bucket} bucket @param {string} key @param {Buffer} bytes @param {ObjectSettings} settings @param {number} now */
export function putObject(bucket, key, bytes, settings, now) {
  const object = { bytes, etag: md5(bytes).toString('hex'), modified: now, ...settings }
  bucket.objects.set(key, object)
  return object
}

/** @param {Bucket} bucket @param {string} key @param {ObjectSettings} settings @returns {string} the upload id */
export function startUpload(bucket, key, settings) {
  const id = randomBytes(24).toString('hex')
  bucket.uploads.set(id, { key, settings, parts: new Map() })
  return id
}

/** @param {Upload} upload @param {number} number @param {Buffer} bytes @param {number} now */
export function putPart(upload, number, bytes, now) {
  const part = { bytes, etag: md5(bytes).toString('hex'), modified: now }
  upload.parts.set(number, part)
  return part
}

/**
 * Join the listed parts into the object, as S3 does: ascending part numbers, each ETag the part's own.
 * @param {Bucket} bucket @param {string} id @param {{ number: number, etag: string }[]} listed @param {number} now
 * @returns {{ kind: 'completed', object: StoredObject }
 *   | { kind: 'invalid', code: 'MalformedXML' | 'InvalidPart' | 'InvalidPartOrder' | 'EntityTooSmall' }}
 */
export function completeUpload(bucket, id, listed, now) {
  const upload = bucket.uploads.get(id)
  if (upload === undefined || listed.length === 0) return { kind: 'invalid', code: 'MalformedXML' }
  if (listed.some(({ number }, i) => i > 0 && number <= listed[i - 1].number)) return { kind: 'invalid', code: 'InvalidPartOrder' }
  const parts = []
  for (const [i, { number, etag }] of listed.entries()) {
    const part = upload.parts.get(number)
    if (part === undefined || part.etag !== etag) return { kind: 'invalid', code: 'InvalidPart' }
    if (i < listed.length - 1 && part.bytes.length < MIN_PART_BYTES) return { kind: 'invalid', code: 'EntityTooSmall' }
    parts.push(part)
  }
  const etag = `${md5(Buffer.concat(parts.map(p => Buffer.from(p.etag, 'hex')))).toString('hex')}-${parts.length}`
  const object = { bytes: Buffer.concat(parts.map(p => p.bytes)), etag, modified: now, ...upload.settings }
  bucket.objects.set(upload.key, object)
  bucket.uploads.delete(id)
  return { kind: 'completed', object }
}

/** One page of a bucket listing. @param {Bucket} bucket @param {ListQuery} query @returns {ListPage} */
export function listObjects(bucket, { prefix, delimiter, after, max }) {
  /** @type {ListPage['entries']} */
  const entries = []
  let last = after
  for (const key of [...bucket.objects.keys()].filter(k => k.startsWith(prefix)).sort(byteOrder)) {
    const cut = delimiter === '' ? -1 : key.indexOf(delimiter, prefix.length)
    const group = cut < 0 ? null : key.slice(0, cut + delimiter.length)
    const name = group ?? key
    // A page ends on a key or a whole common prefix, so whatever sorts up to it (or folds into it) was listed.
    if (last !== '' && byteOrder(name, last) <= 0) continue
    if (entries.length >= max) return { entries, next: max === 0 ? null : last }
    const object = /** @type {StoredObject} */ (bucket.objects.get(key))
    entries.push(group === null ? { kind: 'object', key, object } : { kind: 'prefix', prefix: group })
    last = name
  }
  return { entries, next: null }
}
