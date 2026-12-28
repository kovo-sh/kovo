// The fake's objects, held in memory and saved for a restart of the lab (`packBuckets`): buckets, objects
// with the headers S3 keeps for them, their versions and delete markers, multipart uploads, and S3's list order and paging.
import { createHash, randomBytes } from 'node:crypto'

/**
 * @typedef {{ bytes: Buffer, etag: string, modified: number, headers: Record<string, string>, publicRead: boolean }}
 *   StoredObject `etag` without quotes; `headers`: Content-Type, Cache-Control and the like, and `x-amz-meta-*`
 * @typedef {Pick<StoredObject, 'headers' | 'publicRead'>} ObjectSettings
 * @typedef {{ key: string, settings: ObjectSettings, parts: Map<number, { bytes: Buffer, etag: string, modified: number }> }}
 *   Upload
 * @typedef {{ versionId: string, sequence: number }} VersionPlace `versionId`: 'null' for one stored while versioning was
 *   not enabled; `sequence`: its place in the bucket's order of writes
 * @typedef {VersionPlace & ({ kind: 'object', object: StoredObject } | { kind: 'delete_marker', modified: number })} Version
 * @typedef {{ name: string, created: number, publicRead: boolean, versioning: 'never' | 'enabled' | 'suspended',
 *   sequence: number, versions: Map<string, Version[]>, uploads: Map<string, Upload> }} Bucket `versions`: every key's,
 *   newest first and never empty; the first is the current one. `sequence`: the last one given out
 * @typedef {{ prefix: string, delimiter: string, after: string }} NameQuery `after`: the last key or common prefix already
 *   listed ('' from the start)
 * @typedef {{ kind: 'key', key: string } | { kind: 'prefix', prefix: string }} ListedName
 * @typedef {{ entries: ({ kind: 'object', key: string, object: StoredObject } | { kind: 'prefix', prefix: string })[],
 *   next: string | null }} ListPage `next`: the `after` of the next page, null on the last one
 * @typedef {{ kind: 'version', key: string, version: Version, isLatest: boolean } | { kind: 'prefix', prefix: string }}
 *   VersionEntry
 * @typedef {{ entries: VersionEntry[], next: { key: string, versionId: string | null } | null }} VersionPage `next`: the
 *   markers of the next page (no version after a common prefix), null on the last one
 */

/** S3's own limit: every part but the last holds at least 5 MiB. */
const MIN_PART_BYTES = 5 * 1024 * 1024

const md5 = data => createHash('md5').update(data).digest()
/** S3 lists keys in UTF-8 byte order. */
const byteOrder = (a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))

/** @param {string} name @param {boolean} publicRead @param {number} now @returns {Bucket} */
export const newBucket = (name, publicRead, now) =>
  ({ name, created: now, publicRead, versioning: 'never', sequence: 0, versions: new Map(), uploads: new Map() })

/**
 * The buckets with every object's bytes in `blobs` and their name in place, and back.
 * @param {Map<string, Bucket>} buckets @param {import('../keep/state-files.mjs').BlobSink} blobs
 */
export const packBuckets = (buckets, blobs) => mapBytes(buckets, bytes => blobs.put(bytes))
/** @param {any} saved @param {import('../keep/state-files.mjs').BlobSource} blobs @returns {Map<string, Bucket>} */
export const unpackBuckets = (saved, blobs) => mapBytes(saved, name => blobs.get(name))

/** A copy of the buckets with each `bytes` replaced. @param {Map<string, any>} buckets @param {(bytes: any) => any} change */
function mapBytes(buckets, change) {
  const values = (map, each) => new Map([...map].map(([key, value]) => [key, each(value)]))
  const held = holder => ({ ...holder, bytes: change(holder.bytes) })
  const version = v => (v.kind === 'object' ? { ...v, object: held(v.object) } : v)
  return values(buckets, bucket => ({
    ...bucket,
    versions: values(bucket.versions, versions => versions.map(version)),
    uploads: values(bucket.uploads, upload => ({ ...upload, parts: values(upload.parts, held) })),
  }))
}

/** The id of a version stored while versioning was not enabled. */
export const NULL_VERSION = 'null'
/** The fake's version ids: the bucket's write sequence, then random digits (S3's own are opaque text too). */
const VERSION_ID = /^[0-9a-f]{32}$/
/** Whether a version id is one this store could have given out. @param {string} id */
export const isVersionId = id => id === NULL_VERSION || VERSION_ID.test(id)

/**
 * Make a version the key's current one: a new version while versioning is enabled, else the one replacing the key's
 * `null` version. @template {{ kind: 'object', object: StoredObject } | { kind: 'delete_marker', modified: number }} T
 * @param {Bucket} bucket @param {string} key @param {T} content @returns {T & VersionPlace}
 */
function addVersion(bucket, key, content) {
  const sequence = ++bucket.sequence
  const enabled = bucket.versioning === 'enabled'
  const versionId = enabled ? sequence.toString(16).padStart(12, '0') + randomBytes(10).toString('hex') : NULL_VERSION
  const older = (bucket.versions.get(key) ?? []).filter(v => enabled || v.versionId !== NULL_VERSION)
  const version = { ...content, versionId, sequence }
  bucket.versions.set(key, [version, ...older])
  return version
}

/** @param {Bucket} bucket @param {string} key @param {Buffer} bytes @param {ObjectSettings} settings @param {number} now */
export const putObject = (bucket, key, bytes, settings, now) =>
  addVersion(bucket, key, { kind: 'object', object: { bytes, etag: md5(bytes).toString('hex'), modified: now, ...settings } })

/**
 * A key's version by id, its current one when `versionId` is undefined.
 * @param {Bucket} bucket @param {string} key @param {string} [versionId]
 */
export function findVersion(bucket, key, versionId) {
  const versions = bucket.versions.get(key) ?? []
  return versionId === undefined ? versions[0] : versions.find(v => v.versionId === versionId)
}

/** The object a plain GET reads, undefined when there is none or it is deleted. @param {Bucket} bucket @param {string} key */
export function currentObject(bucket, key) {
  const version = findVersion(bucket, key)
  return version?.kind === 'object' ? version.object : undefined
}

/**
 * Delete a key: for good in a bucket that never had versioning, else by a delete marker (also for a key never stored).
 * @param {Bucket} bucket @param {string} key @param {number} now @returns {Version | null} the marker added
 */
export function deleteObject(bucket, key, now) {
  if (bucket.versioning !== 'never') return addVersion(bucket, key, { kind: 'delete_marker', modified: now })
  bucket.versions.delete(key)
  return null
}

/** Remove one version for good. @param {Bucket} bucket @param {string} key @param {string} versionId @returns {Version | undefined} */
export function deleteVersion(bucket, key, versionId) {
  const removed = findVersion(bucket, key, versionId)
  const left = (bucket.versions.get(key) ?? []).filter(v => v !== removed)
  if (left.length > 0) bucket.versions.set(key, left)
  else bucket.versions.delete(key)
  return removed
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
 * @returns {{ kind: 'completed', version: Version & { kind: 'object' } }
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
  bucket.uploads.delete(id)
  return { kind: 'completed', version: addVersion(bucket, upload.key, { kind: 'object', object }) }
}

/** The common prefix a key is listed under, null when it is listed itself. */
const groupOf = (key, prefix, delimiter) => {
  const cut = delimiter === '' ? -1 : key.indexOf(delimiter, prefix.length)
  return cut < 0 ? null : key.slice(0, cut + delimiter.length)
}

/** The keys and common prefixes a listing shows, in S3's order. @param {string[]} keys @param {NameQuery} query */
function listedNames(keys, { prefix, delimiter, after }) {
  /** @type {ListedName[]} */
  const names = []
  let last = after
  for (const key of keys.filter(k => k.startsWith(prefix)).sort(byteOrder)) {
    const group = groupOf(key, prefix, delimiter)
    const name = group ?? key
    // A page ends on a key or a whole common prefix, so whatever sorts up to it (or folds into it) was listed.
    if (byteOrder(name, last) <= 0) continue
    names.push(group === null ? { kind: 'key', key } : { kind: 'prefix', prefix: group })
    last = name
  }
  return names
}

/** One page of a bucket listing. @param {Bucket} bucket @param {NameQuery & { max: number }} query @returns {ListPage} */
export function listObjects(bucket, { max, ...query }) {
  const names = listedNames([...bucket.versions.keys()].filter(key => currentObject(bucket, key) !== undefined), query)
  const page = names.slice(0, max)
  const last = names.length > max ? page.at(-1) : undefined
  return {
    entries: page.map(n =>
      n.kind === 'prefix' ? n : { kind: 'object', key: n.key, object: /** @type {StoredObject} */ (currentObject(bucket, n.key)) }),
    next: last === undefined ? null : last.kind === 'prefix' ? last.prefix : last.key,
  }
}

/**
 * One page of every version and delete marker: keys in list order, each key's versions newest first.
 * @param {Bucket} bucket @param {NameQuery & { afterVersion: string | null, max: number }} query `afterVersion`: the last
 *   version of the key `after` already listed, null when all were @returns {VersionPage}
 */
export function listVersions(bucket, { afterVersion, max, ...query }) {
  const { prefix, delimiter, after } = query
  /** @param {string} key @returns {VersionEntry[]} */
  const versionsOf = key =>
    (bucket.versions.get(key) ?? []).map((version, i) => ({ kind: 'version', key, version, isLatest: i === 0 }))
  const resumes = afterVersion !== null && after.startsWith(prefix) && groupOf(after, prefix, delimiter) === null
  const entries = [
    ...(resumes ? versionsOf(after).filter(e => e.kind === 'version' && e.version.sequence < placeOf(bucket, after, afterVersion)) : []),
    ...listedNames([...bucket.versions.keys()], query).flatMap(n => (n.kind === 'prefix' ? [n] : versionsOf(n.key))),
  ]
  const page = entries.slice(0, max)
  const last = entries.length > max ? page.at(-1) : undefined
  if (last === undefined) return { entries: page, next: null }
  const next = last.kind === 'prefix' ? { key: last.prefix, versionId: null } : { key: last.key, versionId: last.version.versionId }
  return { entries: page, next }
}

/**
 * Where a listing resumes. The marked version may be gone (apps empty a bucket page by page), so its place is read from
 * the id; a `null` id holds none, and then the key is listed again from its newest version rather than cut short.
 */
const placeOf = (bucket, key, versionId) =>
  findVersion(bucket, key, versionId)?.sequence ?? (versionId === NULL_VERSION ? Infinity : parseInt(versionId.slice(0, 12), 16))
