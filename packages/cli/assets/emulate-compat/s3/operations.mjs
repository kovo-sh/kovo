// The S3 REST API as apps use it: every request's signature is checked first (`signature.mjs`), then the operation runs
// on the fake's own store (`store.mjs`). Emulate never sees an S3 request: its S3 checks no signature, has no multipart
// upload, keeps `aws-chunked` framing inside stored objects and loses keys between listing pages. A sub-resource this
// file does not implement (policies, lifecycle, tags...) answers S3's `NotImplemented`, never a made-up success.
import { createHash, randomBytes } from 'node:crypto'
import {
  RESPONSE_OVERRIDES, SUBRESOURCES, awsEncode, checkedBody, failure, queryPairs, verifyPostPolicy, verifyRequest,
} from './signature.mjs'
import {
  completeUpload, currentObject, deleteObject, deleteVersion, findVersion, isVersionId, listObjects, listVersions, newBucket,
  packBuckets, putObject, putPart, startUpload, unpackBuckets,
} from './store.mjs'

/**
 * @typedef {import('./signature.mjs').AccessKey} AccessKey
 * @typedef {import('./signature.mjs').S3Failure} S3Failure
 * @typedef {import('./store.mjs').Bucket} Bucket
 * @typedef {import('./store.mjs').StoredObject} StoredObject
 * @typedef {import('./store.mjs').Version} Version
 * @typedef {{ bucket: string, key: string }} Target '' where the request names none
 * @typedef {{ req: import('../proxy.mjs').FixRequest, query: Map<string, string>, target: Target, body: Buffer }} Call
 *   a request whose signature passed; `body`: its plain bytes
 */

/** S3's own limits: keys per listing page and per batch delete, and part numbers. */
const MAX_KEYS = 1000
const MAX_PART_NUMBER = 10_000
/** The headers S3 keeps with an object, besides `x-amz-meta-*`. */
const KEPT_HEADERS = ['content-type', 'cache-control', 'content-disposition', 'content-encoding', 'content-language', 'expires']
const PUBLIC_ACLS = new Set(['public-read', 'public-read-write'])
const XMLNS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'
/** `<bucket>.s3.<region>.amazonaws.com`, and the same without a bucket or a region. */
const AWS_HOST = /^(?:(.+)\.)?s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/

/** An S3 error thrown by an operation. */
class S3Error extends Error {
  /** @param {S3Failure} why @param {Record<string, string>} [headers] what the error answer says besides */
  constructor(why, headers = {}) {
    super(why.message)
    this.failure = why
    this.headers = headers
  }
}
const fail = (status, code, message, headers = {}) => new S3Error(failure(status, code, message), headers)
const ERRORS = {
  accessDenied: () => fail(403, 'AccessDenied', 'Access Denied'),
  noSuchBucket: () => fail(404, 'NoSuchBucket', 'The specified bucket does not exist'),
  noSuchKey: (headers = {}) => fail(404, 'NoSuchKey', 'The specified key does not exist.', headers),
  noSuchVersion: () => fail(404, 'NoSuchVersion', 'The specified version does not exist.'),
  badVersionId: () => fail(400, 'InvalidArgument', 'Invalid version id specified'),
  malformedXml: () => fail(400, 'MalformedXML', COMPLETE_ERRORS.MalformedXML),
  noSuchUpload: () => fail(404, 'NoSuchUpload', 'The specified upload does not exist. It may have been aborted or completed.'),
  preconditionFailed: () => fail(412, 'PreconditionFailed', 'At least one of the pre-conditions you specified did not hold'),
  notAllowed: (headers = {}) => fail(405, 'MethodNotAllowed', 'The specified method is not allowed against this resource.', headers),
}
/** What S3 says about a multipart upload it cannot complete. */
const COMPLETE_ERRORS = {
  MalformedXML: 'The XML you provided was not well-formed or did not validate against our published schema',
  InvalidPart: 'One or more of the specified parts could not be found.',
  InvalidPartOrder: 'The list of parts was not in ascending order.',
  EntityTooSmall: 'Your proposed upload is smaller than the minimum allowed size',
}

const escapeXml = text =>
  text.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' })[c] ?? c)
const unescapeXml = text =>
  text.replace(/&(?:#x([0-9a-fA-F]+)|#(\d+)|(amp|lt|gt|quot|apos));/g, (_, hex, dec, name) =>
    name ? { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }[name] : String.fromCodePoint(parseInt(hex ?? dec, hex ? 16 : 10)))
/** The text of every `<name>` element in a request body. @param {string} xml @param {string} name */
const elements = (xml, name) => [...xml.matchAll(new RegExp(`<${name}(?:\\s[^>]*)?>([\\s\\S]*?)</${name}>`, 'g'))].map(m => m[1])
const tag = (name, value) => `<${name}>${escapeXml(String(value))}</${name}>`
const xml = (status, root, inner, headers = {}) =>
  new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<${root} ${XMLNS}>${inner}</${root}>`, {
    status,
    headers: { 'content-type': 'application/xml', ...headers },
  })
/** The one account that owns everything in the fake. */
const OWNER = `<Owner>${tag('ID', 'kovo-lab')}</Owner>`
const empty = (status, headers = {}) => new Response(null, { status, headers })
const iso = ms => new Date(ms).toISOString()
const quoted = etag => `"${etag}"`

/**
 * The answer headers that name a version: S3 sends them once a bucket has had versioning.
 * @param {Bucket} bucket @param {Version} version
 */
const versionHeaders = (bucket, version) => ({
  ...(bucket.versioning === 'never' ? {} : { 'x-amz-version-id': version.versionId }),
  ...(version.kind === 'delete_marker' ? { 'x-amz-delete-marker': 'true' } : {}),
})
/** The same after a write, which names only a version it added. @param {Bucket} bucket @param {Version} version */
const writtenHeaders = (bucket, version) => (bucket.versioning === 'enabled' ? versionHeaders(bucket, version) : {})
/** A version as a copy's source. @param {Bucket} bucket @param {Version} version */
const sourceHeaders = (bucket, version) =>
  bucket.versioning === 'never' ? {} : { 'x-amz-copy-source-version-id': version.versionId }

/** The parameters every listing takes, and the encoding of the names it answers. @param {Map<string, string>} query */
function listParams(query) {
  const url = query.get('encoding-type') === 'url'
  return {
    max: Math.min(intParam(query, 'max-keys', MAX_KEYS, 0, Number.MAX_SAFE_INTEGER), MAX_KEYS),
    prefix: query.get('prefix') ?? '',
    delimiter: query.get('delimiter') ?? '',
    encode: url ? v => awsEncode(v).replaceAll('%2F', '/') : v => v,
    encodingType: url ? tag('EncodingType', 'url') : '',
  }
}

/** @param {S3Failure} why @param {string} method @param {Record<string, string>} [headers] */
function errorResponse(why, method, headers = {}) {
  if (method === 'HEAD') return empty(why.status, headers)
  const body = `<?xml version="1.0" encoding="UTF-8"?>\n<Error>${tag('Code', why.code)}${tag('Message', why.message)}</Error>`
  return new Response(body, { status: why.status, headers: { 'content-type': 'application/xml', ...headers } })
}

/** A number in a query, S3's error when it is not one in range. */
function intParam(query, name, fallback, min, max) {
  const raw = query.get(name)
  if (raw === undefined) return fallback
  const value = /^\d+$/.test(raw) ? Number(raw) : NaN
  if (!(value >= min && value <= max)) throw fail(400, 'InvalidArgument', `${name} must be an integer between ${min} and ${max}`)
  return value
}

/** The headers and visibility an upload gives its object. @param {(name: string) => string | null} field @param {Iterable<string>} names */
function objectSettings(field, names) {
  /** @type {Record<string, string>} */
  const headers = { 'content-type': 'binary/octet-stream' }
  for (const name of names) if (KEPT_HEADERS.includes(name) || name.startsWith('x-amz-meta-')) headers[name] = field(name) ?? ''
  // `aws-chunked` is the framing of the upload, not a coding of the object.
  const coding = (headers['content-encoding'] ?? '').split(',').map(c => c.trim()).filter(c => c !== '' && c !== 'aws-chunked')
  if (coding.length > 0) headers['content-encoding'] = coding.join(',')
  else delete headers['content-encoding']
  return { headers, publicRead: PUBLIC_ACLS.has(field('x-amz-acl') ?? field('acl') ?? '') }
}
/** A request's object settings; the AWS SDKs move `x-amz-*` headers into a presigned URL's query. */
function requestSettings(req, query) {
  const fields = new Map([...query].filter(([n]) => n.toLowerCase().startsWith('x-amz-')).map(([n, v]) => [n.toLowerCase(), v]))
  for (const [name, value] of req.headers) fields.set(name, value)
  return objectSettings(name => fields.get(name) ?? null, fields.keys())
}

/** The URL a request came to. The layer's HTTPS front is always on 443, its plain port never on 80. */
const publicUrl = req => {
  const host = req.headers.get('host') ?? ''
  return `${/:\d+$/.test(host) ? 'http' : 'https'}://${host}${req.url.pathname}`
}

/**
 * The bytes a Range header asks for, or null for the whole object (no range, or one S3 ignores).
 * @param {string | null} header @param {number} size @returns {{ start: number, end: number } | null}
 */
function byteRange(header, size) {
  const m = /^bytes=(\d*)-(\d*)$/.exec(header ?? '')
  if (m === null || (m[1] === '' && m[2] === '')) return null
  const start = m[1] === '' ? Math.max(0, size - Number(m[2])) : Number(m[1])
  const end = m[1] === '' || m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1)
  if (m[1] !== '' && m[2] !== '' && Number(m[2]) < start) return null
  if (start >= size) throw fail(416, 'InvalidRange', 'The requested range is not satisfiable')
  return { start, end }
}

/**
 * Whether a header lists an object's ETag, undefined without that header.
 * @param {Headers} headers @param {string} name @param {StoredObject} object
 */
const listsEtag = (headers, name, object) =>
  headers.get(name)?.split(',').map(t => t.trim().replace(/^W\//, '').replaceAll('"', '')).some(t => t === '*' || t === object.etag)

/**
 * Whether the conditions on an object that is read or copied hold: an ETag condition decides over the date condition beside it.
 * @param {Headers} headers @param {'if-' | 'x-amz-copy-source-if-'} prefix @param {StoredObject} object
 * @returns {'holds' | 'failed' | 'not_modified'}
 */
function checkConditions(headers, prefix, object) {
  // An absent or unreadable date is NaN, which compares false: no condition.
  const date = name => Date.parse(headers.get(prefix + name) ?? '')
  const modified = Math.floor(object.modified / 1000) * 1000
  if (!(listsEtag(headers, `${prefix}match`, object) ?? !(modified > date('unmodified-since')))) return 'failed'
  return listsEtag(headers, `${prefix}none-match`, object) ?? modified <= date('modified-since') ? 'not_modified' : 'holds'
}

/**
 * Refuse a write whose conditions on the key's current object do not hold; S3 has only ETag conditions for writes.
 * @param {Headers} headers @param {StoredObject | undefined} current
 */
function requireWritable(headers, current) {
  const noneMatch = headers.get('if-none-match')
  if (noneMatch !== null && noneMatch !== '*')
    throw fail(501, 'NotImplemented', 'A header you provided implies functionality that is not implemented')
  if (current === undefined) {
    if (headers.has('if-match')) throw ERRORS.noSuchKey()
  } else if (noneMatch !== null || listsEtag(headers, 'if-match', current) === false) throw ERRORS.preconditionFailed()
}

/**
 * The fake S3 over a set of buckets and access keys.
 * @param {{ buckets: { name: string, publicRead: boolean }[], keys: readonly AccessKey[], endpointHost: string,
 *   now: () => number }} opts `endpointHost`: the fake's own host name (requests to it are path-style)
 * @returns {((req: import('../proxy.mjs').FixRequest) => Promise<Response>) & { kept: import('../keep/keeper.mjs').Kept }}
 */
export function createS3({ buckets: seeded, keys, endpointHost, now }) {
  /** @type {Map<string, Bucket>} */
  const buckets = new Map(seeded.map(b => [b.name, newBucket(b.name, b.publicRead, now())]))

  /**
   * The bucket and key a request names: in the host (`<bucket>.<endpoint>`, `<bucket>.s3.<region>.amazonaws.com`) or as
   * the first path segment. @returns {Target & { resource: string }} `resource`: `/<bucket>/<key>` as sent
   */
  function locate(req) {
    const host = (req.headers.get('host') ?? '').toLowerCase().replace(/:\d+$/, '')
    const path = req.url.pathname
    const inHost = host === endpointHost || AWS_HOST.test(host)
      ? AWS_HOST.exec(host)?.[1]
      : [...buckets.keys()].find(b => host.startsWith(`${b}.`))
    if (inHost !== undefined) return { bucket: inHost, key: decodeURIComponent(path.slice(1)), resource: `/${inHost}${path}` }
    const slash = path.indexOf('/', 1)
    const [bucket, key] = slash < 0 ? [path.slice(1), ''] : [path.slice(1, slash), path.slice(slash + 1)]
    return { bucket: decodeURIComponent(bucket), key: decodeURIComponent(key), resource: path }
  }

  const bucketOf = name => {
    const bucket = buckets.get(name)
    if (bucket === undefined) throw ERRORS.noSuchBucket()
    return bucket
  }
  /**
   * The version a read names, the key's current one when it names none; S3's error when that is no object.
   * @param {Bucket} bucket @param {string} key @param {string | undefined} versionId @returns {Version & { kind: 'object' }}
   */
  const versionOf = (bucket, key, versionId) => {
    if (versionId !== undefined && !isVersionId(versionId)) throw ERRORS.badVersionId()
    const version = findVersion(bucket, key, versionId)
    if (version === undefined) throw versionId === undefined ? ERRORS.noSuchKey() : ERRORS.noSuchVersion()
    if (version.kind === 'object') return version
    const headers = versionHeaders(bucket, version)
    if (versionId === undefined) throw ERRORS.noSuchKey(headers)
    throw ERRORS.notAllowed({ ...headers, allow: 'DELETE', 'last-modified': new Date(version.modified).toUTCString() })
  }

  /** GET / HEAD of an object: conditions, one byte range, and the answer headers a signed URL overrides. */
  function readObject(req, query, bucket, version, signed) {
    const { object } = version
    const headers = new Headers({
      ...object.headers,
      ...versionHeaders(bucket, version),
      etag: quoted(object.etag),
      'last-modified': new Date(object.modified).toUTCString(),
      'accept-ranges': 'bytes',
    })
    for (const [name, header] of RESPONSE_OVERRIDES) {
      const value = query.get(name)
      if (value === undefined) continue
      if (!signed) throw fail(400, 'InvalidRequest', 'Request specific response headers cannot be used for anonymous GET requests.')
      headers.set(header, value)
    }
    const condition = checkConditions(req.headers, 'if-', object)
    if (condition === 'failed') throw ERRORS.preconditionFailed()
    if (condition === 'not_modified') return empty(304, headers)
    const range = byteRange(req.headers.get('range'), object.bytes.length)
    const bytes = range === null ? object.bytes : object.bytes.subarray(range.start, range.end + 1)
    if (range !== null) headers.set('content-range', `bytes ${range.start}-${range.end}/${object.bytes.length}`)
    headers.set('content-length', String(bytes.length))
    return new Response(req.method === 'HEAD' ? null : bytes, { status: range === null ? 200 : 206, headers })
  }

  /** ListObjects (version 1, `marker`) and ListObjectsV2 (`list-type=2`, `continuation-token`). */
  function list(bucket, query) {
    const v2 = query.get('list-type') === '2'
    const { max, prefix, delimiter, encode, encodingType } = listParams(query)
    const token = query.get('continuation-token')
    const start = (v2 ? query.get('start-after') : query.get('marker')) ?? ''
    const after = v2 && token !== undefined ? Buffer.from(token, 'base64url').toString('utf8') : start
    const page = listObjects(bucket, { prefix, delimiter, after, max })
    const contents = page.entries.map(e => {
      if (e.kind === 'prefix') return `<CommonPrefixes>${tag('Prefix', encode(e.prefix))}</CommonPrefixes>`
      const { etag, bytes, modified } = e.object
      const facts = `${tag('LastModified', iso(modified))}${tag('ETag', quoted(etag))}${tag('Size', bytes.length)}${tag('StorageClass', 'STANDARD')}`
      return `<Contents>${tag('Key', encode(e.key))}${facts}</Contents>`
    })
    const paging = v2
      ? [
          tag('KeyCount', page.entries.length),
          start === '' ? '' : tag('StartAfter', encode(start)),
          token === undefined ? '' : tag('ContinuationToken', token),
          page.next === null ? '' : tag('NextContinuationToken', Buffer.from(page.next).toString('base64url')),
        ]
      : [tag('Marker', encode(start)), page.next === null ? '' : tag('NextMarker', encode(page.next))]
    return xml(200, 'ListBucketResult', [
      tag('Name', bucket.name), tag('Prefix', encode(prefix)), delimiter === '' ? '' : tag('Delimiter', encode(delimiter)),
      tag('MaxKeys', max), encodingType,
      tag('IsTruncated', page.next !== null), ...paging, ...contents,
    ].join(''))
  }

  /** ListObjectVersions: every version and delete marker, paged by `key-marker` and `version-id-marker`. */
  function versionList(bucket, query) {
    const { max, prefix, delimiter, encode, encodingType } = listParams(query)
    const [after, afterVersion] = [query.get('key-marker') ?? '', query.get('version-id-marker') || null]
    if (afterVersion !== null && after === '')
      throw fail(400, 'InvalidArgument', 'A version-id marker cannot be specified without a key marker.')
    if (afterVersion !== null && !isVersionId(afterVersion)) throw ERRORS.badVersionId()
    const page = listVersions(bucket, { prefix, delimiter, after, afterVersion, max })
    const rows = page.entries.map(e => {
      if (e.kind === 'prefix') return `<CommonPrefixes>${tag('Prefix', encode(e.prefix))}</CommonPrefixes>`
      const { version } = e
      const facts = modified =>
        `${tag('Key', encode(e.key))}${tag('VersionId', version.versionId)}${tag('IsLatest', e.isLatest)}` +
        tag('LastModified', iso(modified))
      if (version.kind === 'delete_marker') return `<DeleteMarker>${facts(version.modified)}${OWNER}</DeleteMarker>`
      const { etag, bytes, modified } = version.object
      const content = `${tag('ETag', quoted(etag))}${tag('Size', bytes.length)}${tag('StorageClass', 'STANDARD')}`
      return `<Version>${facts(modified)}${content}${OWNER}</Version>`
    })
    return xml(200, 'ListVersionsResult', [
      tag('Name', bucket.name), tag('Prefix', encode(prefix)), delimiter === '' ? '' : tag('Delimiter', encode(delimiter)),
      tag('KeyMarker', encode(after)), tag('VersionIdMarker', afterVersion ?? ''),
      page.next === null ? '' : tag('NextKeyMarker', encode(page.next.key)),
      page.next === null || page.next.versionId === null ? '' : tag('NextVersionIdMarker', page.next.versionId),
      tag('MaxKeys', max), encodingType, tag('IsTruncated', page.next !== null), ...rows,
    ].join(''))
  }

  /** GetBucketVersioning and PutBucketVersioning. @param {Call} call @param {Bucket} bucket */
  function versioningOperation({ req, body }, bucket) {
    if (req.method === 'GET')
      return xml(200, 'VersioningConfiguration',
        bucket.versioning === 'never' ? '' : tag('Status', bucket.versioning === 'enabled' ? 'Enabled' : 'Suspended'))
    if (req.method !== 'PUT') throw ERRORS.notAllowed()
    const config = elements(body.toString('utf8'), 'VersioningConfiguration')[0]
    if (config === undefined) throw ERRORS.malformedXml()
    if (elements(config, 'MfaDelete')[0]?.trim() === 'Enabled')
      throw fail(501, 'NotImplemented', "Kovo's S3 fake does not implement MFA delete.")
    switch (elements(config, 'Status')[0]?.trim()) {
      case 'Enabled':
        bucket.versioning = 'enabled'
        return empty(200)
      case 'Suspended':
        bucket.versioning = 'suspended'
        return empty(200)
      case undefined:
        throw fail(400, 'IllegalVersioningConfigurationException', 'The Versioning element must be specified')
      default:
        throw ERRORS.malformedXml()
    }
  }

  /**
   * DeleteObject: a plain delete, or one version for good. @param {Bucket} bucket @param {string} key
   * @param {string | undefined} versionId @returns {{ versionId: string, marker: boolean } | null} the version removed or
   *   the delete marker added, null in a bucket without versions
   */
  function remove(bucket, key, versionId) {
    if (versionId === undefined) {
      const added = deleteObject(bucket, key, now())
      return added === null ? null : { versionId: added.versionId, marker: true }
    }
    if (!isVersionId(versionId)) throw ERRORS.badVersionId()
    return { versionId, marker: deleteVersion(bucket, key, versionId)?.kind === 'delete_marker' }
  }

  /**
   * One `<Object>` of a DeleteObjects request, answered as its own row.
   * @param {Bucket} bucket @param {string} object @param {boolean} quiet
   */
  function batchDelete(bucket, object, quiet) {
    const [key, versionId] = ['Key', 'VersionId'].map(name => elements(object, name).map(unescapeXml)[0])
    const named = `${tag('Key', key)}${versionId === undefined ? '' : tag('VersionId', versionId)}`
    try {
      const removed = remove(bucket, key, versionId)
      const marker = removed?.marker ? `${tag('DeleteMarker', true)}${tag('DeleteMarkerVersionId', removed.versionId)}` : ''
      return quiet ? '' : `<Deleted>${named}${marker}</Deleted>`
    } catch (error) {
      if (!(error instanceof S3Error)) throw error
      return `<Error>${named}${tag('Code', error.failure.code)}${tag('Message', error.failure.message)}</Error>`
    }
  }

  /** The object an `x-amz-copy-source` header names, if the conditions on it hold, and the answer headers for its version. */
  function copySource(req) {
    const raw = (req.headers.get('x-amz-copy-source') ?? '').replace(/^\//, '')
    const [path, versionId] = raw.split('?versionId=')
    const slash = path.indexOf('/')
    if (slash < 0) throw fail(400, 'InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey')
    const bucket = bucketOf(decodeURIComponent(path.slice(0, slash)))
    const key = decodeURIComponent(path.slice(slash + 1))
    const id = versionId === undefined ? undefined : decodeURIComponent(versionId)
    if (id !== undefined && findVersion(bucket, key, id)?.kind === 'delete_marker')
      throw fail(400, 'InvalidRequest', 'The source of a copy request may not specifically refer to a delete marker by version id.')
    const version = versionOf(bucket, key, id)
    if (checkConditions(req.headers, 'x-amz-copy-source-if-', version.object) !== 'holds') throw ERRORS.preconditionFailed()
    return { object: version.object, headers: sourceHeaders(bucket, version) }
  }

  /** A browser's form upload, whose signature is on the policy inside the form. */
  async function formUpload(req, bucketName) {
    const type = req.headers.get('content-type') ?? ''
    if (!type.toLowerCase().startsWith('multipart/form-data')) throw ERRORS.notAllowed()
    const form = await new Response(await req.body(), { headers: { 'content-type': type } }).formData()
    const file = form.get('file')
    if (file === null) throw fail(400, 'InvalidArgument', 'POST requires exactly one file upload per request.')
    const bytes = Buffer.from(typeof file === 'string' ? file : await file.arrayBuffer())
    const name = typeof file === 'string' ? '' : file.name
    const fields = new Map([['bucket', bucketName]])
    for (const [field, value] of form) {
      const fieldName = field.toLowerCase()
      // The URL names the bucket written to, so the policy is checked against it: a form's own `bucket` may only repeat it.
      if (fieldName === 'bucket' && value !== bucketName) throw ERRORS.accessDenied()
      if (field !== 'file' && typeof value === 'string') fields.set(fieldName, value)
    }
    const verdict = verifyPostPolicy(fields, bytes.length, keys, now())
    if (verdict.kind === 'refused') throw new S3Error(verdict.failure)
    const bucket = bucketOf(bucketName)
    const key = (fields.get('key') ?? '').replaceAll('${filename}', name)
    if (key === '') throw fail(400, 'InvalidArgument', "Bucket POST must contain a field named 'key'.")
    const settings = objectSettings(field => fields.get(field) ?? null, fields.keys())
    const version = putObject(bucket, key, bytes, settings, now())
    const { etag } = version.object
    const answer = { etag: quoted(etag), ...writtenHeaders(bucket, version) }
    const location = `${publicUrl(req).replace(/\/$/, '')}/${key.split('/').map(awsEncode).join('/')}`
    const redirect = fields.get('success_action_redirect')
    if (redirect !== undefined && URL.canParse(redirect)) {
      const to = new URL(redirect)
      for (const [n, v] of [['bucket', bucketName], ['key', key], ['etag', quoted(etag)]]) to.searchParams.set(n, v)
      return empty(303, { location: to.href, ...answer })
    }
    switch (fields.get('success_action_status')) {
      case '201':
        return xml(201, 'PostResponse',
          `${tag('Location', location)}${tag('Bucket', bucketName)}${tag('Key', key)}${tag('ETag', quoted(etag))}`, answer)
      case '200':
        return empty(200, answer)
      default:
        return empty(204, answer)
    }
  }

  /** @param {Call} call */
  function serviceOperation({ req }) {
    if (req.method !== 'GET') throw ERRORS.notAllowed()
    const rows = [...buckets.values()].map(b => `<Bucket>${tag('Name', b.name)}${tag('CreationDate', iso(b.created))}</Bucket>`)
    return xml(200, 'ListAllMyBucketsResult', `${OWNER}<Buckets>${rows.join('')}</Buckets>`)
  }

  /** @param {Call} call */
  function bucketOperation(call) {
    const { req, query, target, body } = call
    if (query.has('versioning')) return versioningOperation(call, bucketOf(target.bucket))
    if (query.has('versions')) {
      if (req.method !== 'GET') throw ERRORS.notAllowed()
      return versionList(bucketOf(target.bucket), query)
    }
    if (req.method === 'PUT') {
      if (buckets.has(target.bucket))
        throw fail(409, 'BucketAlreadyOwnedByYou', 'Your previous request to create the named bucket succeeded and you already own it.')
      buckets.set(target.bucket, newBucket(target.bucket, PUBLIC_ACLS.has(req.headers.get('x-amz-acl') ?? ''), now()))
      return empty(200, { location: `/${target.bucket}` })
    }
    const bucket = bucketOf(target.bucket)
    switch (req.method) {
      case 'HEAD':
        return empty(200)
      case 'GET':
        return query.has('location') ? xml(200, 'LocationConstraint', '') : list(bucket, query)
      case 'DELETE':
        if (bucket.versions.size > 0)
          throw fail(409, 'BucketNotEmpty', `The bucket you tried to delete is not empty${
            bucket.versioning === 'never' ? '' : '. You must delete all versions in the bucket.'}`)
        buckets.delete(target.bucket)
        return empty(204)
      case 'POST': {
        if (!query.has('delete')) throw ERRORS.notAllowed()
        const text = body.toString('utf8')
        const named = elements(text, 'Object')
        if (named.length === 0 || named.length > MAX_KEYS || named.some(o => elements(o, 'Key').length === 0))
          throw ERRORS.malformedXml()
        const quiet = elements(text, 'Quiet')[0]?.trim() === 'true'
        return xml(200, 'DeleteResult', named.map(object => batchDelete(bucket, object, quiet)).join(''))
      }
      default:
        throw ERRORS.notAllowed()
    }
  }

  /** @param {Call} call @param {Bucket} bucket @param {string} id */
  function uploadOperation({ req, query, target, body }, bucket, id) {
    const upload = bucket.uploads.get(id)
    if (upload === undefined || upload.key !== target.key) throw ERRORS.noSuchUpload()
    const names = `${tag('Bucket', bucket.name)}${tag('Key', target.key)}`
    switch (req.method) {
      case 'PUT': {
        const number = intParam(query, 'partNumber', 0, 1, MAX_PART_NUMBER)
        if (number === 0) throw fail(400, 'InvalidArgument', 'This operation needs partNumber.')
        if (!req.headers.has('x-amz-copy-source')) return empty(200, { etag: quoted(putPart(upload, number, body, now()).etag) })
        const source = copySource(req)
        const { bytes } = source.object
        const range = byteRange(req.headers.get('x-amz-copy-source-range'), bytes.length)
        const part = putPart(upload, number, range === null ? bytes : bytes.subarray(range.start, range.end + 1), now())
        return xml(200, 'CopyPartResult', `${tag('LastModified', iso(part.modified))}${tag('ETag', quoted(part.etag))}`, source.headers)
      }
      case 'GET': {
        const rows = [...upload.parts].sort(([a], [b]) => a - b).map(([number, part]) =>
          `<Part>${tag('PartNumber', number)}${tag('LastModified', iso(part.modified))}${tag('ETag', quoted(part.etag))}` +
            `${tag('Size', part.bytes.length)}</Part>`)
        return xml(200, 'ListPartsResult', `${names}${tag('UploadId', id)}${tag('IsTruncated', false)}${rows.join('')}`)
      }
      case 'DELETE':
        bucket.uploads.delete(id)
        return empty(204)
      case 'POST': {
        const listed = elements(body.toString('utf8'), 'Part').map(part => ({
          number: Number(elements(part, 'PartNumber')[0]),
          etag: unescapeXml(elements(part, 'ETag')[0] ?? '').trim().replaceAll('"', ''),
        }))
        requireWritable(req.headers, currentObject(bucket, target.key))
        const done = completeUpload(bucket, id, listed, now())
        if (done.kind === 'invalid') throw fail(400, done.code, COMPLETE_ERRORS[done.code])
        return xml(200, 'CompleteMultipartUploadResult',
          `${tag('Location', publicUrl(req))}${names}${tag('ETag', quoted(done.version.object.etag))}`,
          writtenHeaders(bucket, done.version))
      }
      default:
        throw ERRORS.notAllowed()
    }
  }

  /** @param {Call} call @param {boolean} signed */
  function objectOperation(call, signed) {
    const { req, query, target, body } = call
    const bucket = bucketOf(target.bucket)
    const [uploadId, versionId] = [query.get('uploadId'), query.get('versionId')]
    if (versionId !== undefined && (uploadId !== undefined || !['GET', 'HEAD', 'DELETE'].includes(req.method)))
      throw fail(400, 'InvalidArgument', 'This operation does not accept a version-id.')
    if (uploadId !== undefined) return uploadOperation(call, bucket, uploadId)
    switch (req.method) {
      case 'GET':
      case 'HEAD':
        return readObject(req, query, bucket, versionOf(bucket, target.key, versionId), signed)
      case 'DELETE': {
        const removed = remove(bucket, target.key, versionId)
        if (removed === null) return empty(204)
        return empty(204, { 'x-amz-version-id': removed.versionId, ...(removed.marker ? { 'x-amz-delete-marker': 'true' } : {}) })
      }
      case 'POST': {
        if (!query.has('uploads')) throw ERRORS.notAllowed()
        const id = startUpload(bucket, target.key, requestSettings(req, query))
        return xml(200, 'InitiateMultipartUploadResult', `${tag('Bucket', bucket.name)}${tag('Key', target.key)}${tag('UploadId', id)}`)
      }
      case 'PUT': {
        requireWritable(req.headers, currentObject(bucket, target.key))
        const own = requestSettings(req, query)
        if (!req.headers.has('x-amz-copy-source')) {
          const version = putObject(bucket, target.key, body, own, now())
          return empty(200, { etag: quoted(version.object.etag), ...writtenHeaders(bucket, version) })
        }
        const source = copySource(req)
        const replace = req.headers.get('x-amz-metadata-directive') === 'REPLACE'
        const settings = replace ? own : { ...own, headers: source.object.headers }
        const copy = putObject(bucket, target.key, source.object.bytes, settings, now())
        return xml(200, 'CopyObjectResult', `${tag('LastModified', iso(copy.object.modified))}${tag('ETag', quoted(copy.object.etag))}`,
          { ...source.headers, ...writtenHeaders(bucket, copy) })
      }
      default:
        throw ERRORS.notAllowed()
    }
  }

  /** The sub-resources each kind of operation implements; S3 has many more. */
  const implemented = target =>
    target.key === '' ? ['location', 'delete', 'versioning', 'versions'] : ['uploads', 'uploadId', 'partNumber', 'versionId']

  /**
   * Whether anyone may read an object: a public bucket opens its current objects (`s3:GetObject`), while an older version
   * (`s3:GetObjectVersion`) is open only by its own `public-read` ACL. @param {Target} target @param {string | undefined} versionId
   */
  function isPublic(target, versionId) {
    const bucket = buckets.get(target.bucket)
    if (bucket === undefined) return false
    const version = findVersion(bucket, target.key, versionId)
    return (versionId === undefined && bucket.publicRead) || (version?.kind === 'object' && version.object.publicRead)
  }

  async function answer(req) {
    const { resource, ...target } = locate(req)
    const query = new Map(queryPairs(req.url.search))
    if (req.method === 'POST' && target.key === '' && target.bucket !== '' && !query.has('delete')) return formUpload(req, target.bucket)
    const request = { method: req.method, path: req.url.pathname, search: req.url.search, headers: req.headers }
    const verdict = verifyRequest(request, keys, now(), resource)
    if (verdict.kind === 'refused') throw new S3Error(verdict.failure)
    const missing = [...query.keys()].find(name => SUBRESOURCES.has(name) && !implemented(target).includes(name))
    if (verdict.kind === 'anonymous') {
      const reads = (req.method === 'GET' || req.method === 'HEAD') && target.key !== '' && missing === undefined && !query.has('uploadId')
      if (!reads || !isPublic(target, query.get('versionId'))) throw ERRORS.accessDenied()
      return objectOperation({ req, query, target, body: Buffer.alloc(0) }, false)
    }
    if (missing !== undefined) throw fail(501, 'NotImplemented', `Kovo's S3 fake does not implement ?${missing}.`)
    const checked = checkedBody(await req.body(), verdict.payload, req.headers)
    if (checked.kind === 'refused') throw new S3Error(checked.failure)
    const md5 = req.headers.get('content-md5')
    if (md5 !== null && md5 !== createHash('md5').update(checked.bytes).digest('base64'))
      throw fail(400, 'BadDigest', 'The Content-MD5 you specified did not match what we received.')
    const call = { req, query, target, body: checked.bytes }
    if (target.bucket === '') return serviceOperation(call)
    return target.key === '' ? bucketOperation(call) : objectOperation(call, true)
  }

  const serve = async req => {
    const response = req.method === 'OPTIONS' ? preflight(req) : await answer(req).catch(error => {
      if (error instanceof S3Error) return errorResponse(error.failure, req.method, error.headers)
      if (error instanceof URIError) return errorResponse(failure(400, 'InvalidURI', "Couldn't parse the specified URI."), req.method)
      throw error
    })
    response.headers.set('x-amz-request-id', randomBytes(8).toString('hex').toUpperCase())
    if (req.headers.has('origin')) {
      response.headers.set('access-control-allow-origin', '*')
      response.headers.set('access-control-expose-headers', [...response.headers.keys()].filter(n => !n.startsWith('access-control-')).join(', '))
    }
    return response
  }
  /** @type {import('../keep/keeper.mjs').Kept} */
  const kept = {
    save: blobs => packBuckets(buckets, blobs),
    load(saved, blobs) {
      buckets.clear()
      for (const [name, bucket] of unpackBuckets(saved, blobs)) buckets.set(name, bucket)
    },
    start() {},
  }
  return Object.assign(serve, { kept })
}

/** The CORS preflight of a browser upload: the fake lets any origin in, as a bucket set up for browser uploads does. */
const preflight = req =>
  empty(200, {
    'access-control-allow-methods': 'GET, PUT, POST, HEAD, DELETE',
    'access-control-allow-headers': req.headers.get('access-control-request-headers') ?? '',
    'access-control-max-age': '3000',
  })
