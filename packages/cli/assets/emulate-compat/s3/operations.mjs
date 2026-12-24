// The S3 REST API as apps use it: every request's signature is checked first (`signature.mjs`), then the operation runs
// on the fake's own store (`store.mjs`). Emulate never sees an S3 request: its S3 checks no signature, has no multipart
// upload, keeps `aws-chunked` framing inside stored objects and loses keys between listing pages. A sub-resource this
// file does not implement (policies, versions, tags...) answers S3's `NotImplemented`, never a made-up success.
import { createHash, randomBytes } from 'node:crypto'
import {
  RESPONSE_OVERRIDES, SUBRESOURCES, awsEncode, checkedBody, failure, queryPairs, verifyPostPolicy, verifyRequest,
} from './signature.mjs'
import { completeUpload, listObjects, newBucket, putObject, putPart, startUpload } from './store.mjs'

/**
 * @typedef {import('./signature.mjs').AccessKey} AccessKey
 * @typedef {import('./signature.mjs').S3Failure} S3Failure
 * @typedef {import('./store.mjs').Bucket} Bucket
 * @typedef {import('./store.mjs').StoredObject} StoredObject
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
  /** @param {S3Failure} why */
  constructor(why) {
    super(why.message)
    this.failure = why
  }
}
const fail = (status, code, message) => new S3Error(failure(status, code, message))
const ERRORS = {
  accessDenied: () => fail(403, 'AccessDenied', 'Access Denied'),
  noSuchBucket: () => fail(404, 'NoSuchBucket', 'The specified bucket does not exist'),
  noSuchKey: () => fail(404, 'NoSuchKey', 'The specified key does not exist.'),
  noSuchUpload: () => fail(404, 'NoSuchUpload', 'The specified upload does not exist. It may have been aborted or completed.'),
  notAllowed: () => fail(405, 'MethodNotAllowed', 'The specified method is not allowed against this resource.'),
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
const xml = (status, root, inner) =>
  new Response(`<?xml version="1.0" encoding="UTF-8"?>\n<${root} ${XMLNS}>${inner}</${root}>`, {
    status,
    headers: { 'content-type': 'application/xml' },
  })
const empty = (status, headers = {}) => new Response(null, { status, headers })
const iso = ms => new Date(ms).toISOString()
const quoted = etag => `"${etag}"`

/** @param {S3Failure} why @param {string} method */
function errorResponse(why, method) {
  if (method === 'HEAD') return empty(why.status)
  const body = `<?xml version="1.0" encoding="UTF-8"?>\n<Error>${tag('Code', why.code)}${tag('Message', why.message)}</Error>`
  return new Response(body, { status: why.status, headers: { 'content-type': 'application/xml' } })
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
 * The fake S3 over a set of buckets and access keys.
 * @param {{ buckets: { name: string, publicRead: boolean }[], keys: readonly AccessKey[], endpointHost: string,
 *   now: () => number }} opts `endpointHost`: the fake's own host name (requests to it are path-style)
 * @returns {(req: import('../proxy.mjs').FixRequest) => Promise<Response>}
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
  const objectOf = (bucket, key) => {
    const object = bucket.objects.get(key)
    if (object === undefined) throw ERRORS.noSuchKey()
    return object
  }

  /** GET / HEAD of an object: conditions, one byte range, and the answer headers a signed URL overrides. */
  function readObject(req, query, object, signed) {
    const headers = new Headers({
      ...object.headers,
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
    const tags = name => req.headers.get(name)?.split(',').map(t => t.trim().replace(/^W\//, '').replaceAll('"', ''))
    const [match, noneMatch] = [tags('if-match'), tags('if-none-match')]
    const hit = list => list.includes('*') || list.includes(object.etag)
    if (match !== undefined && !hit(match)) throw fail(412, 'PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')
    const since = Date.parse(req.headers.get('if-modified-since') ?? '')
    if (noneMatch !== undefined ? hit(noneMatch) : Math.floor(object.modified / 1000) * 1000 <= since) return empty(304, headers)
    const range = byteRange(req.headers.get('range'), object.bytes.length)
    const bytes = range === null ? object.bytes : object.bytes.subarray(range.start, range.end + 1)
    if (range !== null) headers.set('content-range', `bytes ${range.start}-${range.end}/${object.bytes.length}`)
    headers.set('content-length', String(bytes.length))
    return new Response(req.method === 'HEAD' ? null : bytes, { status: range === null ? 200 : 206, headers })
  }

  /** ListObjects (version 1, `marker`) and ListObjectsV2 (`list-type=2`, `continuation-token`). */
  function list(bucket, query) {
    const v2 = query.get('list-type') === '2'
    const max = Math.min(intParam(query, 'max-keys', MAX_KEYS, 0, Number.MAX_SAFE_INTEGER), MAX_KEYS)
    const [prefix, delimiter] = [query.get('prefix') ?? '', query.get('delimiter') ?? '']
    const token = query.get('continuation-token')
    const start = (v2 ? query.get('start-after') : query.get('marker')) ?? ''
    const after = v2 && token !== undefined ? Buffer.from(token, 'base64url').toString('utf8') : start
    const page = listObjects(bucket, { prefix, delimiter, after, max })
    const encode = query.get('encoding-type') === 'url' ? v => awsEncode(v).replaceAll('%2F', '/') : v => v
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
      tag('MaxKeys', max), query.get('encoding-type') === 'url' ? tag('EncodingType', 'url') : '',
      tag('IsTruncated', page.next !== null), ...paging, ...contents,
    ].join(''))
  }

  /** The object an `x-amz-copy-source` header names. */
  function copySource(req) {
    const raw = (req.headers.get('x-amz-copy-source') ?? '').replace(/^\//, '')
    if (raw.includes('?versionId=')) throw fail(501, 'NotImplemented', 'The fake keeps no object versions.')
    const slash = raw.indexOf('/')
    if (slash < 0) throw fail(400, 'InvalidArgument', 'Copy Source must mention the source bucket and key: sourcebucket/sourcekey')
    return objectOf(bucketOf(decodeURIComponent(raw.slice(0, slash))), decodeURIComponent(raw.slice(slash + 1)))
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
    const { etag } = putObject(bucket, key, bytes, settings, now())
    const location = `${publicUrl(req).replace(/\/$/, '')}/${key.split('/').map(awsEncode).join('/')}`
    const redirect = fields.get('success_action_redirect')
    if (redirect !== undefined && URL.canParse(redirect)) {
      const to = new URL(redirect)
      for (const [n, v] of [['bucket', bucketName], ['key', key], ['etag', quoted(etag)]]) to.searchParams.set(n, v)
      return empty(303, { location: to.href, etag: quoted(etag) })
    }
    switch (fields.get('success_action_status')) {
      case '201':
        return xml(201, 'PostResponse', `${tag('Location', location)}${tag('Bucket', bucketName)}${tag('Key', key)}${tag('ETag', quoted(etag))}`)
      case '200':
        return empty(200, { etag: quoted(etag) })
      default:
        return empty(204, { etag: quoted(etag) })
    }
  }

  /** @param {Call} call */
  function serviceOperation({ req }) {
    if (req.method !== 'GET') throw ERRORS.notAllowed()
    const rows = [...buckets.values()].map(b => `<Bucket>${tag('Name', b.name)}${tag('CreationDate', iso(b.created))}</Bucket>`)
    return xml(200, 'ListAllMyBucketsResult', `<Owner>${tag('ID', 'kovo-lab')}</Owner><Buckets>${rows.join('')}</Buckets>`)
  }

  /** @param {Call} call */
  function bucketOperation({ req, query, target, body }) {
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
        if (bucket.objects.size > 0) throw fail(409, 'BucketNotEmpty', 'The bucket you tried to delete is not empty')
        buckets.delete(target.bucket)
        return empty(204)
      case 'POST': {
        if (!query.has('delete')) throw ERRORS.notAllowed()
        const text = body.toString('utf8')
        const named = elements(text, 'Object').flatMap(o => elements(o, 'Key').slice(0, 1)).map(unescapeXml)
        if (named.length === 0 || named.length > MAX_KEYS) throw fail(400, 'MalformedXML', COMPLETE_ERRORS.MalformedXML)
        for (const key of named) bucket.objects.delete(key)
        const quiet = elements(text, 'Quiet')[0]?.trim() === 'true'
        return xml(200, 'DeleteResult', quiet ? '' : named.map(k => `<Deleted>${tag('Key', k)}</Deleted>`).join(''))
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
        const { bytes } = copySource(req)
        const range = byteRange(req.headers.get('x-amz-copy-source-range'), bytes.length)
        const part = putPart(upload, number, range === null ? bytes : bytes.subarray(range.start, range.end + 1), now())
        return xml(200, 'CopyPartResult', `${tag('LastModified', iso(part.modified))}${tag('ETag', quoted(part.etag))}`)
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
        const done = completeUpload(bucket, id, listed, now())
        if (done.kind === 'invalid') throw fail(400, done.code, COMPLETE_ERRORS[done.code])
        return xml(200, 'CompleteMultipartUploadResult', `${tag('Location', publicUrl(req))}${names}${tag('ETag', quoted(done.object.etag))}`)
      }
      default:
        throw ERRORS.notAllowed()
    }
  }

  /** @param {Call} call @param {boolean} signed */
  function objectOperation(call, signed) {
    const { req, query, target, body } = call
    const bucket = bucketOf(target.bucket)
    const uploadId = query.get('uploadId')
    if (uploadId !== undefined) return uploadOperation(call, bucket, uploadId)
    switch (req.method) {
      case 'GET':
      case 'HEAD':
        return readObject(req, query, objectOf(bucket, target.key), signed)
      case 'DELETE':
        bucket.objects.delete(target.key)
        return empty(204)
      case 'POST': {
        if (!query.has('uploads')) throw ERRORS.notAllowed()
        const id = startUpload(bucket, target.key, requestSettings(req, query))
        return xml(200, 'InitiateMultipartUploadResult', `${tag('Bucket', bucket.name)}${tag('Key', target.key)}${tag('UploadId', id)}`)
      }
      case 'PUT': {
        if (req.headers.get('if-none-match') === '*' && bucket.objects.has(target.key))
          throw fail(412, 'PreconditionFailed', 'At least one of the pre-conditions you specified did not hold')
        if (!req.headers.has('x-amz-copy-source'))
          return empty(200, { etag: quoted(putObject(bucket, target.key, body, requestSettings(req, query), now()).etag) })
        const source = copySource(req)
        const own = requestSettings(req, query)
        const replace = req.headers.get('x-amz-metadata-directive') === 'REPLACE'
        const copy = putObject(bucket, target.key, source.bytes, replace ? own : { ...own, headers: source.headers }, now())
        return xml(200, 'CopyObjectResult', `${tag('LastModified', iso(copy.modified))}${tag('ETag', quoted(copy.etag))}`)
      }
      default:
        throw ERRORS.notAllowed()
    }
  }

  /** The sub-resources each kind of operation implements; S3 has many more. */
  const implemented = target => (target.key === '' ? ['location', 'delete'] : ['uploads', 'uploadId', 'partNumber'])

  async function answer(req) {
    const { resource, ...target } = locate(req)
    const query = new Map(queryPairs(req.url.search))
    if (req.method === 'POST' && target.key === '' && target.bucket !== '' && !query.has('delete')) return formUpload(req, target.bucket)
    const request = { method: req.method, path: req.url.pathname, search: req.url.search, headers: req.headers }
    const verdict = verifyRequest(request, keys, now(), resource)
    if (verdict.kind === 'refused') throw new S3Error(verdict.failure)
    const missing = [...query.keys()].find(name => SUBRESOURCES.has(name) && !implemented(target).includes(name))
    if (verdict.kind === 'anonymous') {
      const bucket = buckets.get(target.bucket)
      const reads = (req.method === 'GET' || req.method === 'HEAD') && target.key !== '' && missing === undefined && !query.has('uploadId')
      if (!reads || !(bucket?.publicRead || bucket?.objects.get(target.key)?.publicRead)) throw ERRORS.accessDenied()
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

  return async req => {
    const response = req.method === 'OPTIONS' ? preflight(req) : await answer(req).catch(error => {
      if (error instanceof S3Error) return errorResponse(error.failure, req.method)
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
}

/** The CORS preflight of a browser upload: the fake lets any origin in, as a bucket set up for browser uploads does. */
const preflight = req =>
  empty(200, {
    'access-control-allow-methods': 'GET, PUT, POST, HEAD, DELETE',
    'access-control-allow-headers': req.headers.get('access-control-request-headers') ?? '',
    'access-control-max-age': '3000',
  })
