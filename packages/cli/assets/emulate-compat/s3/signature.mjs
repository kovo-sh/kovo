// AWS request signatures, checked the way S3 checks them (Emulate 0.15.0 checks none): Signature V4 in the
// `Authorization` header, in a presigned URL and on a browser form's policy, the per-chunk signatures of an
// `aws-chunked` upload, and the older presigned form (Signature V2 in the query) that boto3 still writes by default in
// the regions that had it. Pure functions: the caller passes the keys and the clock.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

/**
 * @typedef {{ code: string, message: string, status: number }} S3Failure an S3 error answer
 * @typedef {{ accessKeyId: string, secretAccessKey: string }} AccessKey
 * @typedef {{ method: string, path: string, search: string, headers: Headers }} SignedRequest `path` and `search` as
 *   sent (percent-encoded; `search` with its `?`)
 * @typedef {{ kind: 'unsigned' } | { kind: 'signed_payload', sha256: string }
 *   | { kind: 'chunked', signing: null | { key: Buffer, amzDate: string, scope: string, seed: string } }} PayloadCheck
 *   what the signature says about the body: nothing, its SHA-256, or `aws-chunked` framing (`signing` null: unsigned
 *   chunks)
 * @typedef {{ kind: 'anonymous' } | { kind: 'verified', payload: PayloadCheck } | { kind: 'refused', failure: S3Failure }}
 *   Verdict
 */

const ALGORITHM = 'AWS4-HMAC-SHA256'
const UNSIGNED = 'UNSIGNED-PAYLOAD'
/** How far a signed request's clock may be off, and the longest a presigned URL may last (both AWS's own limits). */
const MAX_SKEW_MS = 15 * 60 * 1000
const MAX_EXPIRES_S = 7 * 24 * 60 * 60
const EMPTY_SHA256 = createHash('sha256').digest('hex')

/** Query parameters that name an S3 sub-resource or override an answer header: Signature V2 signs exactly these. */
export const SUBRESOURCES = new Set([
  'accelerate', 'acl', 'analytics', 'attributes', 'cors', 'delete', 'encryption', 'inventory', 'legal-hold', 'lifecycle',
  'location', 'logging', 'metrics', 'notification', 'object-lock', 'ownershipControls', 'partNumber', 'policy',
  'policyStatus', 'publicAccessBlock', 'replication', 'requestPayment', 'restore', 'retention', 'select', 'tagging',
  'torrent', 'uploadId', 'uploads', 'versionId', 'versioning', 'versions', 'website',
])
/** Query parameter to the answer header it overrides on a signed GET. */
export const RESPONSE_OVERRIDES = new Map([
  ['response-cache-control', 'cache-control'],
  ['response-content-disposition', 'content-disposition'],
  ['response-content-encoding', 'content-encoding'],
  ['response-content-language', 'content-language'],
  ['response-content-type', 'content-type'],
  ['response-expires', 'expires'],
])

/** @param {number} status @param {string} code @param {string} message @returns {S3Failure} */
export const failure = (status, code, message) => ({ status, code, message })
const refused = (status, code, message) => ({ kind: /** @type {const} */ ('refused'), failure: failure(status, code, message) })
const mismatch = () => refused(403, 'SignatureDoesNotMatch',
  'The request signature we calculated does not match the signature you provided. Check your key and signing method.')
const unknownKey = () =>
  refused(403, 'InvalidAccessKeyId', 'The AWS Access Key Id you provided does not exist in our records.')

const hmac = (key, text) => createHmac('sha256', key).update(text).digest()
export const sha256Hex = data => createHash('sha256').update(data).digest('hex')

/** Whether two signatures are equal, compared in constant time. @param {string} a @param {string} b */
function sameText(a, b) {
  const [x, y] = [Buffer.from(a), Buffer.from(b)]
  return x.length === y.length && timingSafeEqual(x, y)
}

/** AWS's percent-encoding: everything but unreserved characters. @param {string} text */
export const awsEncode = text =>
  encodeURIComponent(text).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)

/** Query parameters in order, decoded (`+` is a space). Throws URIError on a bad escape. @param {string} search */
export const queryPairs = search =>
  search.replace(/^\?/, '').split('&').filter(Boolean).map(part => {
    const eq = part.indexOf('=')
    const [name, value] = eq < 0 ? [part, ''] : [part.slice(0, eq), part.slice(eq + 1)]
    return /** @type {[string, string]} */ ([name, value].map(t => decodeURIComponent(t.replaceAll('+', ' '))))
  })

const order = (a, b) => (a < b ? -1 : a > b ? 1 : 0)

/**
 * The Signature V4 signing key of a credential. @param {string} secret @param {string} day `YYYYMMDD`
 * @param {string} region @param {string} service
 */
function signingKey(secret, day, region, service) {
  return [day, region, service, 'aws4_request'].reduce(hmac, `AWS4${secret}`)
}

/**
 * The Signature V4 of a request (header and query signing differ only in where the caller puts it).
 * @param {{ request: SignedRequest, signedHeaders: string[], payload: string, amzDate: string, region: string,
 *   secret: string }} opts `payload`: the payload hash as signed
 */
export function signatureV4({ request, signedHeaders, payload, amzDate, region, secret }) {
  const path = request.path.split('/').map(part => awsEncode(decodeURIComponent(part))).join('/')
  const query = queryPairs(request.search)
    .filter(([name]) => name !== 'X-Amz-Signature')
    .map(([name, value]) => [awsEncode(name), awsEncode(value)])
    .sort(([a, x], [b, y]) => order(a, b) || order(x, y))
    .map(pair => pair.join('='))
    .join('&')
  const headers = signedHeaders.map(name => `${name}:${(request.headers.get(name) ?? '').trim().replace(/ +/g, ' ')}\n`).join('')
  const canonical = [request.method, path, query, headers, signedHeaders.join(';'), payload].join('\n')
  const scope = `${amzDate.slice(0, 8)}/${region}/s3/aws4_request`
  const key = signingKey(secret, amzDate.slice(0, 8), region, 's3')
  return { key, scope, signature: hmac(key, [ALGORITHM, amzDate, scope, sha256Hex(canonical)].join('\n')).toString('hex') }
}

/** `20130524T000000Z` as epoch milliseconds, or null. @param {string | undefined} text */
function amzTime(text) {
  const m = /^(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z$/.exec(text ?? '')
  return m === null ? null : Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`)
}

/**
 * A credential scope `<key id>/<day>/<region>/s3/aws4_request`, or null when it is not one for S3.
 * @param {string | undefined} text @param {string} amzDate
 */
function credentialScope(text, amzDate) {
  const [id, day, region, service, end, ...rest] = (text ?? '').split('/')
  if (service !== 's3' || end !== 'aws4_request' || rest.length > 0 || !region || day !== amzDate.slice(0, 8)) return null
  return { id, region }
}

/** What the signed payload hash says about the body. @returns {PayloadCheck | null} null: not a payload hash S3 takes */
function payloadCheck(payload, signing) {
  if (payload === UNSIGNED) return { kind: 'unsigned' }
  if (payload === 'STREAMING-UNSIGNED-PAYLOAD-TRAILER') return { kind: 'chunked', signing: null }
  if (payload === `STREAMING-${ALGORITHM}-PAYLOAD` || payload === `STREAMING-${ALGORITHM}-PAYLOAD-TRAILER`)
    return { kind: 'chunked', signing }
  return /^[0-9a-f]{64}$/.test(payload) ? { kind: 'signed_payload', sha256: payload } : null
}

/**
 * Check a request's signature. A request with no signature at all is `anonymous`; any other that does not prove a known
 * key is refused with S3's own error.
 * @param {SignedRequest} request @param {readonly AccessKey[]} keys @param {number} now epoch milliseconds
 * @param {string} resource the request's `/<bucket>/<key>` as Signature V2 signs it (percent-encoded as sent)
 * @returns {Verdict}
 */
export function verifyRequest(request, keys, now, resource) {
  const pairs = queryPairs(request.search)
  const query = new Map(pairs)
  const authorization = request.headers.get('authorization')
  const presignedV4 = ['X-Amz-Algorithm', 'X-Amz-Credential', 'X-Amz-Signature'].some(name => query.has(name))
  const presignedV2 = query.has('AWSAccessKeyId') || query.has('Signature')
  const ways = [authorization !== null, presignedV4, presignedV2].filter(Boolean).length
  if (ways === 0) return { kind: 'anonymous' }
  const repeated = query.size !== pairs.length
  if (ways > 1 || (repeated && authorization === null))
    return refused(400, 'InvalidArgument', 'Only one auth mechanism allowed, given once.')
  if (presignedV2) return verifyPresignedV2(request, query, keys, now, resource)
  return verifyV4(request, authorization === null ? presignedFields(query) : headerFields(authorization, request.headers), keys, now)
}

/** The parts of a presigned URL's signature. @param {Map<string, string>} query */
function presignedFields(query) {
  return {
    presigned: true,
    algorithm: query.get('X-Amz-Algorithm'),
    credential: query.get('X-Amz-Credential'),
    signedHeaders: query.get('X-Amz-SignedHeaders'),
    signature: query.get('X-Amz-Signature'),
    amzDate: query.get('X-Amz-Date'),
    expires: query.get('X-Amz-Expires'),
    payload: query.get('X-Amz-Content-Sha256'),
  }
}

/** The parts of an `Authorization` header's signature. @param {string} authorization @param {Headers} headers */
function headerFields(authorization, headers) {
  const space = authorization.indexOf(' ')
  const fields = new Map(authorization.slice(space + 1).split(',').map(f => {
    const [name, ...value] = f.trim().split('=')
    return /** @type {[string, string]} */ ([name, value.join('=')])
  }))
  return {
    presigned: false,
    algorithm: authorization.slice(0, space),
    credential: fields.get('Credential'),
    signedHeaders: fields.get('SignedHeaders'),
    signature: fields.get('Signature'),
    amzDate: headers.get('x-amz-date') ?? undefined,
    expires: undefined,
    payload: undefined,
  }
}

/**
 * @param {SignedRequest} request @param {ReturnType<typeof presignedFields>} given @param {readonly AccessKey[]} keys
 * @param {number} now @returns {Verdict}
 */
function verifyV4(request, given, keys, now) {
  if (given.algorithm !== ALGORITHM)
    return refused(400, 'InvalidRequest', `The authorization mechanism you have provided is not supported. Please use ${ALGORITHM}.`)
  const time = amzTime(given.amzDate)
  if (time === null || !given.amzDate) return refused(403, 'AccessDenied', 'AWS authentication requires a valid X-Amz-Date.')
  const scope = credentialScope(given.credential, given.amzDate)
  if (scope === null)
    return refused(400, 'AuthorizationHeaderMalformed', 'The credential scope must be <key>/<day>/<region>/s3/aws4_request.')
  const key = keys.find(k => k.accessKeyId === scope.id)
  if (key === undefined) return unknownKey()
  if (request.headers.has('x-amz-security-token') || queryPairs(request.search).some(([n]) => n === 'X-Amz-Security-Token'))
    return refused(400, 'InvalidToken', 'The provided token is malformed or otherwise invalid.')

  const signedHeaders = (given.signedHeaders ?? '').split(';')
  const unsigned = [...request.headers.keys()].filter(n => n.startsWith('x-amz-') && !signedHeaders.includes(n))
  if (!signedHeaders.includes('host') || unsigned.length > 0)
    return refused(403, 'AccessDenied', `There were headers present in the request which were not signed: ${unsigned.join(', ') || 'host'}`)
  const payload = given.payload ?? request.headers.get('x-amz-content-sha256') ?? (given.presigned ? UNSIGNED : null)
  if (payload === null) return refused(400, 'InvalidRequest', 'Missing required header for this request: x-amz-content-sha256')

  const want = signatureV4({
    request, signedHeaders, payload, amzDate: given.amzDate, region: scope.region, secret: key.secretAccessKey,
  })
  if (!sameText(want.signature, given.signature ?? '')) return mismatch()

  if (given.presigned) {
    const expires = /^\d+$/.test(given.expires ?? '') ? Number(given.expires) : NaN
    if (!(expires >= 1 && expires <= MAX_EXPIRES_S))
      return refused(400, 'AuthorizationQueryParametersError', `X-Amz-Expires must be between 1 and ${MAX_EXPIRES_S} seconds.`)
    if (time - now > MAX_SKEW_MS) return refused(403, 'AccessDenied', 'Request is not valid yet')
    if (now > time + expires * 1000) return refused(403, 'AccessDenied', 'Request has expired')
  } else if (Math.abs(now - time) > MAX_SKEW_MS) {
    return refused(403, 'RequestTimeTooSkewed', 'The difference between the request time and the current time is too large.')
  }
  const check = payloadCheck(payload, { key: want.key, amzDate: given.amzDate, scope: want.scope, seed: want.signature })
  if (check === null) return refused(400, 'InvalidArgument', 'x-amz-content-sha256 must be UNSIGNED-PAYLOAD, a STREAMING value or a SHA-256.')
  return { kind: 'verified', payload: check }
}

/**
 * A presigned URL signed with Signature V2 (`AWSAccessKeyId`, `Expires`, `Signature`: HMAC-SHA1).
 * @param {SignedRequest} request @param {Map<string, string>} query @param {readonly AccessKey[]} keys
 * @param {number} now @param {string} resource @returns {Verdict}
 */
function verifyPresignedV2(request, query, keys, now, resource) {
  const key = keys.find(k => k.accessKeyId === query.get('AWSAccessKeyId'))
  if (key === undefined) return unknownKey()
  const expires = query.get('Expires') ?? ''
  const amz = [...request.headers].filter(([n]) => n.startsWith('x-amz-')).sort(([a], [b]) => order(a, b))
  const signedQuery = [...query]
    .filter(([n]) => SUBRESOURCES.has(n) || RESPONSE_OVERRIDES.has(n))
    .sort(([a], [b]) => order(a, b))
    .map(([n, v]) => (v === '' ? n : `${n}=${v}`))
    .join('&')
  const text = [
    request.method,
    request.headers.get('content-md5') ?? '',
    request.headers.get('content-type') ?? '',
    expires,
    ...amz.map(([n, v]) => `${n}:${v}`),
    `${resource}${signedQuery === '' ? '' : `?${signedQuery}`}`,
  ].join('\n')
  const want = createHmac('sha1', key.secretAccessKey).update(text).digest('base64')
  if (!sameText(want, query.get('Signature') ?? '')) return mismatch()
  if (!/^\d+$/.test(expires) || now > Number(expires) * 1000) return refused(403, 'AccessDenied', 'Request has expired')
  return { kind: 'verified', payload: { kind: 'unsigned' } }
}

/**
 * Check a browser form upload's signed policy (`createPresignedPost`): its signature, expiry and every condition, and
 * that each field sent is covered by one.
 * @param {Map<string, string>} fields the form's text fields, names lower-cased, plus `bucket`
 * @param {number} size the file's bytes @param {readonly AccessKey[]} keys @param {number} now
 * @returns {{ kind: 'verified' } | { kind: 'refused', failure: S3Failure }}
 */
export function verifyPostPolicy(fields, size, keys, now) {
  const denied = why => refused(403, 'AccessDenied', `Invalid according to Policy: ${why}`)
  const encoded = fields.get('policy')
  const amzDate = fields.get('x-amz-date') ?? ''
  if (encoded === undefined) return refused(403, 'AccessDenied', 'Access Denied')
  if (fields.get('x-amz-algorithm') !== ALGORITHM || amzTime(amzDate) === null)
    return refused(400, 'InvalidRequest', `The form must be signed with ${ALGORITHM} and carry x-amz-date.`)
  const scope = credentialScope(fields.get('x-amz-credential'), amzDate)
  if (scope === null) return refused(400, 'InvalidRequest', 'The form has no valid x-amz-credential.')
  const key = keys.find(k => k.accessKeyId === scope.id)
  if (key === undefined) return unknownKey()
  const want = hmac(signingKey(key.secretAccessKey, amzDate.slice(0, 8), scope.region, 's3'), encoded).toString('hex')
  if (!sameText(want, fields.get('x-amz-signature') ?? '')) return mismatch()

  let policy
  try {
    policy = JSON.parse(Buffer.from(encoded, 'base64').toString('utf8'))
  } catch {
    return refused(400, 'InvalidPolicyDocument', 'Invalid Policy: Invalid JSON.')
  }
  const expiration = Date.parse(policy?.expiration)
  if (!Array.isArray(policy?.conditions) || Number.isNaN(expiration))
    return refused(400, 'InvalidPolicyDocument', 'Invalid Policy: it needs expiration and conditions.')
  if (now > expiration) return denied('Policy expired.')
  const covered = new Set(['policy', 'x-amz-signature', 'bucket'])
  for (const condition of policy.conditions) {
    const rules = Array.isArray(condition) ? [condition] : Object.entries(condition ?? {}).map(([n, v]) => ['eq', `$${n}`, v])
    for (const [op, a, b] of rules) {
      if (op === 'content-length-range') {
        if (size < Number(a)) return refused(400, 'EntityTooSmall', 'Your proposed upload is smaller than the minimum allowed size')
        if (!(size <= Number(b))) return refused(400, 'EntityTooLarge', 'Your proposed upload exceeds the maximum allowed size')
        continue
      }
      const name = String(a).replace(/^\$/, '').toLowerCase()
      const value = fields.get(name) ?? ''
      const holds = op === 'eq' ? value === String(b) : op === 'starts-with' && value.startsWith(String(b))
      if (!holds) return denied(`Policy Condition failed: ${JSON.stringify([op, a, b])}`)
      covered.add(name)
    }
  }
  const extra = [...fields.keys()].filter(n => !covered.has(n) && !n.startsWith('x-ignore-'))
  return extra.length > 0 ? denied(`Extra input fields: ${extra.join(', ')}`) : { kind: 'verified' }
}

/**
 * The plain bytes of a request body, checked against what the signature says about it: its SHA-256, or the
 * `aws-chunked` framing the AWS SDKs stream uploads in (each chunk's signature when the chunks are signed).
 * @param {Buffer} body @param {PayloadCheck} payload @param {Headers} headers
 * @returns {{ kind: 'bytes', bytes: Buffer } | { kind: 'refused', failure: S3Failure }}
 */
export function checkedBody(body, payload, headers) {
  switch (payload.kind) {
    case 'unsigned':
      return { kind: 'bytes', bytes: body }
    case 'signed_payload':
      return sha256Hex(body) === payload.sha256
        ? { kind: 'bytes', bytes: body }
        : refused(400, 'XAmzContentSHA256Mismatch', "The provided 'x-amz-content-sha256' header does not match what was computed.")
    case 'chunked':
      return decodeChunks(body, payload.signing, headers)
    default:
      throw new Error(`unexpected payload check ${JSON.stringify(payload)}`)
  }
}

/** @param {Buffer} body @param {Extract<PayloadCheck, { kind: 'chunked' }>['signing']} signing @param {Headers} headers */
function decodeChunks(body, signing, headers) {
  const broken = () => refused(400, 'IncompleteBody', 'The aws-chunked body is malformed or does not match its decoded length.')
  let previous = signing?.seed ?? ''
  /** The next signature in the chain. */
  const next = (kind, parts) => {
    if (signing === null) return ''
    const text = [`${ALGORITHM}-${kind}`, signing.amzDate, signing.scope, previous, ...parts].join('\n')
    return hmac(signing.key, text).toString('hex')
  }
  const chunks = []
  let at = 0
  for (;;) {
    const eol = body.indexOf('\r\n', at)
    if (eol < 0) return broken()
    const [size, ...extensions] = body.subarray(at, eol).toString('latin1').split(';')
    if (!/^[0-9a-fA-F]+$/.test(size)) return broken()
    const end = eol + 2 + parseInt(size, 16)
    const chunk = body.subarray(eol + 2, end)
    if (end > body.length) return broken()
    if (signing !== null) {
      const want = next('PAYLOAD', [EMPTY_SHA256, sha256Hex(chunk)])
      if (!sameText(want, extensions.find(e => e.startsWith('chunk-signature='))?.slice('chunk-signature='.length) ?? ''))
        return mismatch()
      previous = want
    }
    if (chunk.length === 0) {
      at = end
      break
    }
    if (body.subarray(end, end + 2).toString('latin1') !== '\r\n') return broken()
    chunks.push(chunk)
    at = end + 2
  }
  if (signing !== null && headers.has('x-amz-trailer')) {
    const lines = body.subarray(at).toString('latin1').split('\r\n').filter(Boolean)
    const mark = 'x-amz-trailer-signature:'
    const trailers = lines.filter(l => !l.startsWith(mark)).map(l => `${l}\n`).join('')
    if (!sameText(next('TRAILER', [sha256Hex(trailers)]), lines.find(l => l.startsWith(mark))?.slice(mark.length) ?? '')) return mismatch()
  }
  const bytes = Buffer.concat(chunks)
  return Number(headers.get('x-amz-decoded-content-length')) === bytes.length ? { kind: 'bytes', bytes } : broken()
}
