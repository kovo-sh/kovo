/**
 * The lab's S3 fake (`packages/cli/assets/emulate-compat/s3/`, `services/aws.mjs`): AWS's own published signature
 * examples, refusals, uploads as the AWS SDKs send them, listing, and the lab wiring (bucket host names from the seed,
 * keys minted once into `.kovo/.env`). Container-free. One opt-in case (`KOVO_REQUIRE_DOCKER_TESTS=1`) builds the image
 * a lab builds and signs requests against it; the official S3 client runs in `scripts/emulate-compat/run.mts`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash, createHmac } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { strangerOwned } from './helpers/owner-labels.ts'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const load = (...path: string[]) => import(pathToFileURL(join(CLI, ...path)).href)
const sig: any = await load('assets', 'emulate-compat', 's3', 'signature.mjs')
const { createS3 }: any = await load('assets', 'emulate-compat', 's3', 'operations.mjs')
const { loadFixes }: any = await load('assets', 'emulate-compat', 'layer.mjs')
const { createProxy }: any = await load('assets', 'emulate-compat', 'proxy.mjs')
const { serviceHosts }: any = await load('assets', 'emulate-compat', 'https-front.mjs')
const vendors: any = await load('src', 'lab-vendors.mjs')
const { prepareEmulateBuild }: any = await load('src', 'lab-emulate.mjs')

/** The key pair of AWS's documentation examples, composed so no provider-shaped literal is committed. */
const DOC_KEY = {
  accessKeyId: ['AK', 'IA', 'IOSFODNN7', 'EXAMPLE'].join(''),
  secretAccessKey: ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYEXAMPLEKEY'].join('/'),
}
const DOC_DATE = '20130524T000000Z'
const DOC_NOW = Date.parse('2013-05-24T00:00:10Z')
const EMPTY = createHash('sha256').digest('hex')
const KEY = { accessKeyId: 'KOVOFAKELAB', secretAccessKey: 'kovofakelab' }
const BUCKET = 'app-a-uploads'
const NOW = Date.parse('2026-01-02T03:04:05Z')
const REGION = 'us-east-1'

interface Sent {
  method?: string
  path: string
  headers?: Record<string, string>
  body?: string | Buffer
}
const amzDate = (ms: number) => new Date(ms).toISOString().replace(/[-:]|\.\d+/g, '')

/** Sign a request in the `Authorization` header, as an SDK does. */
function signed(
  req: Sent,
  { key = KEY, at = NOW, host = 'emulate:4007', payload = '' } = {},
): Sent {
  const [path = '/', search = ''] = req.path.split('?')
  const hash =
    payload ||
    createHash('sha256')
      .update(req.body ?? '')
      .digest('hex')
  const own = { host, ...req.headers, 'x-amz-content-sha256': hash, 'x-amz-date': amzDate(at) }
  const signedHeaders = Object.keys(own).sort()
  const { scope, signature } = sig.signatureV4({
    request: { method: req.method ?? 'GET', path, search, headers: new Headers(own) },
    signedHeaders,
    payload: hash,
    amzDate: amzDate(at),
    region: REGION,
    secret: key.secretAccessKey,
  })
  const authorization =
    `AWS4-HMAC-SHA256 Credential=${key.accessKeyId}/${scope}, ` +
    `SignedHeaders=${signedHeaders.join(';')}, Signature=${signature}`
  return { ...req, headers: { ...own, authorization } }
}

/** A presigned path. */
function presigned(
  method: string,
  path: string,
  { at = NOW, expires = 60, host = 'emulate:4007', extra = {} } = {},
) {
  const query = new URLSearchParams({
    ...extra,
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${KEY.accessKeyId}/${amzDate(at).slice(0, 8)}/${REGION}/s3/aws4_request`,
    'X-Amz-Date': amzDate(at),
    'X-Amz-Expires': String(expires),
    'X-Amz-SignedHeaders': 'host',
  })
  const { signature } = sig.signatureV4({
    request: { method, path, search: `?${query}`, headers: new Headers({ host }) },
    signedHeaders: ['host'],
    payload: 'UNSIGNED-PAYLOAD',
    amzDate: amzDate(at),
    region: REGION,
    secret: KEY.secretAccessKey,
  })
  return `${path}?${query}&X-Amz-Signature=${signature}`
}

/** The fake behind the layer's request shape: `ask` sends one request and reads the answer. */
function fake(buckets = [{ name: BUCKET, publicRead: false }], key = KEY, now = NOW) {
  const s3 = createS3({ buckets, keys: [key], endpointHost: 'emulate', now: () => now })
  return async ({ method = 'GET', path, headers = {}, body = '' }: Sent) => {
    const res: Response = await s3({
      method,
      url: new URL(`http://emulate.invalid${path}`),
      headers: new Headers({ host: 'emulate:4007', ...headers }),
      body: async () => Buffer.from(body),
    })
    const text = await res.text()
    const all = (name: string) =>
      [...text.matchAll(new RegExp(`<${name}>([^<]*)</${name}>`, 'g'))].map(m => m[1])
    return { status: res.status, headers: res.headers, text, all, code: all('Code')[0] ?? null }
  }
}
type Ask = ReturnType<typeof fake>
const put = (ask: Ask, key: string, body: string | Buffer, headers = {}) =>
  ask(signed({ method: 'PUT', path: `/${BUCKET}/${key}`, body, headers }))

test("AWS's published Signature V4 examples verify, and one changed character does not", () => {
  const host = 'examplebucket.s3.amazonaws.com'
  const examples: [string, string, string, Record<string, string>, string][] = [
    [
      'GET',
      '/test.txt',
      '',
      { range: 'bytes=0-9' },
      'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
    ],
    [
      'GET',
      '/',
      '?lifecycle',
      {},
      'fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543',
    ],
    [
      'GET',
      '/',
      '?max-keys=2&prefix=J',
      {},
      '34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7',
    ],
  ]
  for (const [method, path, search, extra, signature] of examples) {
    const own = { host, ...extra, 'x-amz-content-sha256': EMPTY, 'x-amz-date': DOC_DATE }
    const authorization = (s: string) =>
      `AWS4-HMAC-SHA256 Credential=${DOC_KEY.accessKeyId}/20130524/us-east-1/s3/aws4_request,` +
      `SignedHeaders=${Object.keys(own).sort().join(';')},Signature=${s}`
    const verify = (s: string) =>
      sig.verifyRequest(
        { method, path, search, headers: new Headers({ ...own, authorization: authorization(s) }) },
        [DOC_KEY],
        DOC_NOW,
        `/examplebucket${path}`,
      )
    assert.equal(verify(signature).kind, 'verified', `${path}${search}`)
    const forged = `${signature.slice(0, -1)}${signature.endsWith('0') ? '1' : '0'}`
    assert.equal(verify(forged).failure.code, 'SignatureDoesNotMatch')
  }
  const search =
    `?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${DOC_KEY.accessKeyId}%2F20130524%2Fus-east-1%2Fs3%2Faws4_request` +
    `&X-Amz-Date=${DOC_DATE}&X-Amz-Expires=86400&X-Amz-SignedHeaders=host` +
    '&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404'
  const request = { method: 'GET', path: '/test.txt', search, headers: new Headers({ host }) }
  const at = (now: number) => sig.verifyRequest(request, [DOC_KEY], now, '/examplebucket/test.txt')
  assert.equal(at(DOC_NOW).kind, 'verified')
  assert.equal(at(DOC_NOW + 86_400_000).failure.message, 'Request has expired')
})

test("AWS's published chunk-signed upload example decodes, and a changed chunk is refused", () => {
  const seed = '4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9'
  const secret = `AWS4${DOC_KEY.secretAccessKey}`
  const key = ['20130524', 'us-east-1', 's3', 'aws4_request'].reduce<string | Buffer>(
    (k, part) => createHmac('sha256', k).update(part).digest(),
    secret,
  )
  const payload = {
    kind: 'chunked',
    signing: { key, amzDate: DOC_DATE, scope: '20130524/us-east-1/s3/aws4_request', seed },
  }
  const frame = (first: string) =>
    Buffer.from(
      `10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n${first}\r\n` +
        `400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n${'a'.repeat(1024)}\r\n` +
        '0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n',
    )
  const headers = new Headers({ 'x-amz-decoded-content-length': '66560' })
  assert.equal(sig.checkedBody(frame('a'.repeat(65536)), payload, headers).bytes.length, 66560)
  const changed = sig.checkedBody(frame(`b${'a'.repeat(65535)}`), payload, headers)
  assert.equal(changed.failure.code, 'SignatureDoesNotMatch')
})

test("a presigned URL in boto3's older form (Signature V2) verifies: AWS's published example", () => {
  const verify = (signature: string, now: number) =>
    sig.verifyRequest(
      {
        method: 'GET',
        path: '/photos/puppy.jpg',
        search: `?AWSAccessKeyId=${DOC_KEY.accessKeyId}&Signature=${encodeURIComponent(signature)}&Expires=1175139620`,
        headers: new Headers({ host: 'johnsmith.s3.amazonaws.com' }),
      },
      [DOC_KEY],
      now,
      '/johnsmith/photos/puppy.jpg',
    )
  assert.equal(verify('NpgCjnDzrM+WFzoENXmpNDUsSn8=', 1175139620_000).kind, 'verified')
  assert.equal(
    verify('NpgCjnDzrM+WFzoENXmpNDUsSn9=', 1175139620_000).failure.code,
    'SignatureDoesNotMatch',
  )
  assert.equal(
    verify('NpgCjnDzrM+WFzoENXmpNDUsSn8=', 1175139621_000).failure.message,
    'Request has expired',
  )
})

test('every bogus credential is refused with 403, and nothing it asked for happens', async () => {
  const ask = fake()
  assert.equal((await put(ask, 'mine.txt', 'private')).status, 200)
  const get = { path: `/${BUCKET}/mine.txt` }
  const wrong = { ...KEY, secretAccessKey: 'guessed' }
  const cases: [string, Sent, string][] = [
    ['no credential', get, 'AccessDenied'],
    ['unknown key', signed(get, { key: { ...KEY, accessKeyId: 'NOBODY' } }), 'InvalidAccessKeyId'],
    ['wrong secret', signed(get, { key: wrong }), 'SignatureDoesNotMatch'],
    ['old signature', signed(get, { at: NOW - 16 * 60_000 }), 'RequestTimeTooSkewed'],
    ['expired URL', { path: presigned('GET', get.path, { at: NOW - 120_000 }) }, 'AccessDenied'],
    [
      'URL for another object',
      { path: presigned('GET', `/${BUCKET}/x`).replace('/x?', '/mine.txt?') },
      'SignatureDoesNotMatch',
    ],
    [
      'URL for another method',
      { method: 'DELETE', path: presigned('GET', get.path) },
      'SignatureDoesNotMatch',
    ],
    [
      'unsigned x-amz header',
      { path: presigned('PUT', '/x'), method: 'PUT', headers: { 'x-amz-acl': 'public-read' } },
      'AccessDenied',
    ],
    ['another AWS service', { method: 'POST', path: '/sqs', body: '{}' }, 'MethodNotAllowed'],
  ]
  for (const [name, req, code] of cases) {
    const res = await ask(req)
    assert.equal(res.code, code, name)
    assert.ok(res.status === 403 || code === 'MethodNotAllowed', name)
  }
  assert.equal((await ask(signed(get))).text, 'private')
  assert.equal((await ask({ path: presigned('GET', get.path) })).text, 'private')
  const tampered = { ...signed({ method: 'PUT', path: get.path, body: 'a' }), body: 'b' }
  assert.equal((await ask(tampered)).code, 'XAmzContentSHA256Mismatch')
})

test('an anonymous read works only for a public bucket or a public-read object', async () => {
  const ask = fake([
    { name: BUCKET, publicRead: false },
    { name: 'app-a-public', publicRead: true },
  ])
  await put(ask, 'avatar.png', 'pub', { 'x-amz-acl': 'public-read' })
  await put(ask, 'secret.pdf', 'priv')
  await ask(signed({ method: 'PUT', path: '/app-a-public/logo.svg', body: 'logo' }))
  assert.equal((await ask({ path: `/${BUCKET}/avatar.png` })).text, 'pub')
  assert.equal((await ask({ path: '/app-a-public/logo.svg' })).text, 'logo')
  for (const path of [
    `/${BUCKET}/secret.pdf`,
    `/${BUCKET}/none`,
    `/${BUCKET}`,
    '/app-a-public',
    '/',
  ])
    assert.equal((await ask({ path })).status, 403, path)
  assert.equal((await ask({ method: 'DELETE', path: '/app-a-public/logo.svg' })).status, 403)
})

test('objects keep their headers and metadata; ranges, conditions and signed overrides answer as S3 does', async () => {
  const ask = fake()
  const path = `/${BUCKET}/a%20b/%C3%A9.txt`
  await ask(
    signed({
      method: 'PUT',
      path,
      body: 'hello',
      headers: { 'content-type': 'text/plain', 'x-amz-meta-owner': 'alice' },
    }),
  )
  const got = await ask(signed({ path }))
  assert.deepEqual(
    [got.text, got.headers.get('content-type'), got.headers.get('x-amz-meta-owner')],
    ['hello', 'text/plain', 'alice'],
  )
  const head = await ask(signed({ method: 'HEAD', path }))
  assert.deepEqual([head.status, head.text, head.headers.get('content-length')], [200, '', '5'])
  const range = await ask(signed({ path, headers: { range: 'bytes=-2' } }))
  assert.deepEqual(
    [range.status, range.text, range.headers.get('content-range')],
    [206, 'lo', 'bytes 3-4/5'],
  )
  assert.equal((await ask(signed({ path, headers: { range: 'bytes=9-' } }))).code, 'InvalidRange')
  const etag = String(got.headers.get('etag'))
  assert.equal((await ask(signed({ path, headers: { 'if-none-match': etag } }))).status, 304)
  const extra = { 'response-content-disposition': 'attachment; filename="x y.txt"' }
  const forced = await ask({ path: presigned('GET', path, { extra }) })
  assert.equal(forced.headers.get('content-disposition'), 'attachment; filename="x y.txt"')
  assert.equal((await ask(signed({ path: `${path}?tagging` }))).code, 'NotImplemented')
})

test('an unsigned-chunk upload stores the plain body, never its framing', async () => {
  const ask = fake()
  const send = (length: string) =>
    ask(
      signed(
        {
          method: 'PUT',
          path: `/${BUCKET}/s`,
          body: '5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n',
          headers: { 'content-encoding': 'aws-chunked', 'x-amz-decoded-content-length': length },
        },
        { payload: 'STREAMING-UNSIGNED-PAYLOAD-TRAILER' },
      ),
    )
  assert.equal((await send('6')).code, 'IncompleteBody')
  assert.equal((await send('5')).status, 200)
  const got = await ask(signed({ path: `/${BUCKET}/s` }))
  assert.deepEqual([got.text, got.headers.get('content-encoding')], ['hello', null])
})

test('listing pages through every key and common prefix once, in byte order, for both list versions', async () => {
  const ask = fake()
  const keys = ['B', 'a', 'dir/1', 'dir/2', 'dir0', 'z&<']
  for (const key of keys) await put(ask, encodeURIComponent(key).replaceAll('%2F', '/'), 'x')
  for (const [version, tokenTag, param] of [
    ['&list-type=2', 'NextContinuationToken', 'continuation-token'],
    ['', 'NextMarker', 'marker'],
  ]) {
    const seen: string[] = []
    let next = ''
    do {
      const res = await ask(
        signed({ path: `/${BUCKET}?delimiter=%2F&max-keys=1${version}${next}` }),
      )
      seen.push(
        ...res.all('Key'),
        ...[...res.text.matchAll(/<CommonPrefixes><Prefix>([^<]*)/g)].map(m => String(m[1])),
      )
      const token = res.all(String(tokenTag))[0]
      next =
        token === undefined
          ? ''
          : `&${param}=${encodeURIComponent(token.replace('&amp;', '&').replace('&lt;', '<'))}`
      assert.equal(res.all('IsTruncated')[0], String(next !== ''))
    } while (next !== '')
    assert.deepEqual(seen, ['B', 'a', 'dir/', 'dir0', 'z&amp;&lt;'])
  }
})

test('multipart: parts join in order; a wrong ETag, order or small part is refused; an abort forgets it', async () => {
  const ask = fake()
  const path = `/${BUCKET}/big`
  const start = async () =>
    (await ask(signed({ method: 'POST', path: `${path}?uploads` }))).all('UploadId')[0]
  const id = await start()
  const part = async (n: number, body: Buffer) =>
    String(
      (
        await ask(signed({ method: 'PUT', path: `${path}?partNumber=${n}&uploadId=${id}`, body }))
      ).headers.get('etag'),
    )
  const [one, two] = [
    await part(1, Buffer.alloc(5 * 1024 * 1024, 1)),
    await part(2, Buffer.from('end')),
  ]
  const complete = (list: [number, string][]) =>
    ask(
      signed({
        method: 'POST',
        path: `${path}?uploadId=${id}`,
        body: `<CompleteMultipartUpload>${list.map(([n, e]) => `<Part><PartNumber>${n}</PartNumber><ETag>${e}</ETag></Part>`).join('')}</CompleteMultipartUpload>`,
      }),
    )
  assert.equal(
    (
      await complete([
        [1, two],
        [2, two],
      ])
    ).code,
    'InvalidPart',
  )
  assert.equal(
    (
      await complete([
        [2, two],
        [1, one],
      ])
    ).code,
    'InvalidPartOrder',
  )
  assert.equal(
    (
      await complete([
        [2, two],
        [3, await part(3, Buffer.from('x'))],
      ])
    ).code,
    'EntityTooSmall',
  )
  assert.equal(
    (await ask(signed({ path }))).code,
    'NoSuchKey',
    'nothing is stored before it completes',
  )
  assert.match(
    (
      await complete([
        [1, one],
        [2, two],
      ])
    ).text,
    /<ETag>&quot;[0-9a-f]{32}-2&quot;<\/ETag>/,
  )
  const head = await ask(signed({ method: 'HEAD', path }))
  assert.equal(head.headers.get('content-length'), String(5 * 1024 * 1024 + 3))
  const other = await start()
  assert.equal(
    (await ask(signed({ method: 'DELETE', path: `${path}?uploadId=${other}` }))).status,
    204,
  )
  assert.equal((await ask(signed({ path: `${path}?uploadId=${other}` }))).code, 'NoSuchUpload')
})

test('a browser form upload needs a valid policy signature, every condition met and no extra field', async () => {
  const ask = fake()
  const upload = async (change: Record<string, string> = {}, secret = KEY.secretAccessKey) => {
    const policy = Buffer.from(
      JSON.stringify({
        expiration: new Date(NOW + 60_000).toISOString(),
        conditions: [
          { bucket: BUCKET },
          ['starts-with', '$key', 'alice/'],
          ['content-length-range', 1, 4],
          { 'x-amz-algorithm': 'AWS4-HMAC-SHA256' },
          ['starts-with', '$x-amz-credential', ''],
          ['starts-with', '$x-amz-date', ''],
        ],
      }),
    ).toString('base64')
    const day = amzDate(NOW).slice(0, 8)
    const key = [day, REGION, 's3', 'aws4_request'].reduce<string | Buffer>(
      (k, p) => createHmac('sha256', k).update(p).digest(),
      `AWS4${secret}`,
    )
    const fields: Record<string, string> = {
      key: 'alice/${filename}',
      Policy: policy,
      'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
      'X-Amz-Credential': `${KEY.accessKeyId}/${day}/${REGION}/s3/aws4_request`,
      'X-Amz-Date': amzDate(NOW),
      'X-Amz-Signature': createHmac('sha256', key).update(policy).digest('hex'),
      file: 'data',
      ...change,
    }
    const form = new FormData()
    for (const [name, value] of Object.entries(fields))
      form.append(name, name === 'file' ? new File([value], 'a.txt') : value)
    const encoded = new Response(form)
    return ask({
      method: 'POST',
      path: `/${BUCKET}`,
      headers: { 'content-type': String(encoded.headers.get('content-type')) },
      body: Buffer.from(await encoded.arrayBuffer()),
    })
  }
  assert.equal((await upload()).status, 204)
  assert.equal((await ask(signed({ path: `/${BUCKET}/alice/a.txt` }))).text, 'data')
  assert.equal((await upload({}, 'guessed')).code, 'SignatureDoesNotMatch')
  assert.equal((await upload({ key: 'mallory/x' })).code, 'AccessDenied')
  assert.equal((await upload({ file: 'too long' })).code, 'EntityTooLarge')
  assert.match((await upload({ acl: 'public-read' })).text, /Extra input fields: acl/)
})

test('buckets are addressed by path, by <bucket>.<endpoint> and by the real AWS host names', async () => {
  const ask = fake()
  await put(ask, 'k', 'v')
  for (const host of [
    `${BUCKET}.s3.lab.test:4007`,
    `${BUCKET}.s3.amazonaws.com`,
    `${BUCKET}.s3.eu-west-1.amazonaws.com`,
  ])
    assert.equal((await ask(signed({ path: '/k' }, { host }))).text, 'v', host)
  assert.equal(
    (await ask(signed({ path: `/${BUCKET}/k` }, { host: 's3.us-east-1.amazonaws.com' }))).text,
    'v',
  )
  assert.equal(
    (
      await ask(
        signed({
          method: 'POST',
          path: `/${BUCKET}?delete`,
          body: '<Delete><Object><Key>k</Key></Object></Delete>',
        }),
      )
    ).status,
    200,
  )
  assert.equal((await ask(signed({ path: `/${BUCKET}/k` }))).code, 'NoSuchKey')
})

test('a browser upload from another origin passes its preflight and can read the ETag', async () => {
  const ask = fake()
  const headers = {
    origin: 'http://app:3000',
    'access-control-request-method': 'PUT',
    'access-control-request-headers': 'content-type',
  }
  const preflight = await ask({ method: 'OPTIONS', path: `/${BUCKET}/k`, headers })
  assert.equal(preflight.status, 200)
  assert.equal(preflight.headers.get('access-control-allow-headers'), 'content-type')
  const uploaded = await ask({
    method: 'PUT',
    path: presigned('PUT', `/${BUCKET}/k`),
    headers: { origin: 'http://app:3000' },
    body: 'x',
  })
  assert.equal(uploaded.headers.get('access-control-allow-origin'), '*')
  assert.match(String(uploaded.headers.get('access-control-expose-headers')), /\betag\b/)
})

test('through the layer proxy: S3 is answered without Emulate, HEAD keeps its length, and the seed is checked', async t => {
  const seed = {
    aws: { port: 4007, baseUrl: 'http://emulate:4007', s3: { buckets: [{ name: BUCKET }] } },
  }
  const env = {
    KOVO_S3_ACCESS_KEY_ID: KEY.accessKeyId,
    KOVO_S3_SECRET_ACCESS_KEY: KEY.secretAccessKey,
  }
  const host = { env, log: () => {}, fronted: [] }
  const fixes = (await loadFixes(['aws'], seed, host)).get('aws')
  // Port 1 stands for Emulate: a request that reached it would answer 502.
  const server: http.Server = createProxy({ service: 'aws', upstreamPort: 1, fixes, log: () => {} })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => new Promise(r => server.close(r)))
  const { port } = server.address() as AddressInfo
  const send = async (req: Sent) => {
    const { method, path, headers, body } = signed(req, {
      at: Date.now(),
      host: `127.0.0.1:${port}`,
    })
    const { host: _host, ...rest } = headers!
    return fetch(`http://127.0.0.1:${port}${path}`, {
      method: method ?? 'GET',
      headers: rest,
      ...(body === undefined ? {} : { body: String(body) }),
    })
  }
  assert.equal((await send({ method: 'PUT', path: `/${BUCKET}/k`, body: 'four' })).status, 200)
  const head = await send({ method: 'HEAD', path: `/${BUCKET}/k` })
  assert.deepEqual([head.status, head.headers.get('content-length')], [200, '4'])
  assert.equal((await fetch(`http://127.0.0.1:${port}/`)).status, 403)

  await assert.rejects(
    loadFixes(['aws'], seed, { ...host, env: {} }),
    /needs KOVO_S3_ACCESS_KEY_ID/,
  )
  await assert.rejects(loadFixes(['aws'], { aws: {} }, host), /lists no aws\.s3\.buckets/)
  const bad = { aws: { s3: { buckets: [{ name: 'Not A Bucket' }] } } }
  await assert.rejects(loadFixes(['aws'], bad, host), /is not an S3 bucket name/)
})

test('a lab that fakes S3 routes its bucket hosts and gets one key pair in .kovo/.env, minted once', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-s3-lab-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const seed = { aws: { port: 4007, region: 'eu-west-1', s3: { buckets: [{ name: BUCKET }] } } }
  writeFileSync(join(repo, '.kovo', 'emulate.config.json'), JSON.stringify(seed))
  writeFileSync(
    join(repo, '.kovo', 'lab.json'),
    JSON.stringify({ vendors: { aws: { uses: ['s3_objects'] } } }),
  )
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  const hosts = [
    's3.amazonaws.com',
    's3.eu-west-1.amazonaws.com',
    `${BUCKET}.s3.amazonaws.com`,
    `${BUCKET}.s3.eu-west-1.amazonaws.com`,
  ]
  const routes = await vendors.fakeVendorRoutes(repo, settled.vendors, [
    { service: 'aws', composeService: 'emulate' },
  ])
  assert.deepEqual(
    routes.map((r: { host: string }) => r.host),
    hosts,
  )
  const blocked = await vendors.fakedVendorHosts(repo, settled.vendors)
  assert.deepEqual(
    blocked.map((r: { host: string }) => r.host),
    hosts,
  )
  assert.deepEqual(
    [...(await serviceHosts(['aws'], seed)).keys()],
    hosts,
    'the layer serves the same hosts',
  )

  const env = readFileSync(join(repo, '.kovo', '.env'), 'utf8')
  assert.match(
    env,
    /^KOVO_S3_ACCESS_KEY_ID=KOVOFAKE[0-9a-f]{40}\nKOVO_S3_SECRET_ACCESS_KEY=kovofake[0-9a-f]{40}\n$/,
  )
  assert.ok(!JSON.stringify(settled).includes('kovofake'), 'no key in the report')
  await vendors.settleLabVendors(repo)
  assert.equal(readFileSync(join(repo, '.kovo', '.env'), 'utf8'), env)
})

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
test(
  'the image a lab builds serves S3 beside the pinned Emulate and refuses a wrong secret',
  {
    skip: REQUIRE_DOCKER ? false : 'set KOVO_REQUIRE_DOCKER_TESTS=1 (builds an image)',
  },
  async t => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-s3-docker-'))
    const name = `kovo-s3-fake-${process.pid}`
    const docker = (...args: string[]) => {
      const run = spawnSync('docker', args, { encoding: 'utf8' })
      assert.equal(run.status, 0, `docker ${args[0]}: ${run.stderr}`)
      return run.stdout.trim()
    }
    t.after(() => {
      spawnSync('docker', ['rm', '-f', name])
      spawnSync('docker', ['image', 'rm', name])
      rmSync(repo, { recursive: true, force: true })
    })
    mkdirSync(join(repo, '.kovo'))
    const seedFile = join(repo, '.kovo', 'emulate.config.json')
    const seed = {
      aws: {
        port: 4007,
        baseUrl: 'http://emulate:4007',
        strict_scopes: true,
        s3: { buckets: [{ name: BUCKET }] },
      },
    }
    writeFileSync(seedFile, JSON.stringify(seed))
    chmodSync(seedFile, 0o644)
    assert.equal(prepareEmulateBuild(repo).kind, 'written')
    docker('build', '-q', '-t', name, join(repo, '.kovo', 'emulate'))
    docker(
      'run',
      '-d',
      ...strangerOwned,
      '--name',
      name,
      '--read-only',
      '--tmpfs',
      '/tmp',
      '--cap-drop=ALL',
      '--security-opt',
      'no-new-privileges',
      '-p',
      '127.0.0.1::4007',
      '-v',
      `${seedFile}:/cfg/emulate.config.json:ro`,
      '-e',
      `KOVO_S3_ACCESS_KEY_ID=${KEY.accessKeyId}`,
      '-e',
      `KOVO_S3_SECRET_ACCESS_KEY=${KEY.secretAccessKey}`,
      name,
      'start',
      '--host',
      '0.0.0.0',
      '--seed',
      '/cfg/emulate.config.json',
      '--service',
      'aws',
    )
    const host = docker('port', name, '4007').split('\n')[0]!
    const send = async (req: Sent, key = KEY) => {
      const { headers, ...rest } = signed(req, { at: Date.now(), host, key })
      const { host: _host, ...sent } = headers!
      return fetch(`http://${host}${req.path}`, {
        method: rest.method ?? 'GET',
        headers: sent,
        ...(rest.body === undefined ? {} : { body: String(rest.body) }),
      })
    }
    await t.waitFor(() => fetch(`http://${host}/`), { interval: 200, timeout: 60_000 })
    assert.equal((await send({ method: 'PUT', path: `/${BUCKET}/k`, body: 'v' })).status, 200)
    assert.equal(await (await send({ path: `/${BUCKET}/k` })).text(), 'v')
    assert.equal(
      (await send({ path: `/${BUCKET}/k` }, { ...KEY, secretAccessKey: 'guessed' })).status,
      403,
    )
  },
)
