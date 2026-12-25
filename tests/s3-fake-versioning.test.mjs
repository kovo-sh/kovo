/**
 * Bucket versioning in the lab's S3 fake (`packages/cli/assets/emulate-compat/s3/`): PutBucketVersioning,
 * GetBucketVersioning and ListObjectVersions, version ids on object calls, delete markers, the signature check on
 * each, and the conditions a write or a copy may carry. Container-free; the official S3 client runs the same calls in `scripts/emulate-compat/run.mts`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { createS3 } from '../packages/cli/assets/emulate-compat/s3/operations.mjs'
import { signatureV4 } from '../packages/cli/assets/emulate-compat/s3/signature.mjs'

const KEY = { accessKeyId: 'KOVOFAKELAB', secretAccessKey: 'kovofakelab' }
const REGION = 'us-east-1'
const HOST = 'emulate:4007'
const NOW = Date.parse('2026-01-02T03:04:05Z')
const AMZ_DATE = '20260102T030405Z'
const B = '/app-a-uploads'
const PUBLIC = '/app-a-public'

/** A fake with one private and one public bucket: `anonymous` sends a request as is, `ask` signs it first. */
function fake() {
  const s3 = createS3({
    buckets: [
      { name: B.slice(1), publicRead: false },
      { name: PUBLIC.slice(1), publicRead: true },
    ],
    keys: [KEY],
    endpointHost: 'emulate',
    now: () => NOW,
  })
  const anonymous = async (method, path, { body = '', headers = {} } = {}) => {
    const res = await s3({
      method,
      url: new URL(`http://emulate.invalid${path}`),
      headers: new Headers({ host: HOST, ...headers }),
      body: async () => Buffer.from(body),
    })
    const text = await res.text()
    const all = name =>
      [...text.matchAll(new RegExp(`<${name}>([^<]*)</${name}>`, 'g'))].map(m => m[1])
    return {
      status: res.status,
      text,
      all,
      code: all('Code')[0],
      version: res.headers.get('x-amz-version-id'),
      marker: res.headers.get('x-amz-delete-marker'),
      headers: res.headers,
    }
  }
  const ask = (method, target, { body = '', headers = {}, secret = KEY.secretAccessKey } = {}) => {
    const [path, search = ''] = target.split('?')
    const payload = createHash('sha256').update(body).digest('hex')
    const own = {
      host: HOST,
      ...headers,
      'x-amz-content-sha256': payload,
      'x-amz-date': AMZ_DATE,
    }
    const signedHeaders = Object.keys(own).sort()
    const { scope, signature } = signatureV4({
      request: { method, path, search, headers: new Headers(own) },
      signedHeaders,
      payload,
      amzDate: AMZ_DATE,
      region: REGION,
      secret,
    })
    const authorization =
      `AWS4-HMAC-SHA256 Credential=${KEY.accessKeyId}/${scope}, ` +
      `SignedHeaders=${signedHeaders.join(';')}, Signature=${signature}`
    return anonymous(method, target, { body, headers: { ...own, authorization } })
  }
  const setVersioning = (status, bucket = B) =>
    ask('PUT', `${bucket}?versioning`, {
      body: `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>${status}</Status></VersioningConfiguration>`,
    })
  const put = async (key, body, headers = {}) =>
    (await ask('PUT', `${B}/${key}`, { body, headers })).version
  return { anonymous, ask, setVersioning, put }
}

/** The rows of a ListObjectVersions answer, in order: `<key> <version id> <v|marker>[ latest]`. */
const rows = answer =>
  [...answer.text.matchAll(/<(Version|DeleteMarker)>(.*?)<\/\1>/g)].map(([, kind, row]) => {
    const of = name => new RegExp(`<${name}>([^<]*)</${name}>`).exec(row)?.[1]
    const latest = of('IsLatest') === 'true' ? ' latest' : ''
    return `${of('Key')} ${of('VersionId')} ${kind === 'Version' ? 'v' : 'marker'}${latest}`
  })

test('a bucket reports no versioning status until one is set, and refuses a malformed one', async () => {
  const { ask, setVersioning } = fake()
  const status = async () => (await ask('GET', `${B}?versioning`)).all('Status')
  assert.deepEqual(await status(), [])
  for (const want of ['Enabled', 'Suspended', 'Enabled']) {
    assert.equal((await setVersioning(want)).status, 200)
    assert.deepEqual(await status(), [want])
  }
  assert.equal((await setVersioning('On')).code, 'MalformedXML')
  assert.equal((await ask('PUT', `${B}?versioning`)).code, 'MalformedXML')
  const config = inner => ({ body: `<VersioningConfiguration>${inner}</VersioningConfiguration>` })
  const noStatus = await ask('PUT', `${B}?versioning`, config(' '))
  assert.equal(noStatus.code, 'IllegalVersioningConfigurationException')
  const mfa = config('<Status>Suspended</Status><MfaDelete>Enabled</MfaDelete>')
  assert.equal((await ask('PUT', `${B}?versioning`, mfa)).code, 'NotImplemented')
  assert.deepEqual(await status(), ['Enabled'])
  assert.equal((await setVersioning('Enabled', '/app-a-none')).code, 'NoSuchBucket')
  assert.equal((await ask('GET', '/app-a-none?versions')).code, 'NoSuchBucket')
  assert.equal((await ask('PUT', '/app-a-none?versions')).code, 'MethodNotAllowed')
})

test('a bucket that never had versioning names no versions and deletes for good', async () => {
  const { ask, put } = fake()
  assert.equal(await put('a', 'one'), null)
  assert.equal(await put('a', 'two'), null)
  assert.equal((await ask('GET', `${B}/a`)).version, null)
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), ['a null v latest'])
  assert.equal((await ask('GET', `${B}/a?versionId=null`)).text, 'two')
  const gone = await ask('DELETE', `${B}/a`)
  assert.deepEqual([gone.status, gone.version, gone.marker], [204, null, null])
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), [])
})

test('with versioning on, every write is kept, a delete adds a marker, and removing the marker restores the object', async () => {
  const { ask, setVersioning, put } = fake()
  await put('a', 'before')
  await setVersioning('Enabled')
  assert.equal((await ask('GET', `${B}/a`)).version, 'null')
  const [v1, v2] = [await put('a', 'one'), await put('a', 'two')]
  assert.ok(v1 && v2 && v1 !== v2)
  const read = async (id = '') => {
    const r = await ask('GET', `${B}/a${id && `?versionId=${id}`}`)
    return [r.text, r.version]
  }
  assert.deepEqual(await read(), ['two', v2])
  assert.deepEqual(await read(v1), ['one', v1])
  assert.deepEqual(await read('null'), ['before', 'null'])
  const head = await ask('HEAD', `${B}/a?versionId=${v1}`)
  assert.deepEqual([head.status, head.version, head.headers.get('content-length')], [200, v1, '3'])

  const deleted = await ask('DELETE', `${B}/a`)
  assert.deepEqual([deleted.status, deleted.marker], [204, 'true'])
  const hidden = await ask('GET', `${B}/a`)
  assert.deepEqual(
    [hidden.status, hidden.code, hidden.marker, hidden.version],
    [404, 'NoSuchKey', 'true', deleted.version],
  )
  const marker = await ask('HEAD', `${B}/a?versionId=${deleted.version}`)
  assert.deepEqual(
    [marker.status, marker.marker, marker.headers.get('allow')],
    [405, 'true', 'DELETE'],
  )
  assert.deepEqual((await ask('GET', `${B}?list-type=2`)).all('Key'), [])
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), [
    `a ${deleted.version} marker latest`,
    `a ${v2} v`,
    `a ${v1} v`,
    'a null v',
  ])
  assert.equal((await ask('DELETE', B)).code, 'BucketNotEmpty')
  const ifNew = { headers: { 'if-none-match': '*' }, body: 'x' }
  assert.equal((await ask('PUT', `${B}/a`, ifNew)).status, 200, 'a deleted key counts as absent')
  assert.equal((await ask('PUT', `${B}/a`, ifNew)).code, 'PreconditionFailed')
  await ask('DELETE', `${B}/a?versionId=${(await ask('GET', `${B}/a`)).version}`)

  const undone = await ask('DELETE', `${B}/a?versionId=${deleted.version}`)
  assert.deepEqual([undone.status, undone.version, undone.marker], [204, deleted.version, 'true'])
  assert.deepEqual(await read(), ['two', v2])
  const removed = await ask('DELETE', `${B}/a?versionId=${v2}`)
  assert.deepEqual([removed.version, removed.marker], [v2, null])
  assert.deepEqual(await read(), ['one', v1])
  assert.equal((await ask('GET', `${B}/a?versionId=${v2}`)).code, 'NoSuchVersion')
  for (const id of ['nonsense', '']) {
    assert.equal((await ask('GET', `${B}/a?versionId=${id}`)).code, 'InvalidArgument')
    assert.equal((await ask('DELETE', `${B}/a?versionId=${id}`)).code, 'InvalidArgument')
  }
  assert.equal((await ask('PUT', `${B}/a?versionId=${v1}`)).code, 'InvalidArgument')
})

test('while versioning is suspended, writes and deletes replace only the null version', async () => {
  const { ask, setVersioning, put } = fake()
  await setVersioning('Enabled')
  const v1 = await put('a', 'one')
  await setVersioning('Suspended')
  assert.equal(await put('a', 'two'), null)
  await put('a', 'three')
  assert.equal((await ask('GET', `${B}/a`)).version, 'null')
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), ['a null v latest', `a ${v1} v`])
  const deleted = await ask('DELETE', `${B}/a`)
  assert.deepEqual([deleted.version, deleted.marker], ['null', 'true'])
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), ['a null marker latest', `a ${v1} v`])
  assert.equal((await ask('GET', `${B}/a?versionId=${v1}`)).text, 'one')
})

/** Every page of a version listing; `between` runs on each page before the next is asked for. */
async function pages(ask, query, between = async () => {}) {
  const seen = []
  let next = ''
  do {
    const page = await ask('GET', `${B}?versions${query}${next}`)
    assert.equal(page.status, 200, page.text)
    seen.push(page)
    await between(page)
    const [key, id] = ['NextKeyMarker', 'NextVersionIdMarker'].map(name => page.all(name)[0])
    assert.equal(page.all('IsTruncated')[0], String(key !== undefined))
    next =
      key === undefined
        ? null
        : `&key-marker=${key}${id === undefined ? '' : `&version-id-marker=${id}`}`
  } while (next !== null)
  return seen
}

test('ListObjectVersions pages through every version once, for any page size, prefix or delimiter', async () => {
  const { ask, setVersioning, put } = fake()
  await put('b', 'null version')
  await setVersioning('Enabled')
  for (const key of ['b', 'dir/1', 'a%20%26', 'b', 'dir/2', 'c', 'dir/1']) await put(key, key)
  await ask('DELETE', `${B}/b`)
  const url = '&encoding-type=url'
  const whole = rows(await ask('GET', `${B}?versions${url}`))
  assert.deepEqual(
    whole.map(r => r.split(' ')[0]),
    ['a%20%26', 'b', 'b', 'b', 'b', 'c', 'dir/1', 'dir/1', 'dir/2'],
  )
  for (const size of [1, 2, 3, 4])
    assert.deepEqual((await pages(ask, `${url}&max-keys=${size}`)).flatMap(rows), whole)
  const inDir = (await pages(ask, '&prefix=dir%2F&max-keys=1')).flatMap(rows)
  assert.deepEqual(inDir, whole.slice(-3))
  const grouped = await pages(ask, `${url}&delimiter=%2F&max-keys=1`)
  assert.deepEqual(grouped.flatMap(rows), whole.slice(0, -3))
  const prefixes = grouped.flatMap(p => [...p.text.matchAll(/<CommonPrefixes><Prefix>([^<]*)/g)])
  assert.deepEqual(
    prefixes.map(m => m[1]),
    ['dir/'],
  )
  assert.deepEqual(rows(await ask('GET', `${B}?versions&key-marker=b${url}`)), whole.slice(5))
  const bad = query => ask('GET', `${B}?versions${query}`)
  assert.equal((await bad('&version-id-marker=null')).code, 'InvalidArgument')
  assert.equal((await bad('&key-marker=b&version-id-marker=nonsense')).code, 'InvalidArgument')
})

test('a reset that deletes each listed page before asking for the next empties the bucket', async () => {
  for (const size of [1, 2, 3]) {
    const { ask, setVersioning, put } = fake()
    await setVersioning('Enabled')
    for (const key of ['a', 'a', 'b']) await put(key, 'x')
    await setVersioning('Suspended')
    await put('a', 'null version')
    await setVersioning('Enabled')
    for (const key of ['a', 'b', 'c']) await put(key, 'y')
    await ask('DELETE', `${B}/b`)
    await pages(ask, `&max-keys=${size}`, async page => {
      const objects = rows(page).map(row => {
        const [key, id] = row.split(' ')
        return `<Object><Key>${key}</Key><VersionId>${id}</VersionId></Object>`
      })
      const body = `<Delete>${objects.join('')}</Delete>`
      const done = await ask('POST', `${B}?delete`, { body })
      assert.equal(done.all('Key').length, objects.length)
      assert.equal(done.code, undefined)
    })
    assert.deepEqual(rows(await ask('GET', `${B}?versions`)), [], `page size ${size}`)
    assert.equal((await ask('DELETE', B)).status, 204)
  }
})

test('a batch delete answers each object with its marker or version, and a bad id fails alone', async () => {
  const { ask, setVersioning, put } = fake()
  await setVersioning('Enabled')
  const v1 = await put('a', 'one')
  const batch = (objects, quiet = '') =>
    ask('POST', `${B}?delete`, { body: `<Delete>${quiet}${objects}</Delete>` })
  const added = await batch('<Object><Key>a</Key></Object>')
  const [marker] = added.all('DeleteMarkerVersionId')
  assert.deepEqual([added.all('DeleteMarker'), added.all('VersionId')], [['true'], []])
  assert.equal((await ask('GET', `${B}/a`)).version, marker)
  const objects = [marker, 'nonsense'].map(
    id => `<Object><Key>a</Key><VersionId>${id}</VersionId></Object>`,
  )
  const mixed = await batch(objects.join(''), '<Quiet>true</Quiet>')
  assert.deepEqual([mixed.all('Code'), mixed.all('VersionId')], [['InvalidArgument'], ['nonsense']])
  assert.equal((await ask('GET', `${B}/a`)).version, v1)
})

test('copies, multipart uploads and their parts name the versions they read and write', async () => {
  const { ask, setVersioning, put } = fake()
  await setVersioning('Enabled')
  const v1 = await put('a', 'one', { 'x-amz-meta-owner': 'alice' })
  await put('a', 'two')
  const from = id => ({ headers: { 'x-amz-copy-source': `${B}/a?versionId=${id}` } })
  const copy = await ask('PUT', `${B}/copy`, from(v1))
  assert.equal(copy.headers.get('x-amz-copy-source-version-id'), v1)
  const copied = await ask('GET', `${B}/copy`)
  assert.deepEqual(
    [copied.text, copied.version, copied.headers.get('x-amz-meta-owner')],
    ['one', copy.version, 'alice'],
  )

  const [id] = (await ask('POST', `${B}/big?uploads`)).all('UploadId')
  const part = await ask('PUT', `${B}/big?partNumber=1&uploadId=${id}`, from(v1))
  assert.equal(part.headers.get('x-amz-copy-source-version-id'), v1)
  const [etag] = part.all('ETag')
  const body = `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>${etag}</ETag></Part></CompleteMultipartUpload>`
  const done = await ask('POST', `${B}/big?uploadId=${id}`, { body })
  assert.ok(done.version)
  const big = await ask('GET', `${B}/big`)
  assert.deepEqual([big.text, big.version], ['one', done.version])

  const marker = (await ask('DELETE', `${B}/a`)).version
  assert.equal((await ask('PUT', `${B}/copy`, from(marker))).code, 'InvalidRequest')
  const current = { headers: { 'x-amz-copy-source': `${B}/a` } }
  assert.equal((await ask('PUT', `${B}/copy`, current)).code, 'NoSuchKey')
})

test('every versioning call needs a valid signature, and a refused one changes nothing', async () => {
  const { anonymous, ask, setVersioning, put } = fake()
  await setVersioning('Enabled')
  const v1 = await put('a', 'one')
  const body = '<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>'
  const calls = [
    ['PUT', `${B}?versioning`, { body }],
    ['GET', `${B}?versioning`],
    ['GET', `${B}?versions`],
    ['GET', `${B}/a?versionId=${v1}`],
    ['DELETE', `${B}/a?versionId=${v1}`],
    ['DELETE', `${B}/a`],
  ]
  for (const [method, path, init] of calls) {
    const name = `${method} ${path}`
    assert.equal((await anonymous(method, path, init)).code, 'AccessDenied', name)
    const forged = await ask(method, path, { ...init, secret: 'guessed' })
    assert.equal(forged.code, 'SignatureDoesNotMatch', name)
  }
  assert.deepEqual((await ask('GET', `${B}?versioning`)).all('Status'), ['Enabled'])
  assert.deepEqual(rows(await ask('GET', `${B}?versions`)), [`a ${v1} v latest`])
})

test('an anonymous read of an older version needs that version to be public-read itself', async () => {
  const { anonymous, ask, setVersioning, put } = fake()
  await setVersioning('Enabled')
  await setVersioning('Enabled', PUBLIC)
  const open = await put('a', 'open', { 'x-amz-acl': 'public-read' })
  const shut = await put('a', 'shut')
  assert.equal((await anonymous('GET', `${B}/a?versionId=${open}`)).text, 'open')
  assert.equal((await anonymous('GET', `${B}/a?versionId=${shut}`)).status, 403)
  assert.equal((await anonymous('GET', `${B}/a`)).status, 403)
  const { version } = await ask('PUT', `${PUBLIC}/logo`, { body: 'old' })
  await ask('PUT', `${PUBLIC}/logo`, { body: 'new' })
  assert.equal((await anonymous('GET', `${PUBLIC}/logo`)).text, 'new')
  assert.equal((await anonymous('GET', `${PUBLIC}/logo?versionId=${version}`)).status, 403)
  assert.equal((await anonymous('GET', `${PUBLIC}?versions`)).status, 403)
})

const REFUSED = [412, 'PreconditionFailed']
const outcome = answer => [answer.status, answer.code]

test('of two writers holding the same ETag, If-Match lets the first through and refuses the second', async () => {
  const { ask, setVersioning, put } = fake()
  const write = (key, body, headers) => ask('PUT', `${B}/${key}`, { body, headers })
  const read = async key => (await ask('GET', `${B}/${key}`)).text
  await put('a', 'base')
  const etag = (await ask('HEAD', `${B}/a`)).headers.get('etag')
  assert.equal((await write('a', 'first', { 'if-match': etag })).status, 200)
  assert.deepEqual(outcome(await write('a', 'second', { 'if-match': etag })), REFUSED)
  assert.equal(await read('a'), 'first')
  const copyOver = { 'x-amz-copy-source': `${B}/a`, 'if-match': etag }
  await put('b', 'other')
  assert.deepEqual(outcome(await write('b', '', copyOver)), REFUSED)
  assert.equal(await read('b'), 'other')

  assert.deepEqual(outcome(await write('none', 'x', { 'if-match': etag })), [404, 'NoSuchKey'])
  // S3 takes only `*` in a write's If-None-Match.
  const notStar = await write('a', 'x', { 'if-none-match': etag })
  assert.deepEqual(outcome(notStar), [501, 'NotImplemented'])
  assert.equal(await read('a'), 'first')
  const dated = { 'if-unmodified-since': new Date(NOW - 60_000).toUTCString() }
  assert.equal((await write('a', 'dated', dated)).status, 200, 'a write has no date condition')
  await setVersioning('Enabled')
  await ask('DELETE', `${B}/a`)
  assert.equal((await write('a', 'x', { 'if-match': etag })).code, 'NoSuchKey', 'deleted is absent')
})

test('completing a multipart upload honours If-Match and If-None-Match, and a refused one can be retried', async () => {
  const { ask, put } = fake()
  const start = async key => {
    const [id] = (await ask('POST', `${B}/${key}?uploads`)).all('UploadId')
    const part = await ask('PUT', `${B}/${key}?partNumber=1&uploadId=${id}`, { body: 'parts' })
    const etag = part.headers.get('etag')
    const body = `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>${etag}</ETag></Part></CompleteMultipartUpload>`
    return headers => ask('POST', `${B}/${key}?uploadId=${id}`, { body, headers })
  }
  const read = async key => (await ask('GET', `${B}/${key}`)).text
  await put('a', 'base')
  const etag = (await ask('HEAD', `${B}/a`)).headers.get('etag')
  const complete = await start('a')
  assert.deepEqual(outcome(await complete({ 'if-none-match': '*' })), REFUSED)
  assert.deepEqual(outcome(await complete({ 'if-match': '"stale"' })), REFUSED)
  assert.equal(await read('a'), 'base')
  assert.equal((await complete({ 'if-match': etag })).status, 200)
  assert.equal(await read('a'), 'parts')
  const fresh = await start('new')
  assert.equal((await fresh({ 'if-none-match': '*' })).status, 200)
  assert.equal(await read('new'), 'parts')
})

test('a copy, whole or as a part, happens only when the conditions on its source hold', async () => {
  const { ask, put } = fake()
  await put('src', 'source')
  await put('dst', 'kept')
  const etag = (await ask('HEAD', `${B}/src`)).headers.get('etag')
  const [id] = (await ask('POST', `${B}/dst?uploads`)).all('UploadId')
  const [before, at, after] = [-60_000, 0, 60_000].map(ms => new Date(NOW + ms).toUTCString())
  const cases = [
    [{ match: '"stale"' }, false],
    [{ 'none-match': etag }, false],
    [{ 'modified-since': at }, false],
    [{ 'unmodified-since': before }, false],
    [{ 'none-match': etag, 'modified-since': before }, false],
    [{ match: etag }, true],
    [{ 'none-match': '"stale"' }, true],
    [{ 'modified-since': before }, true],
    [{ 'unmodified-since': after }, true],
    [{ match: etag, 'unmodified-since': before }, true],
  ]
  for (const [conditions, holds] of cases) {
    const headers = { 'x-amz-copy-source': `${B}/src` }
    for (const [name, value] of Object.entries(conditions))
      headers[`x-amz-copy-source-if-${name}`] = value
    const want = holds ? [200, undefined] : REFUSED
    const name = JSON.stringify(conditions)
    await put('dst', 'kept')
    assert.deepEqual(outcome(await ask('PUT', `${B}/dst`, { headers })), want, name)
    assert.equal((await ask('GET', `${B}/dst`)).text, holds ? 'source' : 'kept', name)
    const part = await ask('PUT', `${B}/dst?partNumber=1&uploadId=${id}`, { headers })
    assert.deepEqual(outcome(part), want, `part ${name}`)
  }
})

test('a conditional read answers 304 for what the reader has and 412 for what it does not', async () => {
  const { ask, put } = fake()
  await put('a', 'one')
  const etag = (await ask('HEAD', `${B}/a`)).headers.get('etag')
  const [before, at] = [-60_000, 0].map(ms => new Date(NOW + ms).toUTCString())
  const status = async headers => (await ask('GET', `${B}/a`, { headers })).status
  assert.equal(await status({ 'if-match': etag }), 200)
  assert.equal(await status({ 'if-match': '"stale"' }), 412)
  assert.equal(await status({ 'if-none-match': `W/${etag}` }), 304)
  assert.equal(await status({ 'if-none-match': '"stale"', 'if-modified-since': at }), 200)
  assert.equal(await status({ 'if-modified-since': at }), 304)
  assert.equal(await status({ 'if-modified-since': before }), 200)
  assert.equal(await status({ 'if-unmodified-since': before }), 412)
  assert.equal(await status({ 'if-unmodified-since': at }), 200)
})
