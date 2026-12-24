// Amazon S3 beyond a plain put and get (`aws.js`): what apps that store uploads use, through the official S3 client and
// the AWS SDK's own Signature V4 signer (presigned URLs, form policies).
import { createHash, createHmac } from 'node:crypto'
import { lookup } from 'node:dns'
import { Agent } from 'node:http'
import { Readable } from 'node:stream'
import {
  AbortMultipartUploadCommand,
  CompleteMultipartUploadCommand,
  CopyObjectCommand,
  CreateMultipartUploadCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetBucketVersioningCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectVersionsCommand,
  ListObjectsV2Command,
  PutBucketVersioningCommand,
  PutObjectCommand,
  S3Client,
  UploadPartCommand,
} from '@aws-sdk/client-s3'
import { SignatureV4 } from '@smithy/signature-v4'
import {
  EMULATE_HOST,
  awsKey,
  bogus,
  differs,
  emulateUrl,
  expectOk,
  probe,
  unsafe,
  works,
} from '../lib.js'

export const service = 'aws'

/** The hash the signer asks for, on node:crypto. */
class Sha256 {
  constructor(key) {
    this.hash = key === undefined ? createHash('sha256') : createHmac('sha256', key)
  }
  update(data) {
    this.hash.update(data)
  }
  async digest() {
    return new Uint8Array(this.hash.digest())
  }
}

/** @param {{ seed: any }} ctx */
export async function run({ seed }) {
  const base = emulateUrl(seed.port)
  const { region } = seed
  const Bucket = seed.s3.buckets[0].name
  const credentials = awsKey()
  const s3 = new S3Client({
    endpoint: base,
    region,
    forcePathStyle: true,
    credentials,
    maxAttempts: 1,
  })
  const text = async out => out.Body.transformToString()
  const same = (what, got, want) =>
    JSON.stringify(got) === JSON.stringify(want)
      ? works()
      : differs(`${what}=${JSON.stringify(got)}, not ${JSON.stringify(want)}`, 'yes')

  /** A presigned URL for one object, signed `ageSeconds` ago. */
  const presign = async (
    method,
    Key,
    { expiresIn = 60, ageSeconds = 0, secret = credentials.secretAccessKey, query = {} } = {},
  ) => {
    const signer = new SignatureV4({
      service: 's3',
      region,
      sha256: Sha256,
      uriEscapePath: false,
      applyChecksum: false,
      credentials: { ...credentials, secretAccessKey: secret },
    })
    const url = new URL(base)
    const signed = await signer.presign(
      {
        method,
        protocol: 'http:',
        hostname: url.hostname,
        port: Number(url.port),
        path: `/${Bucket}/${Key}`,
        query,
        headers: { host: url.host, 'x-amz-content-sha256': 'UNSIGNED-PAYLOAD' },
      },
      { expiresIn, signingDate: new Date(Date.now() - ageSeconds * 1000) },
    )
    return `${base}${signed.path}?${new URLSearchParams(signed.query)}`
  }
  /** An HTTP request the vendor answers 403. */
  const refused = async (what, url, init = {}) => {
    const { status } = await fetch(url, init)
    if (status === 403) return works()
    return status < 300
      ? unsafe(`${what} answered ${status}`, 'yes')
      : differs(`${what} answered ${status}, not 403`, 'yes')
  }

  const out = []
  const row = async (call, fn) => out.push(await probe(service, call, fn))
  await row('S3 HeadObject (length, type, metadata)', () =>
    expectOk(
      'HEAD /:bucket/:key',
      async () => {
        await s3.send(
          new PutObjectCommand({
            Bucket,
            Key: 'h.txt',
            Body: 'four',
            ContentType: 'text/plain',
            Metadata: { owner: 'alice' },
          }),
        )
        return s3.send(new HeadObjectCommand({ Bucket, Key: 'h.txt' }))
      },
      r =>
        same(
          'head',
          [r.ContentLength, r.ContentType, r.Metadata?.owner],
          [4, 'text/plain', 'alice'],
        ),
    ),
  )
  await row('S3 streamed PutObject (aws-chunked body)', () =>
    expectOk(
      'PUT /:bucket/:key (aws-chunked)',
      async () => {
        const Body = Readable.from([Buffer.from('streamed '), Buffer.from('body')])
        await s3.send(new PutObjectCommand({ Bucket, Key: 'stream.txt', Body, ContentLength: 13 }))
        return text(await s3.send(new GetObjectCommand({ Bucket, Key: 'stream.txt' })))
      },
      body => same('stored body', body, 'streamed body'),
    ),
  )
  await row('S3 GetObject with Range', () =>
    expectOk(
      'GET /:bucket/:key (Range)',
      async () =>
        text(await s3.send(new GetObjectCommand({ Bucket, Key: 'h.txt', Range: 'bytes=1-2' }))),
      body => same('body', body, 'ou'),
    ),
  )
  await row('S3 CopyObject + DeleteObject + NoSuchKey', () =>
    expectOk(
      'PUT /:bucket/:key (copy), DELETE',
      async () => {
        await s3.send(
          new CopyObjectCommand({ Bucket, Key: 'copy.txt', CopySource: `${Bucket}/h.txt` }),
        )
        const copied = await text(await s3.send(new GetObjectCommand({ Bucket, Key: 'copy.txt' })))
        await s3.send(new DeleteObjectCommand({ Bucket, Key: 'copy.txt' }))
        return copied
      },
      body => same('copy', body, 'four'),
    ),
  )
  await row('S3 missing key answers NoSuchKey', async () => {
    const name = await s3.send(new GetObjectCommand({ Bucket, Key: 'none' })).then(
      () => 'found',
      e => e.name,
    )
    return same('error', name, 'NoSuchKey')
  })
  await row('S3 DeleteObjects (batch)', () =>
    expectOk(
      'POST /:bucket?delete',
      async () => {
        for (const Key of ['d/1', 'd/2'])
          await s3.send(new PutObjectCommand({ Bucket, Key, Body: 'x' }))
        await s3.send(
          new DeleteObjectsCommand({
            Bucket,
            Delete: { Objects: [{ Key: 'd/1' }, { Key: 'd/2' }] },
          }),
        )
        return s3.send(new ListObjectsV2Command({ Bucket, Prefix: 'd/' }))
      },
      r => same('left over', r.Contents?.length ?? 0, 0),
    ),
  )
  await row('S3 ListObjectsV2 pages list every key (mixed case, delimiter)', () =>
    expectOk(
      'GET /:bucket?list-type=2',
      async () => {
        for (const Key of ['l/B', 'l/a', 'l/dir/1', 'l/dir/2', 'l/z'])
          await s3.send(new PutObjectCommand({ Bucket, Key, Body: 'x' }))
        const seen = []
        let ContinuationToken
        do {
          const page = await s3.send(
            new ListObjectsV2Command({
              Bucket,
              Prefix: 'l/',
              Delimiter: '/',
              MaxKeys: 1,
              ContinuationToken,
            }),
          )
          seen.push(
            ...(page.Contents ?? []).map(c => c.Key),
            ...(page.CommonPrefixes ?? []).map(c => c.Prefix),
          )
          ContinuationToken = page.NextContinuationToken
        } while (ContinuationToken !== undefined && seen.length < 20)
        return seen
      },
      seen => same('listed', seen, ['l/B', 'l/a', 'l/dir/', 'l/z']),
    ),
  )
  await row('S3 multipart upload (create, two parts, complete, abort)', () =>
    expectOk(
      'POST /:bucket/:key?uploads',
      async () => {
        const Key = 'big.bin'
        const { UploadId } = await s3.send(new CreateMultipartUploadCommand({ Bucket, Key }))
        const Parts = []
        for (const [i, Body] of [
          Buffer.alloc(5 * 1024 * 1024, 'a'),
          Buffer.from('tail'),
        ].entries()) {
          const { ETag } = await s3.send(
            new UploadPartCommand({ Bucket, Key, UploadId, PartNumber: i + 1, Body }),
          )
          Parts.push({ ETag, PartNumber: i + 1 })
        }
        const done = await s3.send(
          new CompleteMultipartUploadCommand({ Bucket, Key, UploadId, MultipartUpload: { Parts } }),
        )
        const other = await s3.send(new CreateMultipartUploadCommand({ Bucket, Key: 'aborted' }))
        await s3.send(
          new AbortMultipartUploadCommand({ Bucket, Key: 'aborted', UploadId: other.UploadId }),
        )
        const got = await s3.send(new HeadObjectCommand({ Bucket, Key }))
        return [got.ContentLength, done.ETag?.endsWith('-2"')]
      },
      got => same('object', got, [5 * 1024 * 1024 + 4, true]),
    ),
  )
  await row('S3 presigned PUT and GET (content disposition override)', () =>
    expectOk(
      'PUT/GET /:bucket/:key?X-Amz-Signature',
      async () => {
        const put = await fetch(await presign('PUT', 'pre.txt'), {
          method: 'PUT',
          body: 'presigned',
        })
        const query = { 'response-content-disposition': 'attachment; filename="a b.txt"' }
        const got = await fetch(await presign('GET', 'pre.txt', { query }))
        return [put.status, await got.text(), got.headers.get('content-disposition')]
      },
      got => same('answers', got, [200, 'presigned', 'attachment; filename="a b.txt"']),
    ),
  )
  await row('S3 expired presigned URL refused', async () =>
    refused(
      'an expired presigned GET',
      await presign('GET', 'pre.txt', { expiresIn: 10, ageSeconds: 60 }),
    ),
  )
  await row('S3 presigned URL with a wrong secret refused', async () =>
    refused(
      'a presigned GET signed with a wrong secret',
      await presign('GET', 'pre.txt', { secret: bogus() }),
    ),
  )
  await row('S3 presigned GET reused for another object refused', async () =>
    refused(
      'a presigned GET moved to another key',
      (await presign('GET', 'pre.txt')).replace('pre.txt', 'h.txt'),
    ),
  )
  await row('S3 unsigned GET of a private object refused', () =>
    refused('an unsigned GET', `${base}/${Bucket}/h.txt`),
  )
  await row('S3 presigned POST (browser form) with a forged signature refused', async () => {
    const form = new FormData()
    const policy = {
      expiration: new Date(Date.now() + 60_000).toISOString(),
      conditions: [['starts-with', '$key', '']],
    }
    const amzDate = new Date().toISOString().replace(/[-:]|\.\d+/g, '')
    const fields = {
      key: 'forged.txt',
      Policy: Buffer.from(JSON.stringify(policy)).toString('base64'),
      'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
      'X-Amz-Credential': `${credentials.accessKeyId}/${amzDate.slice(0, 8)}/${region}/s3/aws4_request`,
      'X-Amz-Date': amzDate,
      'X-Amz-Signature': '0'.repeat(64),
      file: new File(['x'], 'forged.txt'),
    }
    for (const [name, value] of Object.entries(fields)) form.append(name, value)
    return refused('a forged form upload', `${base}/${Bucket}`, { method: 'POST', body: form })
  })
  await row('S3 virtual-hosted-style addressing (<bucket>.<endpoint>)', () =>
    expectOk(
      'GET / (Host: <bucket>.<endpoint>)',
      async () => {
        const httpAgent = new Agent({
          lookup: (_host, options, done) => lookup(EMULATE_HOST, options, done),
        })
        const hosted = new S3Client({
          endpoint: base,
          region,
          credentials,
          maxAttempts: 1,
          requestHandler: { httpAgent },
        })
        return text(await hosted.send(new GetObjectCommand({ Bucket, Key: 'h.txt' })))
      },
      body => same('body', body, 'four'),
    ),
  )
  await row('S3 CORS preflight for a browser upload', () =>
    expectOk(
      'OPTIONS /:bucket/:key',
      async () => {
        const headers = {
          origin: 'http://app:3000',
          'access-control-request-method': 'PUT',
          'access-control-request-headers': 'content-type',
        }
        const res = await fetch(`${base}/${Bucket}/cors.txt`, { method: 'OPTIONS', headers })
        const allow = name => (res.headers.get(`access-control-allow-${name}`) ?? '').toLowerCase()
        return [
          res.ok,
          allow('origin') !== '',
          allow('methods').includes('put'),
          allow('headers').includes('content-type'),
        ]
      },
      got => same('preflight', got, [true, true, true, true]),
    ),
  )
  // Last: the bucket keeps versions from here on.
  await row('S3 PutBucketVersioning + GetBucketVersioning', () =>
    expectOk(
      'PUT /:bucket?versioning',
      async () => {
        const VersioningConfiguration = { Status: 'Enabled' }
        await s3.send(new PutBucketVersioningCommand({ Bucket, VersioningConfiguration }))
        return s3.send(new GetBucketVersioningCommand({ Bucket }))
      },
      r => same('status', r.Status ?? null, 'Enabled'),
    ),
  )
  // Not `expectOk`: reading a deleted object must answer 404 here, which that takes for a missing route.
  await row('S3 object versions (read an old one, delete marker, restore)', async () => {
    const Key = 'v/doc.txt'
    const first = await s3.send(new PutObjectCommand({ Bucket, Key, Body: 'one' }))
    await s3.send(new PutObjectCommand({ Bucket, Key, Body: 'two' }))
    const read = VersionId =>
      s3.send(new GetObjectCommand({ Bucket, Key, VersionId })).then(text, e => e.name)
    const old = await read(first.VersionId)
    const deleted = await s3.send(new DeleteObjectCommand({ Bucket, Key }))
    const hidden = await read()
    await s3.send(new DeleteObjectCommand({ Bucket, Key, VersionId: deleted.VersionId }))
    const got = [old, deleted.DeleteMarker ?? false, hidden, await read()]
    return same('reads', got, ['one', true, 'NoSuchKey', 'two'])
  })
  await row('S3 ListObjectVersions pages, each deleted before the next', () =>
    expectOk(
      'GET /:bucket?versions',
      async () => {
        const Prefix = 'reset/'
        for (const name of ['a', 'a', 'b'])
          await s3.send(new PutObjectCommand({ Bucket, Key: `${Prefix}${name}`, Body: 'x' }))
        await s3.send(new DeleteObjectCommand({ Bucket, Key: `${Prefix}b` }))
        const list = markers =>
          s3.send(new ListObjectVersionsCommand({ Bucket, Prefix, MaxKeys: 1, ...markers }))
        const listed = page => [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])]
        let removed = 0
        let page = await list({})
        while (listed(page).length > 0) {
          const Objects = listed(page).map(({ Key, VersionId }) => ({ Key, VersionId }))
          await s3.send(new DeleteObjectsCommand({ Bucket, Delete: { Objects } }))
          removed += Objects.length
          if (!page.IsTruncated) break
          page = await list({
            KeyMarker: page.NextKeyMarker,
            VersionIdMarker: page.NextVersionIdMarker,
          })
        }
        return [removed, listed(await list({})).length]
      },
      got => same('removed and left', got, [4, 0]),
    ),
  )
  return out
}
