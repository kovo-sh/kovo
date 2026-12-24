/**
 * The lab S3 fake's browser form upload (`createS3` → `formUpload`): a policy's `bucket` condition must be checked
 * against the bucket the request URL names, the one the object is written to, not a `bucket` field the form carries.
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli')
const { createS3 }: any = await import(
  pathToFileURL(join(CLI, 'assets', 'emulate-compat', 's3', 'operations.mjs')).href
)

const KEY = { accessKeyId: 'KOVOFAKELAB', secretAccessKey: 'kovofakelab' }
const NOW = Date.parse('2026-01-02T03:04:05Z')
const REGION = 'us-east-1'
const TENANT_A = 'tenant-a'
const TENANT_B = 'tenant-b'
const amzDate = (ms: number) => new Date(ms).toISOString().replace(/[-:]|\.\d+/g, '')

function lab() {
  const s3 = createS3({
    buckets: [
      { name: TENANT_A, publicRead: false },
      { name: TENANT_B, publicRead: true }, // public so an unsigned GET shows what landed
    ],
    keys: [KEY],
    endpointHost: 'emulate',
    now: () => NOW,
  })
  return async (
    method: string,
    path: string,
    headers: Record<string, string> = {},
    body = Buffer.alloc(0),
  ) => {
    const res: Response = await s3({
      method,
      url: new URL(`http://emulate.invalid${path}`),
      headers: new Headers({ host: 'emulate:4007', ...headers }),
      body: async () => body,
    })
    const text = await res.text()
    return { status: res.status, text, code: /<Code>([^<]*)<\/Code>/.exec(text)?.[1] ?? null }
  }
}

/** The fields `createPresignedPost` returns for a policy bound to `tenant-a`, including its own `bucket` field. */
async function presignedPostForm() {
  const policy = Buffer.from(
    JSON.stringify({
      expiration: new Date(NOW + 60_000).toISOString(),
      conditions: [
        { bucket: TENANT_A },
        { key: 'upload.txt' },
        { 'x-amz-algorithm': 'AWS4-HMAC-SHA256' },
        ['starts-with', '$x-amz-credential', ''],
        ['starts-with', '$x-amz-date', ''],
      ],
    }),
  ).toString('base64')
  const day = amzDate(NOW).slice(0, 8)
  const signingKey = [day, REGION, 's3', 'aws4_request'].reduce<string | Buffer>(
    (k, p) => createHmac('sha256', k).update(p).digest(),
    `AWS4${KEY.secretAccessKey}`,
  )
  const fields: Record<string, string> = {
    bucket: TENANT_A,
    key: 'upload.txt',
    Policy: policy,
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${KEY.accessKeyId}/${day}/${REGION}/s3/aws4_request`,
    'X-Amz-Date': amzDate(NOW),
    'X-Amz-Signature': createHmac('sha256', signingKey).update(policy).digest('hex'),
  }
  const form = new FormData()
  for (const [name, value] of Object.entries(fields)) form.append(name, value)
  form.append('file', new File(['canary'], 'upload.txt'))
  const encoded = new Response(form)
  return {
    headers: { 'content-type': String(encoded.headers.get('content-type')) },
    body: Buffer.from(await encoded.arrayBuffer()),
  }
}

test('clean twin: the presigned form posted to its own bucket is accepted', async () => {
  const ask = lab()
  const { headers, body } = await presignedPostForm()
  assert.equal((await ask('POST', `/${TENANT_A}`, headers, body)).status, 204)
})

test('a form whose policy is bound to tenant-a, posted to the tenant-b URL, is refused and writes nothing', async () => {
  const ask = lab()
  const { headers, body } = await presignedPostForm()
  const res = await ask('POST', `/${TENANT_B}`, headers, body)
  const stored = await ask('GET', `/${TENANT_B}/upload.txt`)
  assert.deepEqual(
    { upload: res.code, storedInTenantB: stored.code },
    { upload: 'AccessDenied', storedInTenantB: 'NoSuchKey' },
    `cross-bucket form upload answered ${res.status}; tenant-b read answered ${stored.status} ${stored.text}`,
  )
})
