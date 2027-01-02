// Amazon S3 (the AWS SDKs, boto3, and anything else that speaks S3). Emulate's `aws` service also fakes SQS, STS, KMS and
// Cognito, but it checks no signature on any of them, so the layer answers every request itself as S3 (`../s3/`) and
// none reaches Emulate: a call to another AWS service is refused like any request S3 does not know.
import { createS3 } from '../s3/operations.mjs'

export const service = 'aws'

/** The variables holding the lab's one access key, minted by Kovo into `.kovo/.env` (`vendor.fakeKeys`). */
const KEY_ID_ENV = 'KOVO_S3_ACCESS_KEY_ID'
const SECRET_ENV = 'KOVO_S3_SECRET_ACCESS_KEY'
/** Emulate's own default, used when the seed names no region. */
const DEFAULT_REGION = 'us-east-1'
/** An S3 bucket name (3 to 63 characters); it becomes a host name (`<bucket>.s3.amazonaws.com`). */
const BUCKET_NAME = /^[a-z0-9](?:[a-z0-9-]|\.(?=[a-z0-9])){1,61}[a-z0-9]$/
const REGION = /^[a-z0-9-]+$/
const isBucketName = name => typeof name === 'string' && BUCKET_NAME.test(name)

/** The seed's `s3.buckets`, `[]` when it has none. @param {Record<string, any>} seed @returns {any[]} */
const seedBuckets = seed => (Array.isArray(seed.s3?.buckets) ? seed.s3.buckets : [])
/** @param {Record<string, any>} seed */
const seedRegion = seed => seed.region ?? DEFAULT_REGION

/**
 * What a lab's `.kovo/lab.json` `vendors.aws.uses` can list, and whether each feature works through this layer;
 * `other` is any call this list does not name, such as SQS or SES. AWS has no test-mode keys, so `testKey` is null.
 */
export const vendor = {
  label: 'Amazon S3',
  // The global endpoint; the seed adds the region's and each seeded bucket's own host name.
  hosts: ['s3.amazonaws.com'],
  runtimeOnlyHosts: [],
  seedHosts: seed => {
    const region = seedRegion(seed)
    const regional = REGION.test(region) ? [`s3.${region}.amazonaws.com`] : []
    const names = seedBuckets(seed).map(b => b?.name).filter(isBucketName)
    return [...regional, ...names.flatMap(name => ['s3.amazonaws.com', ...regional].map(host => `${name}.${host}`))]
  },
  assetHosts: [],
  testKey: null,
  accountless: false,
  webhookSecret: null,
  fakeKeys: [
    { env: KEY_ID_ENV, prefix: 'KOVOFAKE' },
    { env: SECRET_ENV, prefix: 'kovofake' },
  ],
  dataPages: 'the ones that show or download uploaded files',
  features: [
    { id: 's3_objects', fake: 'works' },
    { id: 's3_multipart', fake: 'works' },
    { id: 's3_presigned_urls', fake: 'works' },
    { id: 's3_post_uploads', fake: 'works' },
    { id: 's3_versioning', fake: 'works' },
    { id: 's3_bucket_settings', fake: 'lacks', gap: 'bucket policy, CORS, lifecycle and tags answer NotImplemented', signIn: false },
    { id: 'other', fake: 'lacks', gap: 'not checked against the fake', signIn: false },
  ],
  // Used features the vendor's test mode cannot exercise in the lab (`kovo lab boot` reports them untested).
  testGaps: [],
}

/** The seed entry Emulate reads: none of it, since the layer serves S3 itself. */
export const emulateSeed = () => ({})

/**
 * @param {{ seed: Record<string, any>, env: Record<string, string | undefined> }} ctx the `aws` seed entry and the
 *   layer's environment
 * @returns {import('../proxy.mjs').Fix[]}
 */
export function fixes({ seed, env }) {
  const [accessKeyId, secretAccessKey] = [env[KEY_ID_ENV], env[SECRET_ENV]]
  if (!accessKeyId || !secretAccessKey)
    throw new Error(`the S3 fake needs ${KEY_ID_ENV} and ${SECRET_ENV} in the Emulate container's environment`)
  const buckets = seedBuckets(seed).map((bucket, i) => {
    if (!isBucketName(bucket?.name)) throw new Error(`aws.s3.buckets[${i}].name is not an S3 bucket name`)
    return { name: bucket.name, publicRead: bucket.public_read === true }
  })
  if (buckets.length === 0) throw new Error('the seed lists no aws.s3.buckets')
  if (!REGION.test(seedRegion(seed))) throw new Error('aws.region is not an AWS region name')
  const endpointHost = URL.canParse(seed.baseUrl) ? new URL(seed.baseUrl).hostname : ''
  const s3 = createS3({ buckets, keys: [{ accessKeyId, secretAccessKey }], endpointHost, now: Date.now })
  return [
    {
      id: 'aws-s3',
      probe: 'auth: made-up access key refused (S3 ListBuckets)',
      appliesTo: () => true,
      kept: s3.kept,
      async onRequest(req) {
        const response = await s3(req)
        return { kind: 'respond', response, note: response.status === 403 ? 'refused' : 'served' }
      },
    },
  ]
}
