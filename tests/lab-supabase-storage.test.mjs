/**
 * Supabase Storage in a lab (`packages/cli/src/lab-supabase.mjs`, `lab-supabase-config.mjs`): the settings and buckets the lab
 * file may name, what the Storage service gets, and the step that creates the buckets. No engine. The real image is in
 * `lab-supabase-docker.test.ts`, the refused credentials in `lab-supabase-checks.test.mjs`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { BUCKETS_SCRIPT, supabaseReports } from '../packages/cli/src/lab-supabase.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { block, lab, override } from './helpers/lab-supabase-repo.mjs'

const storage = more => block({ storage: more })
const MB = 1024 * 1024

test("Storage runs on the lab's own keys, keeps its files, and shows no docs page", t => {
  const { doc } = override(lab(t, block()))
  const { environment, volumes, healthcheck } = doc.services['supabase-storage']
  // The egress gate unsets the proxy variables of every service.
  const own = Object.entries(environment).filter(([, value]) => value !== null)
  assert.deepEqual(Object.fromEntries(own), {
    ANON_KEY: '${KOVO_SUPABASE_ANON_KEY}',
    SERVICE_KEY: '${KOVO_SUPABASE_SERVICE_ROLE_KEY}',
    AUTH_JWT_SECRET: '${KOVO_SUPABASE_JWT_SECRET}',
    // The public key alone: what Auth signs with is Auth's.
    JWT_JWKS: JSON.stringify({
      keys: [
        {
          kty: 'EC',
          crv: 'P-256',
          alg: 'ES256',
          use: 'sig',
          kid: '${KOVO_SUPABASE_SIGNING_KEY_ID}',
          x: '${KOVO_SUPABASE_SIGNING_KEY_X}',
          y: '${KOVO_SUPABASE_SIGNING_KEY_Y}',
        },
      ],
    }),
    DATABASE_URL:
      'postgres://supabase_storage_admin:${KOVO_SUPABASE_DB_PASSWORD}@supabase-db:5432/postgres',
    STORAGE_BACKEND: 'file',
    STORAGE_FILE_BACKEND_PATH: '/mnt',
    TENANT_ID: 'stub',
    STORAGE_S3_REGION: 'local',
    STORAGE_S3_BUCKET: 'stub',
    ENABLE_IMAGE_TRANSFORMATION: 'false',
    EXPOSE_DOCS: 'false',
    TUS_URL_PATH: '/storage/v1/upload/resumable',
    S3_PROTOCOL_PREFIX: '/storage/v1',
    S3_PROTOCOL_ACCESS_KEY_ID: '${KOVO_SUPABASE_S3_ACCESS_KEY_ID}',
    S3_PROTOCOL_ACCESS_KEY_SECRET: '${KOVO_SUPABASE_S3_SECRET_ACCESS_KEY}',
    FILE_SIZE_LIMIT: String(50 * MB),
  })
  assert.deepEqual(volumes, [{ type: 'volume', source: 'kovo-supabase-storage', target: '/mnt' }])
  assert.equal(healthcheck.test.at(-1), 'http://127.0.0.1:5000/status')
})

test("sizes are read as the CLI reads them, and a bucket without one gets the lab's limit", t => {
  for (const [size, bytes] of [
    ['5MB', 5 * MB],
    ['5MiB', 5 * MB],
    ['1.5k', 1536],
    ['2 GiB', 2048 * MB],
    ['512', 512],
    [512, 512],
  ]) {
    const { doc } = override(lab(t, storage({ fileSizeLimit: size })))
    assert.equal(
      doc.services['supabase-storage'].environment.FILE_SIZE_LIMIT,
      String(bytes),
      String(size),
    )
  }
  const buckets = {
    'costs $5': { public: true, fileSizeLimit: '1MiB', allowedMimeTypes: ['image/png'] },
    plain: {},
  }
  const world = lab(t, storage({ fileSizeLimit: '5MiB', buckets }))
  const { environment } = override(world).doc.services['supabase-buckets']
  assert.deepEqual(JSON.parse(environment.BUCKETS.replaceAll('$$', '$')), [
    { id: 'costs $5', file_size_limit: MB, public: true, allowed_mime_types: ['image/png'] },
    { id: 'plain', file_size_limit: 5 * MB },
  ])
  const [report] = supabaseReports(world.read())
  assert.deepEqual(
    report.settings.find(s => s.name === 'storage.fileSizeLimit'),
    { name: 'storage.fileSizeLimit', value: '5MiB', from: 'lab.json' },
  )
})

test('refuses storage settings the lab cannot run, naming the fix', t => {
  for (const [more, why] of [
    [
      { fileSizeLimit: 'large' },
      /storage\.fileSizeLimit must be a size above zero such as "50MiB"/,
    ],
    [{ fileSizeLimit: 0 }, /storage\.fileSizeLimit must be a size above zero/],
    [
      { imageTransformation: { enabled: true } },
      /imageTransformation\.enabled is not a setting .* `supabase\.unmapped`/,
    ],
    [{ buckets: ['a'] }, /storage\.buckets must be an object of buckets by name/],
    [{ buckets: { 'a/b': {} } }, /"a\/b", which Supabase does not take as a bucket name/],
    [{ buckets: { a: true } }, /storage\.buckets\.a must be an object/],
    [
      { buckets: { a: { objectsPath: './files' } } },
      /a has "objectsPath"; a bucket takes public, .* `supabase\.unmapped`/,
    ],
    [{ buckets: { a: { public: 'yes' } } }, /a\.public must be true or false/],
    [{ buckets: { a: { fileSizeLimit: -1 } } }, /a\.fileSizeLimit must be a size above zero/],
    [
      { buckets: { a: { allowedMimeTypes: 'image/png' } } },
      /a\.allowedMimeTypes must list MIME types/,
    ],
  ]) {
    const read = lab(t, storage(more)).read()
    assert.equal(read.kind, 'invalid', JSON.stringify(more))
    assert.match(read.reason, why)
  }
})

test("buckets are created once and updated after, also one the app's own SQL made", async t => {
  const buckets = new Map([['from sql', { name: 'from sql', public: true }]])
  const seen = []
  const server = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += chunk
    const reply = (status, value) => {
      res.statusCode = status
      res.end(JSON.stringify(value))
    }
    assert.equal(req.headers.authorization, 'Bearer service-key')
    seen.push(`${req.method} ${req.url}`)
    if (req.method === 'GET')
      return reply(
        200,
        [...buckets.keys()].map(id => ({ id })),
      )
    const { id = decodeURIComponent(req.url.split('/')[2] ?? ''), ...bucket } = JSON.parse(raw)
    if (bucket.file_size_limit > 9) return reply(400, { statusCode: '413', code: 'EntityTooLarge' })
    if (req.method === 'POST' && buckets.has(id))
      return reply(400, { statusCode: '409', code: 'Duplicate' })
    buckets.set(id, { ...buckets.get(id), ...bucket })
    return reply(200, { name: id })
  })
  const run = async wanted => {
    seen.length = 0
    const args = ['--input-type=module', '-e', BUCKETS_SCRIPT]
    const { child } = spawnDisposable(t, process.execPath, args, {
      env: {
        STORAGE_URL: `http://127.0.0.1:${server.port}`,
        SERVICE_ROLE_KEY: 'service-key',
        BUCKETS: JSON.stringify(wanted),
      },
      stdio: ['ignore', 'inherit', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', d => (stderr += d))
    const code = await new Promise(resolve => child.once('close', resolve))
    return { code, stderr, seen: [...seen] }
  }
  const wanted = [
    { id: 'from sql', file_size_limit: 5 },
    { id: 'new', file_size_limit: 5, public: false },
  ]
  assert.deepEqual(await run(wanted), {
    code: 0,
    stderr: '',
    seen: ['GET /bucket', 'PUT /bucket/from%20sql', 'POST /bucket'],
  })
  const first = new Map(buckets)
  assert.deepEqual(first.get('from sql'), { name: 'from sql', public: true, file_size_limit: 5 })
  const again = await run(wanted)
  assert.deepEqual(
    [again.code, again.seen],
    [0, ['GET /bucket', 'PUT /bucket/from%20sql', 'PUT /bucket/new']],
  )
  assert.deepEqual(buckets, first, 'a second boot changes nothing')
  assert.deepEqual((await run([])).seen, [], 'nothing to do without buckets')
  const large = await run([{ id: 'new', file_size_limit: 10 }])
  assert.equal(large.code, 1)
  assert.match(
    large.stderr,
    /^kovo error: PUT \/bucket\/new of Supabase Storage answered 400 .*EntityTooLarge/m,
  )
})
