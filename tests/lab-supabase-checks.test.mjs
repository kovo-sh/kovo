/**
 * The boot-time proof that a lab's Supabase refuses forged credentials (`packages/cli/src/lab-supabase-checks.mjs`):
 * every control works and every forgery is refused, else the boot fails naming the check. The engine is a stub that
 * verifies tokens like the real services (`helpers/lab-supabase-gateway.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  demoJwt,
  GATEWAY_PROBE_SCRIPT,
  issuedClaims,
  probeLabSupabase,
  PUBLIC_CLI_DEFAULTS,
  signJwt,
} from '../packages/cli/src/lab-supabase-checks.mjs'
import { newSigningKeyPair, signingKeyPair } from '../packages/cli/src/lab-supabase-signing.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { databaseAnswer, DB_REFUSED, gatewayStdout } from './helpers/lab-supabase-gateway.ts'

const NOW = Date.UTC(2026, 0, 2)
const SECRET = 'ab'.repeat(48)
const token = role => signJwt(SECRET, { iss: 'supabase', role, ...issuedClaims(NOW, 3600) })
const PAIR = newSigningKeyPair()
const KEYS = {
  jwtSecret: SECRET,
  signing: { kind: 'key_pair', pair: PAIR },
  anonKey: token('anon'),
  publishableKey: ['sb', 'publishable', 'k'.repeat(32)].join('_'),
  serviceRoleKey: token('service_role'),
  s3AccessKeyId: '0a'.repeat(16),
  s3SecretAccessKey: '0b'.repeat(32),
}
/** What no result and no command line may show. */
const HIDDEN = [...Object.values(KEYS).filter(v => typeof v === 'string'), PAIR.d, 'lab-ada']
/** The controls, in order; the forgeries follow. */
const CONTROLS = [
  "the lab's own anon key",
  "the lab's own service_role key: GET /rest/v1/",
  "the lab's own service_role key: GET /auth/v1/admin/users",
  "the lab's own service_role key: GET /storage/v1/bucket",
  "the lab's own S3 access key",
  "a service_role token signed with the lab's own key pair: GET /auth/v1/admin/users",
  "a service_role token signed with the lab's own key pair: GET /rest/v1/kovo_check_no_such_table",
  "a service_role token signed with the lab's own key pair: GET /storage/v1/bucket",
  'ada@app-a.test signing in',
]
const ACCOUNT = {
  email: 'ada@app-a.test',
  password: 'lab-ada',
  id: '11111111-1111-4111-8111-111111111111',
}

/**
 * Run the proof on a stub engine. `tamper(answer, n)` may change the n-th gateway answer (counted over the whole proof);
 * `db` answers the database sign-ins and `policies` the question which policies let `anon` add a bucket.
 */
async function prove({
  tamper = a => a,
  db = () => DB_REFUSED,
  policies = databaseAnswer([]),
  emailSignIn = true,
  signing = KEYS.signing,
  hooks = [],
  budgetMs = 0,
} = {}) {
  const calls = []
  let asked = 0
  let now = NOW
  const engine = {
    kovoProject: 'kovo',
    compose: async () => assert.fail('the checks never run compose'),
    docker: async (args, options) => {
      calls.push({ args, input: String(options?.input ?? '') })
      if (args[0] === 'ps') return { code: 0, stdout: 'db0001\n', stderr: '' }
      if (args[1] === 'db0001') return policies
      if (args[2] === 'db0001') return db(args.at(-1))
      const lab = { ...KEYS, signing, accounts: [ACCOUNT], emailSignIn, now }
      const answers = JSON.parse(gatewayStdout(lab, options.input)).map(a => tamper(a, asked++))
      return { code: 0, stdout: JSON.stringify(answers), stderr: '' }
    },
  }
  const { email, password } = ACCOUNT
  const proof = await probeLabSupabase(
    { now: () => now, sleep: async ms => void (now += ms) },
    engine,
    {
      kovoId: 'kovo0001',
      project: 'kovo-lab-app-a',
      url: 'http://app-a-supabase:8000',
      keys: { ...KEYS, signing },
      account: emailSignIn
        ? { kind: 'on', email, password, name: `the seeded account ${email}` }
        : { kind: 'off', email, name: `the seeded account ${email}` },
      hooks,
      deadline: NOW + budgetMs,
    },
  )
  return { proof, calls }
}

test('controls that work and forgeries that are refused prove the stack; no token is on a command line', async () => {
  const { proof, calls } = await prove()
  assert.equal(proof.kind, 'proven', JSON.stringify(proof))
  assert.ok(proof.checks.every(c => c.result === 'refused'))
  const tried = proof.checks.map(c => c.tried).join('\n')
  for (const forgery of [
    "signed with the Supabase CLI's public secret",
    "the Supabase CLI's published anon key",
    "the Supabase CLI's published service_role key",
    'signed with a made-up secret',
    'alg none',
    'a made-up sb_secret_ key',
    'a made-up sb_publishable_ key',
    "the Supabase CLI's published sb_secret_ key",
    "the Supabase CLI's published sb_publishable_ key",
    'the database role supabase_admin',
    "the lab's anon key where a secret key is needed: GET /rest/v1/",
    "the lab's publishable key where a secret key is needed: GET /rest/v1/",
    "the lab's anon key where service_role is needed",
    "a signed-in user's token where service_role is needed",
    'a token of the seeded account ada@app-a.test signed with',
    'with a wrong password',
    "an upload with a service_role token signed with the Supabase CLI's public secret",
    "the lab's anon key creating a bucket",
    'a signed URL changed to name another object',
    "a signed URL made with the Supabase CLI's public secret",
    'a made-up S3 access key',
    "the lab's S3 access key id with a wrong secret",
    "the Supabase CLI's published S3 access key",
    'database role postgres',
    'database role authenticator',
  ])
    assert.ok(tried.includes(forgery), forgery)
  for (const { args } of calls) {
    assert.doesNotMatch(args.join(' '), /eyJ|sb_secret_|sb_publishable_/)
    for (const secret of HIDDEN) assert.ok(!args.join(' ').includes(secret))
  }
  const said = JSON.stringify(proof)
  for (const secret of HIDDEN) assert.ok(!said.includes(secret))
})

const SERVERS = ['Supabase Auth', 'Supabase PostgREST', 'Supabase Storage']
const EACH = {
  key_pair: [
    "signed with another key pair under the id of the lab's",
    "signed with the lab's public key as if it were a shared secret",
    "signed with the Supabase CLI's published signing key, which the lab does not know",
    'without a signature (alg none)',
    'that has expired',
  ],
  legacy_secret: [
    "signed with a key pair, which the lab's Supabase has none of",
    "signed with the Supabase CLI's published signing key, which the lab does not know",
    'without a signature (alg none)',
    'that has expired',
  ],
}

for (const [kind, kinds] of Object.entries(EACH))
  test(`${kind}: each server that verifies tokens is shown each kind of bad one`, async () => {
    const signing = kind === 'key_pair' ? KEYS.signing : { kind }
    const { proof, calls } = await prove({ signing })
    assert.equal(proof.kind, 'proven', JSON.stringify(proof))
    const shown = SERVERS.map(service =>
      proof.checks
        .filter(c => c.service === service)
        .map(c => /^a service_role token (.*): GET [^ ]+$/.exec(c.tried)?.[1])
        .filter(what => kinds.includes(what)),
    )
    assert.deepEqual(shown, [kinds, kinds, kinds])
    // They differ from a good token in that one thing: not in the role, and only the last in its time.
    const sent = calls.flatMap(c => (c.input.startsWith('{') ? JSON.parse(c.input).requests : []))
    const admin = sent.filter(r => r.path === '/auth/v1/admin/users').map(r => r.headers.apikey)
    const claims = admin.map(jwt => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url')))
    const old = claims.filter(c => c.exp * 1000 < NOW)
    assert.deepEqual(
      old.map(c => c.role),
      ['service_role'],
    )
    assert.ok(old[0].exp * 1000 < NOW - 3_600_000, 'over for a sandbox clock an hour behind too')
  })

test('a server that takes a token signed with the public key as a shared secret fails the boot', async () => {
  const what = "the lab's public key as if it were a shared secret"
  const { proof: healthy } = await prove()
  for (const service of SERVERS) {
    const at = healthy.checks.findIndex(c => c.service === service && c.tried.includes(what))
    const { proof } = await prove({
      tamper: (a, n) => (n === CONTROLS.length + at ? { ...a, status: 200, code: null } : a),
    })
    assert.equal(proof.kind, 'failed')
    assert.ok(proof.hint.startsWith(`${service} did not refuse `), proof.hint)
    assert.ok(proof.hint.includes(what))
  }
})

test('a good token that Auth refuses for its role is no refusal of a forged one', async () => {
  const { proof } = await prove({
    tamper: a => (a.code === 'bad_jwt' ? { ...a, code: 'not_admin' } : a),
  })
  assert.equal(proof.kind, 'failed')
  const unproven = proof.checks.filter(c => c.result === 'unproven')
  assert.deepEqual(
    unproven.map(c => [c.service, EACH.key_pair.some(what => c.tried.includes(what))]),
    EACH.key_pair.map(() => ['Supabase Auth', true]),
  )
})

test('any forged credential that gets a 2xx fails the boot, naming it', async () => {
  const { proof: healthy } = await prove()
  const gateway = healthy.checks.filter(c => c.service !== 'Supabase Postgres')
  for (const [i, check] of gateway.entries()) {
    const { proof } = await prove({
      tamper: (a, n) => (n === CONTROLS.length + i ? { ...a, status: 200 } : a),
    })
    assert.equal(proof.kind, 'failed', check.tried)
    assert.equal(proof.fixBy, 'kovo')
    assert.ok(proof.hint.includes(check.tried), proof.hint)
    assert.deepEqual(
      proof.checks.filter(c => c.result === 'accepted'),
      [{ ...check, result: 'accepted' }],
    )
  }
  const open = await prove({
    db: role => (role === 'authenticator' ? { code: 0, stdout: '1\n', stderr: '' } : DB_REFUSED),
  })
  assert.equal(open.proof.kind, 'failed')
  assert.match(open.proof.hint, /database role authenticator: it signed in/)
})

test('a forged token that PostgREST takes is accepted, though it finds no such table', async () => {
  const { proof } = await prove({
    tamper: (a, n) => (n === CONTROLS.length ? { ...a, status: 404, code: 'PGRST205' } : a),
  })
  assert.equal(proof.kind, 'failed')
  assert.equal(proof.checks[0].result, 'accepted')
})

test('an answer that is no refusal is unproven, and fails the boot too', async () => {
  for (const wrong of [
    { status: 404, code: null },
    { status: 302, code: null },
    // A refusal by something other than PostgREST's token check says nothing about that check.
    { status: 401, code: null },
  ]) {
    const { proof } = await prove({
      tamper: (a, n) => (n === CONTROLS.length ? { ...a, ...wrong } : a),
    })
    assert.equal(proof.kind, 'failed', JSON.stringify(wrong))
    assert.equal(proof.checks[0].result, 'unproven')
  }
  // Storage says HTTP 400 both to a forged token and, past that check, to a missing bucket or object.
  for (const code of ['NoSuchBucket', 'NoSuchKey', null]) {
    const { proof } = await prove({ tamper: a => (a.status === 400 ? { ...a, code } : a) })
    assert.equal(proof.kind, 'failed')
    const storage = proof.checks.filter(
      c => c.service === 'Supabase Storage' && !c.tried.includes('S3'),
    )
    assert.deepEqual(new Set(storage.map(c => c.result)), new Set(['unproven']), String(code))
  }
  const { proof } = await prove({
    db: () => ({ code: 127, stdout: '', stderr: 'sh: psql: not found\n' }),
  })
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /psql: not found/)
})

test('a control that fails is unproven, and no refusal counts', async () => {
  for (const [i, control] of CONTROLS.entries()) {
    const { proof } = await prove({
      tamper: (a, n) => (n === i ? { ...a, status: 403, code: 'x' } : a),
    })
    assert.equal(proof.kind, 'failed')
    assert.deepEqual(
      proof.checks.map(c => c.result),
      ['unproven'],
    )
    assert.ok(proof.checks[0].tried.includes(control))
    assert.match(proof.hint, /its refusals would prove nothing: .* answered 403 x/)
  }
  const hooks = ['pg-functions://postgres/public/hook']
  const { proof } = await prove({
    hooks,
    tamper: (a, n) => (n === CONTROLS.length - 1 ? { ...a, status: 422 } : a),
  })
  assert.equal(proof.fixBy, 'compose_file', "the app's own hook runs at sign-in")
  assert.match(proof.hint, /pg-functions:\/\/postgres\/public\/hook/)
})

test('an app whose own policy lets anyone add a bucket is not a stack that accepts forged credentials', async () => {
  const bucket = "the lab's anon key creating a bucket"
  const open = await prove({ policies: { code: 0, stdout: '1\n', stderr: '' } })
  assert.equal(open.proof.kind, 'proven', JSON.stringify(open.proof))
  assert.ok(!open.proof.checks.some(c => c.tried.includes(bucket)))
  assert.ok(
    !open.calls.some(c =>
      c.input.includes('"path":"/storage/v1/bucket","headers":{"apikey":"' + KEYS.anonKey),
    ),
  )
  const unread = await prove({
    policies: { code: 2, stdout: '', stderr: 'psql: error: no server\n' },
  })
  assert.equal(unread.proof.kind, 'failed', 'an unread policy list proves nothing')
  assert.match(unread.proof.hint, /storage\.buckets \(psql: error: no server\)/)
})

test('a missing answer or a server error is asked again until the deadline, then unproven', async () => {
  const flaky = await prove({
    budgetMs: 1_000,
    tamper: (a, n) => (n === 0 ? { ...a, status: 503 } : a),
  })
  assert.equal(flaky.proof.kind, 'proven', JSON.stringify(flaky.proof))
  const dead = await prove({ budgetMs: 1_000, tamper: a => ({ ...a, status: 0 }) })
  assert.equal(dead.proof.kind, 'failed')
  assert.match(dead.proof.hint, /gave no answer/)
})

test('with email sign-in off, the password grant must be refused as off', async () => {
  const { proof } = await prove({ emailSignIn: false })
  assert.equal(proof.kind, 'proven', JSON.stringify(proof))
  assert.ok(proof.checks.some(c => c.tried.includes('wrong password') && c.result === 'refused'))
})

test("the CLI's published demo keys are derived, not stored", () => {
  // The anon key every local Supabase of the CLI prints; joined so that no scanner takes it for a leaked one.
  const published = [
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
    'eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6ImFub24iLCJleHAiOjE5ODM4MTI5OTZ9',
    'CRXP1A7WOeoJeXxjNni43kdQwgnWNReilDMblYTn_I0',
  ].join('.')
  assert.equal(demoJwt('anon'), published)
  assert.notEqual(PUBLIC_CLI_DEFAULTS.jwtSecret, SECRET)
})

test("the CLI's published signing key is the one its source has", () => {
  // From DEFAULT_SIGNING_KEY of the CLI (packages/stack/src/Defaults.ts): the public half, which only that private one gives.
  const { x, y } = signingKeyPair(PUBLIC_CLI_DEFAULTS.signingKey)
  assert.deepEqual(
    [x, y],
    ['M5Sjqn5zwC9Kl1zVfUUGvv9boQjCGd45G8sdopBExB4', 'P6IXMvA2WYXSHSOMTBH2jsw_9rrzGy89FjPf6oOsIxQ'],
  )
})

test('the probe program reports status, error code and user id of each request, and nothing else', async t => {
  const server = await listenDisposable(t, (req, res) => {
    if (req.url === '/hang') return
    if (req.url === '/s3') {
      res.statusCode = 403
      return res.end('<?xml version="1.0"?><Error><Resource/><Code>AccessDenied</Code></Error>')
    }
    res.statusCode = req.url === '/user' ? 200 : 403
    if (req.url === '/moved') res.writeHead(302, { location: '/user' })
    res.end(
      JSON.stringify(
        req.url === '/user'
          ? { user: { id: 'u1' }, access_token: 'secret' }
          : { code: 403, error_code: 'bad_jwt' },
      ),
    )
  })
  const { child } = spawnDisposable(t, process.execPath, ['-e', GATEWAY_PROBE_SCRIPT], {
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const get = path => ({ method: 'GET', path, headers: {}, body: null })
  const requests = ['/user', '/no', '/s3', '/moved', '/hang'].map(get)
  child.stdin.end(
    JSON.stringify({ base: `http://127.0.0.1:${server.port}`, timeoutMs: 300, requests }),
  )
  let out = ''
  for await (const chunk of child.stdout) out += chunk
  assert.deepEqual(JSON.parse(out), [
    { status: 200, code: null, userId: 'u1' },
    { status: 403, code: 'bad_jwt', userId: null },
    { status: 403, code: 'AccessDenied', userId: null },
    { status: 302, code: 'bad_jwt', userId: null },
    { status: 0, code: null, userId: null },
  ])
})
