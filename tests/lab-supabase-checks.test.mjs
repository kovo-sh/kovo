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
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { DB_REFUSED, gatewayStdout } from './helpers/lab-supabase-gateway.ts'

const NOW = Date.UTC(2026, 0, 2)
const SECRET = 'ab'.repeat(48)
const token = role => signJwt(SECRET, { iss: 'supabase', role, ...issuedClaims(NOW, 3600) })
const KEYS = {
  jwtSecret: SECRET,
  anonKey: token('anon'),
  serviceRoleKey: token('service_role'),
}
const ACCOUNT = {
  email: 'ada@app-a.test',
  password: 'lab-ada',
  id: '11111111-1111-4111-8111-111111111111',
}

/**
 * Run the proof on a stub engine. `tamper(answer, n)` may change the n-th gateway answer (counted over the whole proof);
 * `db` answers the database sign-ins.
 */
async function prove({
  tamper = a => a,
  db = () => DB_REFUSED,
  emailSignIn = true,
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
      if (args[2] === 'db0001') return db(args.at(-1))
      const lab = { jwtSecret: SECRET, account: ACCOUNT, emailSignIn }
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
      keys: KEYS,
      account: emailSignIn ? { kind: 'on', email, password } : { kind: 'off', email },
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
    "the lab's anon key where service_role is needed",
    "a signed-in user's token where service_role is needed",
    "a seeded account's token signed with",
    'with a wrong password',
    'database role postgres',
    'database role authenticator',
  ])
    assert.ok(tried.includes(forgery), forgery)
  for (const { args } of calls) {
    assert.doesNotMatch(args.join(' '), /eyJ|sb_secret_|sb_publishable_/)
    assert.ok(!args.join(' ').includes(ACCOUNT.password))
  }
  const said = JSON.stringify(proof)
  for (const secret of [...Object.values(KEYS), ACCOUNT.password]) assert.ok(!said.includes(secret))
})

test('any forged credential that gets a 2xx fails the boot, naming it', async () => {
  const { proof: healthy } = await prove()
  const controls = 3
  const gateway = healthy.checks.filter(c => c.service !== 'Supabase Postgres')
  for (const [i, check] of gateway.entries()) {
    const { proof } = await prove({
      tamper: (a, n) => (n === controls + i ? { ...a, status: 200 } : a),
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

test('an answer that is no refusal is unproven, and fails the boot too', async () => {
  for (const wrong of [
    { status: 404, code: null },
    { status: 302, code: null },
    // A refusal by something other than PostgREST's token check says nothing about that check.
    { status: 401, code: null },
  ]) {
    const { proof } = await prove({ tamper: (a, n) => (n === 3 ? { ...a, ...wrong } : a) })
    assert.equal(proof.kind, 'failed', JSON.stringify(wrong))
    assert.equal(proof.checks[0].result, 'unproven')
  }
  const { proof } = await prove({
    db: () => ({ code: 127, stdout: '', stderr: 'sh: psql: not found\n' }),
  })
  assert.equal(proof.kind, 'failed')
  assert.match(proof.hint, /psql: not found/)
})

test('a control that fails is unproven, and no refusal counts', async () => {
  for (const [i, control] of [
    "the lab's own anon key",
    "the lab's own service_role key",
    'ada@app-a.test signing in',
  ].entries()) {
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
  const { proof } = await prove({ hooks, tamper: (a, n) => (n === 2 ? { ...a, status: 422 } : a) })
  assert.equal(proof.fixBy, 'compose_file', "the app's own hook runs at sign-in")
  assert.match(proof.hint, /pg-functions:\/\/postgres\/public\/hook/)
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

test('the probe program reports status, error code and user id of each request, and nothing else', async t => {
  const server = await listenDisposable(t, (req, res) => {
    if (req.url === '/hang') return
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
  const requests = ['/user', '/no', '/moved', '/hang'].map(get)
  child.stdin.end(
    JSON.stringify({ base: `http://127.0.0.1:${server.port}`, timeoutMs: 300, requests }),
  )
  let out = ''
  for await (const chunk of child.stdout) out += chunk
  assert.deepEqual(JSON.parse(out), [
    { status: 200, code: null, userId: 'u1' },
    { status: 403, code: 'bad_jwt', userId: null },
    { status: 302, code: 'bad_jwt', userId: null },
    { status: 0, code: null, userId: null },
  ])
})
