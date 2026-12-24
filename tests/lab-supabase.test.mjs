/**
 * The Supabase stack Kovo runs in a lab (`packages/cli/src/lab-supabase.mjs`, `lab-supabase-config.mjs`): what the lab file
 * may ask for, the secrets each lab makes up, and the services, gateway routes and start order compose gets. No engine.
 * The refusal checks are in `lab-supabase-checks.test.mjs`; the real images run in `lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { egressOverride, egressViolations, GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { mintSignInClients, planLabIdp, readLabSignIn } from '../packages/cli/src/lab-idp.mjs'
import { readLabSecrets } from '../packages/cli/src/lab-repo-config.mjs'
import {
  PUBLIC_CLI_DEFAULTS,
  signJwt,
  verifiedClaims,
} from '../packages/cli/src/lab-supabase-checks.mjs'
import { readLabSupabase } from '../packages/cli/src/lab-supabase-config.mjs'
import {
  BOOTSTRAP_SCRIPT,
  diagnoseSupabaseStart,
  kongConfig,
  mintLabSupabase,
  pullSupabaseImages,
  SUPABASE_IMAGES,
  supabaseReports,
  withLabSupabase,
  withSupabaseCallback,
} from '../packages/cli/src/lab-supabase.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const NOW = Date.UTC(2026, 0, 2)
const ALIAS = 'app-a-0123abcd-supabase'
const URL_ = `http://${ALIAS}:8000`
const ORIGIN = 'http://app-a-0123abcd-web:3000'
const ADA = { email: 'ada@app-a.test', password: 'lab-ada$1' }
const NET = {
  subnet: '10.9.8.0/24',
  ipRange: '10.9.8.0/25',
  gateway: '10.9.8.1',
  gate: '10.9.8.254',
}
const ENV = {
  secret: 'KOVO_SUPABASE_JWT_SECRET',
  anon: 'KOVO_SUPABASE_ANON_KEY',
  serviceRole: 'KOVO_SUPABASE_SERVICE_ROLE_KEY',
  publishable: 'KOVO_SUPABASE_PUBLISHABLE_KEY',
  secretKey: 'KOVO_SUPABASE_SECRET_KEY',
  password: 'KOVO_SUPABASE_DB_PASSWORD',
  url: 'KOVO_SUPABASE_DB_URL',
}

/** A repo with `files` and a `.kovo/lab.json`; `read()` reads its Supabase block as a boot does. */
function lab(t, manifest, files = {}) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-supabase-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  for (const [path, text] of Object.entries({
    '.kovo/lab.json': JSON.stringify(manifest),
    ...files,
  })) {
    mkdirSync(join(repo, path, '..'), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const signIn = readLabSignIn(repo)
  assert.notEqual(signIn.kind, 'invalid', signIn.reason)
  const secrets = () => Object.fromEntries(readLabSecrets(repo).map(s => [s.name, s.value]))
  return { repo, signIn, secrets, read: () => readLabSupabase(repo, signIn, ALIAS) }
}
const block = (more = {}) => ({ supabase: { accounts: [ADA], ...more } })
const MIGRATIONS = {
  'supabase/migrations/002_b.sql': 'select 2;',
  'supabase/migrations/001_a.sql': 'select 1;',
  'supabase/seed.sql': 'select 3;',
}

/** The override a boot of `world` starts, as parsed YAML, with its text. */
function override(world) {
  const supabase = world.read()
  assert.equal(supabase.kind, 'on', supabase.reason)
  mintLabSupabase(world.repo, supabase, NOW)
  const model = {
    services: {
      web: { image: 'app-a', networks: { default: null } },
      worker: { image: 'app-a', networks: { default: null } },
    },
    networks: { default: { name: 'kovo-lab-app-a_default' } },
  }
  const full = withLabSupabase('{"services":{}}', model, supabase, {
    origin: ORIGIN,
    mount: '/repo/supabase',
  })
  const text = egressOverride(full.aliases, full.model, [], { default: NET }, { kind: 'off' })
  const doc = JSON.parse(text.replaceAll(/!override (\[[^\]]*\])/g, '$1'))
  return { text, doc, supabase }
}

describe('minted secrets', () => {
  test('each lab makes up its own, once, in the ignored secrets file', t => {
    const world = lab(t, block())
    mintLabSupabase(world.repo, world.read(), NOW)
    const made = world.secrets()
    assert.deepEqual(Object.keys(made).sort(), Object.values(ENV).sort())
    for (const [name, role] of [
      [ENV.anon, 'anon'],
      [ENV.serviceRole, 'service_role'],
    ]) {
      const claims = verifiedClaims(made[name], made[ENV.secret])
      assert.equal(claims.role, role)
      assert.equal(claims.ref, ALIAS)
      assert.ok(claims.iat < NOW / 1000 - 60, 'a sandbox clock behind the host still accepts it')
    }
    assert.equal(
      made[ENV.url],
      `postgres://postgres:${made[ENV.password]}@supabase-db:5432/postgres`,
    )
    assert.equal(statSync(join(world.repo, '.kovo/.env')).mode & 0o777, 0o600)
    assert.match(readFileSync(join(world.repo, '.kovo/.gitignore'), 'utf8'), /^\.env$/m)

    mintLabSupabase(world.repo, world.read(), NOW + 1_000)
    assert.deepEqual(world.secrets(), made, 'a later boot keeps them')
    const other = lab(t, block())
    mintLabSupabase(other.repo, other.read(), NOW)
    for (const name of Object.values(ENV)) assert.notEqual(other.secrets()[name], made[name], name)
  })

  test('a changed secret signs the keys again', t => {
    const world = lab(t, block())
    mintLabSupabase(world.repo, world.read(), NOW)
    const before = world.secrets()
    const changed = 'cd'.repeat(48)
    const file = join(world.repo, '.kovo/.env')
    writeFileSync(file, readFileSync(file, 'utf8').replace(before[ENV.secret], changed))
    mintLabSupabase(world.repo, world.read(), NOW)
    const after = world.secrets()
    assert.equal(after[ENV.secret], changed)
    assert.equal(verifiedClaims(after[ENV.anon], changed).role, 'anon')
    assert.equal(verifiedClaims(after[ENV.serviceRole], changed).role, 'service_role')
    assert.equal(after[ENV.publishable], before[ENV.publishable])
  })

  test("the Supabase CLI's public defaults are never kept", t => {
    const { jwtSecret, publishableKey, secretKey, dbPassword } = PUBLIC_CLI_DEFAULTS
    const pasted = {
      [ENV.secret]: jwtSecret,
      [ENV.anon]: signJwt(jwtSecret, { role: 'anon', exp: 1983812996 }),
      [ENV.serviceRole]: signJwt(jwtSecret, { role: 'service_role', exp: 1983812996 }),
      [ENV.publishable]: publishableKey,
      [ENV.secretKey]: secretKey,
      [ENV.password]: dbPassword,
      [ENV.url]: `postgres://postgres:${dbPassword}@supabase-db:5432/postgres`,
    }
    const env = Object.entries(pasted)
      .map(([k, v]) => `${k}=${v}\n`)
      .join('')
    const world = lab(t, block(), { '.kovo/.env': env })
    mintLabSupabase(world.repo, world.read(), NOW)
    for (const [name, value] of Object.entries(pasted))
      assert.notEqual(world.secrets()[name], value, name)
  })
})

describe('the compose override', () => {
  test('names every minted value only as a variable', t => {
    const world = lab(t, block(), MIGRATIONS)
    const { text } = override(world)
    for (const [name, value] of Object.entries(world.secrets()))
      assert.ok(!text.includes(value), name)
    // Every dollar sign is one of those variables or doubled, so compose fills in nothing else.
    const rest = text.replaceAll('$$', '').replaceAll(/\$\{KOVO_SUPABASE_[A-Z_]+\}/g, '')
    assert.ok(!rest.includes('$'), rest.slice(rest.indexOf('$') - 40, rest.indexOf('$') + 40))
  })

  test('runs pinned images, hardened, with no published port', t => {
    const pinned = /^[a-z/]+:[\w.-]+@sha256:[0-9a-f]{64}$/
    for (const image of Object.values(SUPABASE_IMAGES)) assert.match(image, pinned)
    assert.deepEqual(
      Object.values(SUPABASE_IMAGES).map(i => i.split('@')[0]),
      [
        'supabase/postgres:17.12.0.006',
        'supabase/postgres:15.20.0.006',
        'supabase/gotrue:v2.199.0',
        'postgrest/postgrest:v16.7',
        'kong:2.8.1',
      ],
    )
    for (const [postgres, db] of [
      [17, SUPABASE_IMAGES.postgres17],
      [15, SUPABASE_IMAGES.postgres15],
    ]) {
      const { doc } = override(lab(t, block({ postgres }), MIGRATIONS))
      const ours = Object.entries(doc.services).filter(([name]) => name.startsWith('supabase-'))
      assert.deepEqual(Object.fromEntries(ours.map(([name, s]) => [name, s.image])), {
        'supabase-db': db,
        'supabase-roles': db,
        'supabase-auth': SUPABASE_IMAGES.auth,
        'supabase-migrate': db,
        'supabase-bootstrap': GATE_IMAGE,
        'supabase-seed': db,
        'supabase-rest': SUPABASE_IMAGES.rest,
        'supabase-kong': SUPABASE_IMAGES.kong,
      })
      for (const [name, s] of ours) {
        assert.deepEqual(s.cap_drop, ['ALL'], name)
        assert.deepEqual(s.security_opt, ['no-new-privileges:true'], name)
        assert.equal(s.read_only, name !== 'supabase-db', name)
        assert.equal(s.ports, undefined, name)
        assert.equal(s.network_mode, undefined, name)
        assert.deepEqual(s.dns, [NET.gate], `${name} is behind the egress gate`)
        assert.equal(s.depends_on['kovo-egress'].condition, 'service_healthy', name)
        assert.ok(!JSON.stringify(s.volumes ?? []).includes('docker.sock'))
      }
      const caps = Object.fromEntries(
        ours.flatMap(([name, s]) => (s.cap_add ? [[name, s.cap_add]] : [])),
      )
      assert.deepEqual(caps, {
        'supabase-db': ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID'],
        'supabase-migrate': ['DAC_OVERRIDE'],
        'supabase-seed': ['DAC_OVERRIDE'],
      })
      const [mount] = doc.services['supabase-migrate'].volumes
      assert.deepEqual([mount.source, mount.read_only], ['/repo/supabase', true])
    }
  })

  test('starts in order, then the lab: db, roles, auth, migrate, accounts, seed, rest, gateway', t => {
    const { doc } = override(lab(t, block(), MIGRATIONS))
    const own = name =>
      Object.entries(doc.services[name].depends_on)
        .filter(([on]) => on.startsWith('supabase-'))
        .map(([on, { condition }]) => `${on} ${condition.replace('service_', '')}`)
    assert.deepEqual(
      Object.fromEntries(
        Object.keys(doc.services)
          .filter(n => n !== 'kovo-egress')
          .map(name => [name, own(name)]),
      ),
      {
        'supabase-db': [],
        'supabase-roles': ['supabase-db healthy'],
        'supabase-auth': ['supabase-roles completed_successfully'],
        'supabase-migrate': ['supabase-auth healthy'],
        'supabase-bootstrap': ['supabase-migrate completed_successfully'],
        'supabase-seed': ['supabase-bootstrap completed_successfully'],
        'supabase-rest': ['supabase-seed completed_successfully'],
        'supabase-kong': ['supabase-rest healthy'],
        web: ['supabase-kong healthy', 'supabase-seed completed_successfully'],
        worker: ['supabase-kong healthy', 'supabase-seed completed_successfully'],
      },
    )
    assert.deepEqual(doc.services['supabase-migrate'].entrypoint.slice(-2), [
      '001_a.sql',
      '002_b.sql',
    ])
    assert.deepEqual(doc.services['supabase-seed'].entrypoint.at(-1), 'seed.sql')
    assert.deepEqual(doc.services['supabase-kong'].networks, { default: { aliases: [ALIAS] } })
    assert.deepEqual(Object.keys(doc.volumes).sort(), [
      'kovo-supabase-db',
      'kovo-supabase-db-config',
    ])
  })

  test('the gateway serves Auth, PostgREST and GraphQL, and no admin route', t => {
    const { services } = kongConfig()
    const routes = services.flatMap(s => s.routes.flatMap(r => r.paths.map(p => [p, s.url])))
    assert.deepEqual(Object.fromEntries(routes), {
      '/auth/v1/verify': 'http://supabase-auth:9999/verify',
      '/auth/v1/callback': 'http://supabase-auth:9999/callback',
      '/auth/v1/authorize': 'http://supabase-auth:9999/authorize',
      '/auth/v1/': 'http://supabase-auth:9999/',
      '/rest/v1/': 'http://supabase-rest:3000/',
      '/graphql/v1': 'http://supabase-rest:3000/rpc/graphql',
    })
    const { environment } = override(lab(t, block())).doc.services['supabase-kong']
    assert.deepEqual(JSON.parse(environment.KONG_DECLARATIVE_CONFIG_STRING), kongConfig())
    assert.deepEqual(
      [environment.KONG_HEADERS, environment.KONG_ADMIN_LISTEN, environment.KONG_ANONYMOUS_REPORTS],
      ['off', 'off', 'off'],
    )
  })

  test("Auth mails Kovo's catcher without a login and sends people back to the app only", t => {
    const auth = {
      redirectPaths: ['/auth/callback'],
      email: { confirm: true },
      enableSignup: false,
    }
    const { environment: env } = override(lab(t, block({ auth }))).doc.services['supabase-auth']
    assert.deepEqual([env.GOTRUE_SMTP_HOST, env.GOTRUE_SMTP_PORT], ['mock-smtp', '2525'])
    assert.ok(!('GOTRUE_SMTP_USER' in env) && !('GOTRUE_SMTP_PASS' in env))
    assert.equal(env.GOTRUE_SITE_URL, ORIGIN)
    assert.equal(env.GOTRUE_URI_ALLOW_LIST, `${ORIGIN}/auth/callback,${ORIGIN}/**`)
    assert.equal(env.API_EXTERNAL_URL, `${URL_}/auth/v1`)
    assert.equal(env.GOTRUE_MAILER_URLPATHS_CONFIRMATION, `${URL_}/auth/v1/verify`)
    assert.deepEqual([env.GOTRUE_MAILER_AUTOCONFIRM, env.GOTRUE_DISABLE_SIGNUP], ['false', 'true'])
    assert.ok(
      !Object.keys(env).some(
        k => k === 'GOTRUE_JWT_KEYS' || k.startsWith('GOTRUE_EXTERNAL_GOOGLE'),
      ),
    )
  })
})

test("Google and Microsoft sign in through the lab's fake, back to the gateway", t => {
  const manifest = {
    signIn: { google: {}, microsoft: { redirectUris: ['/own/callback'] }, accounts: [ADA] },
    ...block({ auth: { external: ['google', 'azure'] } }),
  }
  const world = lab(t, manifest)
  mintSignInClients(world.repo, world.signIn)
  const { doc, supabase, text } = override(world)
  const env = doc.services['supabase-auth'].environment
  const callback = `${URL_}/auth/v1/callback`
  assert.equal(env.GOTRUE_EXTERNAL_GOOGLE_ENABLED, 'true')
  assert.equal(env.GOTRUE_EXTERNAL_GOOGLE_CLIENT_ID, '${KOVO_GOOGLE_CLIENT_ID}')
  assert.equal(env.GOTRUE_EXTERNAL_GOOGLE_SECRET, '${KOVO_GOOGLE_CLIENT_SECRET}')
  assert.equal(env.GOTRUE_EXTERNAL_GOOGLE_REDIRECT_URI, callback)
  assert.equal(
    env.GOTRUE_EXTERNAL_AZURE_URL,
    'https://login.microsoftonline.com/${KOVO_MICROSOFT_TENANT_ID}',
  )
  for (const value of Object.values(world.secrets())) assert.ok(!text.includes(value))
  const plan = planLabIdp(world.repo, withSupabaseCallback(world.signIn, supabase), [ORIGIN])
  assert.deepEqual(
    plan.providers.map(p => p.client.redirectUris),
    [[callback], [`${ORIGIN}/own/callback`, callback]],
  )

  // Without Supabase signing in through it, the app's own callback is still required.
  const file = join(world.repo, '.kovo/lab.json')
  writeFileSync(file, JSON.stringify({ ...manifest, ...block({ auth: { external: ['azure'] } }) }))
  assert.match(readLabSignIn(world.repo).reason, /signIn\.google\.redirectUris must list/)
})

describe('the lab file', () => {
  test('is off without the block, and reports where each setting comes from', t => {
    assert.deepEqual(lab(t, {}).read(), { kind: 'off' })
    assert.deepEqual(supabaseReports({ kind: 'off' }), [])
    const api = { schemas: ['public', 'app'] }
    const [report] = supabaseReports(
      lab(t, block({ api, unmapped: ['auth.sms.twilio'] }), MIGRATIONS).read(),
    )
    const from = Object.fromEntries(report.settings.map(s => [s.name, [s.from, s.value]]))
    assert.deepEqual(from['api.schemas'], ['app', ['public', 'app']])
    assert.deepEqual(from['auth.email.confirm'], ['cli-default', false])
    assert.deepEqual(from['postgres'], ['cli-default', 17])
    assert.equal(report.url, URL_)
    for (const left of ['storage', 'realtime', 'auth.sms.twilio']) {
      assert.ok(report.untested.includes(left), left)
      assert.ok(report.note.includes(left), left)
    }
  })

  test('refuses what the lab cannot run, naming the fix', t => {
    const auth = more => block({ auth: more })
    for (const [manifest, why, files] of [
      [block({ accounts: [] }), /\.accounts must list at least one test account/],
      [
        block({ accounts: [ADA, { ...ADA, email: 'ADA@app-a.test' }] }),
        /lists ada@app-a\.test twice/,
      ],
      [block({ accounts: [{ ...ADA, id: 'ada' }] }), /\.id must be a UUID/],
      [block({ postgres: 14 }), /set 15 or 17/],
      [block({ jwt: 'x' }), /has "jwt"/],
      [
        auth({ sms: { twilio: true } }),
        /auth\.sms\.twilio is not a setting .* `supabase\.unmapped`/,
      ],
      [auth({ jwtExpiry: '1h' }), /auth\.jwtExpiry must be a whole number/],
      [auth({ redirectPaths: ['http://localhost:3000/x'] }), /must list paths of the app/],
      [auth({ external: ['github'] }), /"github", which the lab cannot serve yet/],
      [auth({ external: ['google'] }), /without `signIn\.google`/],
      [auth({ hooks: { customAccessToken: 'http://host/fn' } }), /cannot run in the lab/],
      [auth({ hooks: { sendEmail: 'pg-functions://postgres/public/f' } }), /cannot run in the lab/],
      [block({ dir: '../outside' }), /\.dir must be a folder in the repo/],
      [block({ dir: 'db' }), /which does not exist/],
      [block({ seed: ['*.sql'] }), /not a \.sql file in the supabase folder/, MIGRATIONS],
      [
        block({ seed: ['../.kovo/x.sql'] }),
        /not a \.sql file in the supabase folder/,
        { ...MIGRATIONS, '.kovo/x.sql': '' },
      ],
      [block({ seed: ['seed.sql'] }), /\.seed needs migrations/, { 'supabase/seed.sql': '' }],
      [block({ skipMigrations: ['009'] }), /no migration has that version/, MIGRATIONS],
      [
        block(),
        /two migrations have the version 001/,
        { ...MIGRATIONS, 'supabase/migrations/001_z.sql': '' },
      ],
    ]) {
      const read = lab(t, manifest, files).read()
      assert.equal(read.kind, 'invalid', JSON.stringify(manifest))
      assert.match(read.reason, why)
    }
  })

  test('a supabase folder that is a link out of the repo is refused', t => {
    const world = lab(t, block())
    symlinkSync(tmpdir(), join(world.repo, 'supabase'))
    assert.match(world.read().reason, /\.dir must be a folder in the repo/)
  })

  test('reads migrations as the CLI does, and lists what it leaves out', t => {
    const files = { ...MIGRATIONS, 'supabase/migrations/notes.sql': '', 'supabase/roles.sql': '' }
    const read = lab(t, block({ skipMigrations: ['001'] }), files).read()
    assert.deepEqual(read.migrations, [{ version: '002', file: '002_b.sql' }])
    assert.deepEqual(read.seeds, ['seed.sql'])
    const left = read.untested.join('\n')
    for (const name of ['skipped migration 001_a.sql', 'migration notes.sql', 'roles.sql'])
      assert.ok(left.includes(name), name)
    const none = lab(t, block(), { 'supabase/seed.sql': '' }).read()
    assert.deepEqual(
      [none.migrations, none.seeds],
      [[], []],
      "the CLI's default seed waits for tables",
    )
  })

  test('may not use the names of the stack', () => {
    const refused = (services, volumes = {}) =>
      egressViolations({ services, volumes }, '').map(v => v.problem)
    for (const services of [
      { supabase: {} },
      { 'supabase-db': {} },
      { db: { networks: { default: { aliases: ['supabase-kong'] } } } },
      { db: { container_name: 'Supabase-Auth' } },
    ])
      assert.match(refused(services).join(), /a name Kovo gives the Supabase stack/)
    assert.match(refused({}, { 'kovo-supabase-db': {} }).join(), /volume name kovo-supabase-db/)
    assert.deepEqual(refused({ 'my-supabase': {}, db: {} }, { data: {} }), [])
  })
})

test('images are pulled before the lab starts, only when missing', async () => {
  const run = async (has, pull) => {
    const calls = []
    const docker = async args => {
      calls.push(args)
      if (args[0] === 'image') return { code: has(args.at(-1)) ? 0 : 1, stdout: '', stderr: '' }
      return pull
    }
    return {
      result: await pullSupabaseImages({ docker }, { postgres: 17 }),
      pulled: calls.filter(c => c[0] === 'pull').map(c => c[1]),
    }
  }
  const ok = { code: 0, stdout: '', stderr: '' }
  const { postgres17, auth, rest, kong } = SUPABASE_IMAGES
  assert.deepEqual(await run(() => false, ok), {
    result: { kind: 'pulled' },
    pulled: [postgres17, auth, rest, kong],
  })
  assert.deepEqual((await run(i => i !== rest, ok)).pulled, [rest])
  const refused = await run(() => false, { code: 1, stdout: '', stderr: 'manifest unknown\n' })
  assert.deepEqual([refused.result.kind, refused.result.fixBy], ['failed', 'kovo'])
  const broken = await run(() => false, {
    code: 1,
    stdout: '',
    stderr: 'read tcp 10.0.0.2: connection reset by peer\n',
  })
  assert.equal(broken.result.fixBy, 'network')
})

test('a stack that does not start is explained by its first broken service', async () => {
  const done = (service, exitCode = 0) => ({ service, state: 'exited', health: '', exitCode })
  const healthy = service => ({ service, state: 'running', health: 'healthy', exitCode: null })
  const begun = [healthy('supabase-db'), done('supabase-roles'), healthy('supabase-auth')]
  const diagnose = (states, tail = []) => diagnoseSupabaseStart(states, async () => tail)
  const migration = await diagnose(
    [...begun, done('supabase-migrate', 1)],
    ['ERROR: 42P01', 'kovo error: migration 004_x.sql failed'],
  )
  assert.deepEqual([migration.service, migration.fixBy], ['supabase-migrate', 'compose_file'])
  assert.match(migration.hint, /migration 004_x\.sql failed.*`supabase\.skipMigrations`/)
  const stale = await diagnose(
    [healthy('supabase-db'), done('supabase-roles', 2)],
    ['FATAL:  password authentication failed'],
  )
  assert.deepEqual([stale.fixBy, stale.fixes[0].command], ['kovo', 'kovo lab down --json'])
  const seeded = ['migrate', 'bootstrap', 'seed'].map(s => done(`supabase-${s}`))
  const rest = { ...healthy('supabase-rest'), health: 'unhealthy' }
  const schema = await diagnose([...begun, ...seeded, rest])
  assert.equal(schema.fixBy, 'compose_file')
  assert.match(schema.hint, /`supabase\.api\.schemas`/)
  const slow = await diagnose([{ ...healthy('supabase-db'), health: 'starting' }])
  assert.match(slow.hint, /supabase-db was not ready in time/)
  assert.deepEqual(
    await diagnose([...begun, { service: 'web', state: 'exited', health: '', exitCode: 1 }]),
    { kind: 'none' },
  )
  assert.deepEqual(await diagnose([]), { kind: 'none' }, 'a lab without the stack')
})

test('accounts are created once, kept signed in, and updated when the lab file changes', async t => {
  const users = []
  const seen = []
  const server = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += chunk
    const body = raw === '' ? null : JSON.parse(raw)
    const { pathname, searchParams } = new URL(req.url, 'http://auth')
    const reply = (status, value) => {
      res.statusCode = status
      res.end(JSON.stringify(value))
    }
    if (pathname === '/token') {
      const known = users.some(u => u.email === body.email && u.password === body.password)
      return known ? reply(200, {}) : reply(400, { error_code: 'invalid_credentials' })
    }
    assert.equal(req.headers.authorization, 'Bearer service-key')
    if (req.method === 'GET')
      return reply(200, { users: searchParams.get('page') === '1' ? users : [] })
    seen.push([req.method, Object.keys(body).sort().join()])
    if (body.password === 'short')
      return reply(422, { error_code: 'weak_password', msg: 'too short' })
    const id = pathname.split('/')[3]
    if (req.method === 'POST') users.push({ id: 'aaaaaaaa-0000-4000-8000-000000000001', ...body })
    else
      Object.assign(
        users.find(u => u.id === id),
        body,
      )
    return reply(200, {})
  })
  const bootstrap = async accounts => {
    const env = {
      AUTH_URL: `http://127.0.0.1:${server.port}`,
      SERVICE_ROLE_KEY: 'service-key',
      ACCOUNTS: JSON.stringify(accounts.map(a => ({ id: null, appMetadata: {}, ...a }))),
    }
    seen.length = 0
    const args = ['--input-type=module', '-e', BOOTSTRAP_SCRIPT]
    const { child } = spawnDisposable(t, process.execPath, args, {
      env,
      stdio: ['ignore', 'inherit', 'pipe'],
    })
    let stderr = ''
    child.stderr.on('data', d => (stderr += d))
    const code = await new Promise(resolve => child.once('close', resolve))
    return { code, stderr, seen: [...seen] }
  }
  const ada = { ...ADA, appMetadata: { role: 'admin' } }
  assert.deepEqual(await bootstrap([ada]), {
    code: 0,
    stderr: '',
    seen: [['POST', 'app_metadata,email,email_confirm,password']],
  })
  assert.deepEqual(
    (await bootstrap([ada])).seen,
    [['PUT', 'app_metadata,email_confirm']],
    'the same password is not set again',
  )
  assert.deepEqual((await bootstrap([{ ...ada, password: 'other' }])).seen, [
    ['PUT', 'app_metadata,email_confirm,password'],
  ])
  const weak = await bootstrap([{ email: 'bob@app-a.test', password: 'short' }])
  assert.equal(weak.code, 1)
  assert.match(
    weak.stderr,
    /^kovo error: account bob@app-a\.test: creating it answered 422 weak_password too short$/m,
  )
  const moved = await bootstrap([{ ...ada, id: 'bbbbbbbb-0000-4000-8000-000000000002' }])
  assert.match(moved.stderr, /already exists with another id/)
})
