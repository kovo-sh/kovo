/**
 * The Supabase stack Kovo runs in a lab (`packages/cli/src/lab-supabase.mjs`, `lab-supabase-config.mjs`): what the lab file
 * may ask for, the secrets each lab makes up, and the services, gateway routes and start order compose gets. No engine.
 * The refusal checks are in `lab-supabase-checks.test.mjs`; the real images run in `lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { egressViolations, GATE_IMAGE } from '../packages/cli/src/lab-egress.mjs'
import { mintSignInClients, planLabIdp, readLabSignIn } from '../packages/cli/src/lab-idp.mjs'
import { prepareLabRepo } from '../packages/cli/src/lab-repo-config.mjs'
import {
  PUBLIC_CLI_DEFAULTS,
  signJwt,
  verifiedClaims,
} from '../packages/cli/src/lab-supabase-checks.mjs'
import {
  BOOTSTRAP_SCRIPT,
  diagnoseSupabaseStart,
  kongConfig,
  mintLabSupabase,
  pullSupabaseImages,
  SUPABASE_IMAGES,
  supabaseReports,
  withSupabaseCallback,
} from '../packages/cli/src/lab-supabase.mjs'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import {
  ADA,
  ALIAS,
  block,
  lab,
  NET,
  NOW,
  ORIGIN,
  override,
  URL_,
} from './helpers/lab-supabase-repo.mjs'

/** The install the update advice is for. */
const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }

const ENV = {
  secret: 'KOVO_SUPABASE_JWT_SECRET',
  secretEncoded: 'KOVO_SUPABASE_JWT_SECRET_BASE64URL',
  keyId: 'KOVO_SUPABASE_SIGNING_KEY_ID',
  keyX: 'KOVO_SUPABASE_SIGNING_KEY_X',
  keyY: 'KOVO_SUPABASE_SIGNING_KEY_Y',
  keyPrivate: 'KOVO_SUPABASE_SIGNING_KEY_PRIVATE',
  anon: 'KOVO_SUPABASE_ANON_KEY',
  serviceRole: 'KOVO_SUPABASE_SERVICE_ROLE_KEY',
  publishable: 'KOVO_SUPABASE_PUBLISHABLE_KEY',
  secretKey: 'KOVO_SUPABASE_SECRET_KEY',
  password: 'KOVO_SUPABASE_DB_PASSWORD',
  url: 'KOVO_SUPABASE_DB_URL',
  s3Id: 'KOVO_SUPABASE_S3_ACCESS_KEY_ID',
  s3Secret: 'KOVO_SUPABASE_S3_SECRET_ACCESS_KEY',
}

const MIGRATIONS = {
  'supabase/migrations/002_b.sql': 'select 2;',
  'supabase/migrations/001_a.sql': 'select 1;',
  'supabase/seed.sql': 'select 3;',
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
    assert.equal(Buffer.from(after[ENV.secretEncoded], 'base64url').toString(), changed)
    assert.equal(after[ENV.keyPrivate], before[ENV.keyPrivate], 'the key pair is no part of it')
  })

  test("the Supabase CLI's public defaults are never kept", t => {
    const { jwtSecret, publishableKey, secretKey, signingKey, dbPassword } = PUBLIC_CLI_DEFAULTS
    const pasted = {
      [ENV.secret]: jwtSecret,
      [ENV.anon]: signJwt(jwtSecret, { role: 'anon', exp: 1983812996 }),
      [ENV.serviceRole]: signJwt(jwtSecret, { role: 'service_role', exp: 1983812996 }),
      [ENV.keyPrivate]: signingKey,
      [ENV.publishable]: publishableKey,
      [ENV.secretKey]: secretKey,
      [ENV.password]: dbPassword,
      [ENV.url]: `postgres://postgres:${dbPassword}@supabase-db:5432/postgres`,
      [ENV.s3Id]: PUBLIC_CLI_DEFAULTS.s3AccessKeyId,
      [ENV.s3Secret]: PUBLIC_CLI_DEFAULTS.s3SecretAccessKey,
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

describe('the key pair Auth signs with', () => {
  /** What the variables of the three servers say once compose has filled them in. */
  const servers = (t, auth, files) => {
    const world = lab(t, block({ auth }), files)
    const { doc, supabase } = override(world)
    const secrets = world.secrets()
    const env = service =>
      Object.fromEntries(
        Object.entries(doc.services[service].environment).map(([name, value]) => [
          name,
          String(value).replaceAll(/\$\{(\w+)\}/g, (_, v) => secrets[v]),
        ]),
      )
    const read = [env('supabase-auth'), env('supabase-rest'), env('supabase-storage')]
    return { secrets, supabase, auth: read[0], rest: read[1], storage: read[2] }
  }
  const setting = supabase =>
    supabaseReports(supabase)[0].settings.find(s => s.name === 'auth.legacyJwtSecret')

  test('Auth alone gets the private key; the others get the public one; all still trust the old secret', t => {
    const { secrets, supabase, auth, rest, storage } = servers(t, {})
    const keys = JSON.parse(auth.GOTRUE_JWT_KEYS)
    const [own, legacy] = keys
    assert.equal(keys.length, 2)
    assert.deepEqual(
      [own.kty, own.crv, own.alg, own.key_ops],
      ['EC', 'P-256', 'ES256', ['sign', 'verify']],
    )
    assert.deepEqual([legacy.kty, legacy.alg, legacy.key_ops], ['oct', 'HS256', ['verify']])
    assert.equal(Buffer.from(legacy.k, 'base64url').toString(), secrets[ENV.secret])
    assert.equal(own.d, secrets[ENV.keyPrivate])
    const { d: _, key_ops: __, ...open } = own
    // The two halves belong together, and a token signed with one passes with the other.
    const data = Buffer.from('a token')
    const signature = sign('sha256', data, createPrivateKey({ key: own, format: 'jwk' }))
    assert.ok(verify('sha256', data, createPublicKey({ key: open, format: 'jwk' }), signature))
    const { key_ops: ___, ...secret } = legacy
    assert.deepEqual(JSON.parse(rest.PGRST_JWT_SECRET), { keys: [open, secret] })
    assert.deepEqual(JSON.parse(storage.JWT_JWKS), { keys: [open] })
    assert.equal(storage.AUTH_JWT_SECRET, secrets[ENV.secret])
    assert.ok(!JSON.stringify([rest, storage]).includes(own.d))
    assert.deepEqual(setting(supabase), {
      name: 'auth.legacyJwtSecret',
      value: false,
      from: 'hosted-default',
    })
  })

  test('with `auth.legacyJwtSecret` the shared secret is the only key, as in an older project', t => {
    const { secrets, supabase, auth, rest, storage } = servers(t, { legacyJwtSecret: true })
    assert.equal(auth.GOTRUE_JWT_KEYS, undefined)
    assert.equal(storage.JWT_JWKS, undefined)
    for (const value of [auth.GOTRUE_JWT_SECRET, rest.PGRST_JWT_SECRET, storage.AUTH_JWT_SECRET])
      assert.equal(value, secrets[ENV.secret])
    assert.deepEqual(setting(supabase), {
      name: 'auth.legacyJwtSecret',
      value: true,
      from: 'lab.json',
    })
    const wrong = lab(t, block({ auth: { legacyJwtSecret: 'yes' } })).read()
    assert.match(wrong.reason, /auth\.legacyJwtSecret must be true or false/)
  })

  test('a lab from before gets a key pair and keeps every secret it has', t => {
    const world = lab(t, block())
    mintLabSupabase(world.repo, world.read(), NOW)
    const file = join(world.repo, '.kovo/.env')
    const made = world.secrets()
    const added = new RegExp(`^(${ENV.secretEncoded}|KOVO_SUPABASE_SIGNING_KEY_\\w+)=.*\n`, 'gm')
    writeFileSync(file, readFileSync(file, 'utf8').replaceAll(added, ''))
    const before = world.secrets()
    assert.equal(Object.keys(before).length, Object.keys(ENV).length - 5)
    mintLabSupabase(world.repo, world.read(), NOW)
    const after = world.secrets()
    assert.deepEqual({ ...after, ...before }, after)
    assert.equal(after[ENV.secretEncoded], made[ENV.secretEncoded])
    assert.notEqual(after[ENV.keyPrivate], made[ENV.keyPrivate])
  })

  test('the public part always follows the private one', t => {
    const world = lab(t, block())
    mintLabSupabase(world.repo, world.read(), NOW)
    const made = world.secrets()
    const file = join(world.repo, '.kovo/.env')
    const edit = (from, to) => writeFileSync(file, readFileSync(file, 'utf8').replace(from, to))
    edit(made[ENV.keyX], made[ENV.keyY])
    mintLabSupabase(world.repo, world.read(), NOW)
    assert.deepEqual(world.secrets(), made)
    // No number a P-256 key can be: a new pair, never a stack that cannot start.
    for (const broken of ['A'.repeat(43), '_'.repeat(42) + '8', 'short']) {
      edit(world.secrets()[ENV.keyPrivate], broken)
      mintLabSupabase(world.repo, world.read(), NOW)
      const fresh = world.secrets()
      for (const name of [ENV.keyId, ENV.keyX, ENV.keyY, ENV.keyPrivate])
        assert.notEqual(fresh[name], made[name], name)
      assert.equal(fresh[ENV.keyPrivate].length, 43)
    }
  })
})

describe('the compose override', () => {
  test('names every minted value only as a variable', t => {
    const world = lab(t, block(), MIGRATIONS)
    const { text } = override(world)
    for (const [name, value] of Object.entries(world.secrets()))
      assert.ok(!text.includes(value), name)
    // Every dollar sign is one of those variables or doubled, so compose fills in nothing else.
    const rest = text.replaceAll('$$', '').replaceAll(/\$\{KOVO_SUPABASE_[A-Z0-9_]+\}/g, '')
    assert.ok(!rest.includes('$'), rest.slice(rest.indexOf('$') - 40, rest.indexOf('$') + 40))
  })

  test('runs pinned images, hardened, with no published port', t => {
    const pinned = /^[a-z/-]+:[\w.-]+@sha256:[0-9a-f]{64}$/
    for (const image of Object.values(SUPABASE_IMAGES)) assert.match(image, pinned)
    assert.deepEqual(
      Object.values(SUPABASE_IMAGES).map(i => i.split('@')[0]),
      [
        'supabase/postgres:17.12.0.006',
        'supabase/postgres:15.20.0.006',
        'supabase/gotrue:v2.199.0',
        'supabase/storage-api:v1.104.6',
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
        'supabase-storage': SUPABASE_IMAGES.storage,
        'supabase-migrate': db,
        'supabase-bootstrap': GATE_IMAGE,
        'supabase-seed': db,
        'supabase-buckets': GATE_IMAGE,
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

  test('starts in order, then the lab: db, roles, auth and storage, migrate, accounts, seed, buckets, rest, gateway', t => {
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
        'supabase-storage': ['supabase-roles completed_successfully'],
        'supabase-migrate': ['supabase-auth healthy', 'supabase-storage healthy'],
        'supabase-bootstrap': ['supabase-migrate completed_successfully'],
        'supabase-seed': ['supabase-bootstrap completed_successfully'],
        'supabase-buckets': ['supabase-seed completed_successfully'],
        'supabase-rest': ['supabase-seed completed_successfully'],
        'supabase-kong': ['supabase-rest healthy', 'supabase-storage healthy'],
        web: ['supabase-kong healthy', 'supabase-buckets completed_successfully'],
        worker: ['supabase-kong healthy', 'supabase-buckets completed_successfully'],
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
      'kovo-supabase-storage',
    ])
  })

  test('the gateway serves Auth, Storage, PostgREST and GraphQL, and no admin route', t => {
    const { services } = kongConfig()
    const routes = services.flatMap(s => s.routes.flatMap(r => r.paths.map(p => [p, s.url])))
    assert.deepEqual(Object.fromEntries(routes), {
      '/auth/v1/verify': 'http://supabase-auth:9999/verify',
      '/auth/v1/callback': 'http://supabase-auth:9999/callback',
      '/auth/v1/authorize': 'http://supabase-auth:9999/authorize',
      '/auth/v1/': 'http://supabase-auth:9999/',
      '/rest/v1/': 'http://supabase-rest:3000/',
      '/graphql/v1': 'http://supabase-rest:3000/rpc/graphql',
      '/storage/v1/s3/': 'http://supabase-storage:5000/s3',
      '/storage/v1/': 'http://supabase-storage:5000/',
    })
    const { environment } = override(lab(t, block())).doc.services['supabase-kong']
    assert.deepEqual(JSON.parse(environment.KONG_DECLARATIVE_CONFIG_STRING), kongConfig())
    assert.deepEqual(
      [environment.KONG_HEADERS, environment.KONG_ADMIN_LISTEN, environment.KONG_ANONYMOUS_REPORTS],
      ['off', 'off', 'off'],
    )
  })

  test('the gateway refuses the list of tables to public keys, and a secret key to a browser', t => {
    const { services } = kongConfig()
    const refusals = Object.fromEntries(
      services.map(s => [
        s.name,
        s.plugins
          .filter(p => p.name === 'pre-function')
          .flatMap(p => p.config.access)
          .map(lua => /message = '([^']*)'/.exec(lua)[1]),
      ]),
    )
    const browser = 'Forbidden use of secret API key in browser'
    assert.deepEqual(refusals, {
      'auth-v1-open': [],
      'auth-v1-open-callback': [],
      'auth-v1-open-authorize': [],
      'auth-v1': [browser],
      'rest-v1': [browser, 'Secret API key required'],
      'graphql-v1': [browser],
      'storage-v1-s3': [],
      'storage-v1': [browser],
    })
    const { environment } = override(lab(t, block())).doc.services['supabase-kong']
    const used = new Set(services.flatMap(s => s.plugins.map(p => p.name)))
    assert.deepEqual(new Set(environment.KONG_PLUGINS.split(',')), used)
  })

  test('a new address has to be confirmed, unless the lab file says that production does not ask', t => {
    for (const [email, autoconfirm, setting] of [
      [undefined, 'false', { value: true, from: 'hosted-default' }],
      [{ confirm: true }, 'false', { value: true, from: 'lab.json' }],
      [{ confirm: false }, 'true', { value: false, from: 'lab.json' }],
    ]) {
      const { doc, supabase } = override(lab(t, block({ auth: email ? { email } : {} })))
      assert.equal(doc.services['supabase-auth'].environment.GOTRUE_MAILER_AUTOCONFIRM, autoconfirm)
      const name = 'auth.email.confirm'
      const [{ settings }] = supabaseReports(supabase)
      assert.deepEqual(
        settings.find(s => s.name === name),
        { name, ...setting },
      )
    }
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
    assert.ok(!Object.keys(env).some(k => k.startsWith('GOTRUE_EXTERNAL_GOOGLE')))
  })
})

describe("GitHub through Supabase Auth, on Kovo's GitHub fake", () => {
  const callback = `${URL_}/auth/v1/callback`
  const app = { client_id: 'Iv1.lab$client', client_secret: 'lab_fake$secret', name: 'Lab' }
  const github = { uses: ['oauth', 'users'] }
  const seeded = oauth => ({
    '.kovo/emulate.config.json': JSON.stringify({ github: { oauth_apps: [oauth] } }),
  })
  const world = (t, vendors, files) =>
    lab(t, { vendors, ...block({ auth: { external: ['github'] } }) }, files)

  test("uses the OAuth app the fake's seed registers, on GitHub's own hosts", async t => {
    const files = seeded({ ...app, redirect_uris: ['http://app/own', callback] })
    const made = world(t, { github }, files)
    const { doc, text, supabase } = override(made)
    const env = Object.entries(doc.services['supabase-auth'].environment).filter(([k]) =>
      k.includes('GITHUB'),
    )
    // No `_URL`: Auth then calls github.com and api.github.com, which lead to the fake while the lab runs.
    assert.deepEqual(Object.fromEntries(env), {
      GOTRUE_EXTERNAL_GITHUB_ENABLED: 'true',
      GOTRUE_EXTERNAL_GITHUB_CLIENT_ID: 'Iv1.lab$$client',
      GOTRUE_EXTERNAL_GITHUB_SECRET: 'lab_fake$$secret',
      GOTRUE_EXTERNAL_GITHUB_REDIRECT_URI: callback,
    })
    // The seed is committed, so its made-up secret must stay out of `.kovo/.env`: a boot refuses a value in both.
    assert.ok(!Object.values(made.secrets()).includes(app.client_secret))
    const noGit = async () => assert.fail('a plain folder needs no git')
    const prepared = await prepareLabRepo(made.repo, noGit)
    assert.equal(prepared.kind, 'prepared', prepared.hint)
    assert.equal(
      withSupabaseCallback(made.signIn, supabase),
      made.signIn,
      'the sign-in fake has no part in it',
    )
  })

  test('is refused without the fake, or without an OAuth app that returns to the gateway', t => {
    const good = seeded({ ...app, redirect_uris: [callback] })
    for (const [vendors, files, why] of [
      [undefined, good, /"github" without Kovo's GitHub fake\. Add `"vendors": \{ "github"/],
      [{ github: { uses: ['repos'] } }, good, /"uses": \["oauth", "users"\]/],
      [{ github: { ...github, use: 'off', decidedBy: 'user' } }, good, /not turned off/],
      [{ github }, {}, /emulate\.config\.json does not exist/],
      [
        { github },
        seeded({ ...app, redirect_uris: ['http://app/own'] }),
        new RegExp(`redirect_uris\` \\["${callback}"\\]`),
      ],
      [
        { github },
        seeded({ ...app, client_secret: '', redirect_uris: [callback] }),
        /a made-up `client_secret`/,
      ],
    ]) {
      const read = world(t, vendors, files).read()
      assert.equal(read.kind, 'invalid', JSON.stringify([vendors, files]))
      assert.match(read.reason, why)
    }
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
    assert.deepEqual(from['api.schemas'], ['lab.json', ['public', 'app']])
    assert.deepEqual(from['auth.email.confirm'], ['hosted-default', true])
    assert.deepEqual(from['postgres'], ['cli-default', 17])
    assert.equal(report.url, URL_)
    assert.deepEqual(report.untested, ['auth.sms.twilio'])
    assert.match(
      report.note,
      /Not in the lab, so untested: auth\.sms\.twilio\. `kovo guide supabase`/,
    )
  })

  test('names a part that no lab has only for an app whose supabase folder or schema files show it', t => {
    const of = (files, more) => supabaseReports(lab(t, block(more), files).read())[0]
    const sql = text => ({ ...MIGRATIONS, 'supabase/migrations/003_c.sql': text })
    // The dump of any hosted project has the publication, and a comment uses nothing.
    const dump =
      'create publication supabase_realtime;\nalter publication "supabase_realtime" owner to "postgres";'
    const own = 'create table realtime (id int); select realtime.id from realtime;'
    const without = {
      'supabase/functions/_shared/cors.ts': '',
      'supabase/functions/deno.json': '{}',
      ...sql(`${dump}\n${own}\n-- alter publication supabase_realtime add table notes;`),
    }
    for (const files of [{}, MIGRATIONS, without]) {
      const report = of(files)
      assert.deepEqual(report.untested, [])
      assert.doesNotMatch(report.note, /untested|realtime|edge|image/i)
      assert.match(report.note, /\. `kovo guide supabase` lists what no lab has of Supabase$/)
    }

    for (const text of [
      'alter publication supabase_realtime add table public.notes;',
      'ALTER PUBLICATION "supabase_realtime" ADD TABLE ONLY "public"."notes";',
      "do $$ begin execute 'x'; alter publication supabase_realtime add table notes; end $$;",
      'create policy "in" on realtime.messages for select using (true);',
      'create function f() returns trigger as $$ begin perform realtime.send(null, 1, 2); end $$;',
    ]) {
      const report = of(sql(text))
      assert.deepEqual(report.untested, ['realtime'], text)
      assert.match(report.note, /Not in the lab, so untested: realtime\. /)
    }
    // Also in a migration that the lab leaves out, and in a schema file.
    const adds = 'alter publication supabase_realtime add table notes;'
    const skipped = of(sql(adds), { skipMigrations: ['003'] })
    assert.deepEqual(skipped.untested, ['realtime', 'skipped migration 003_c.sql'])
    const file = of({ 'db/schema.sql': adds }, { schemaFiles: ['../db/schema.sql'] })
    assert.deepEqual(file.untested, ['realtime'])
    const calls = of({ ...MIGRATIONS, 'supabase/functions/send-mail/index.ts': '' })
    assert.deepEqual(calls.untested, ['edge-functions'])
  })

  test('refuses what the lab cannot run, naming the fix', t => {
    const auth = more => block({ auth: more })
    for (const [manifest, why, files] of [
      [
        block({ accounts: undefined }),
        /\.accounts must list the test accounts .*, or be \[\] when/,
      ],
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
      [auth({ redirectPaths: ['/x/${KOVO_APP_URL}'] }), /redirectPaths must .* without a variable/],
      [auth({ external: ['gitlab'] }), /"gitlab", which the lab cannot serve yet/],
      [auth({ external: ['google'] }), /without `signIn\.google`/],
      [auth({ hooks: { customAccessToken: 'http://host/fn' } }), /cannot run in the lab/],
      [auth({ hooks: { sendEmail: 'pg-functions://postgres/public/f' } }), /cannot run in the lab/],
      [block({ dir: '../outside' }), /\.dir must be a folder in the repo/],
      [block({ dir: 'db' }), /which does not exist/],
      [block({ seed: ['*.sql'] }), /not a \.sql file in the supabase folder/, MIGRATIONS],
      [
        block({ seed: ['../db/x.sql'] }),
        /not a \.sql file in the supabase folder or the repo's \.kovo folder/,
        { ...MIGRATIONS, 'db/x.sql': '' },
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
  const sandbox = { sleep: async () => {} }
  const run = async (has, pull) => {
    const calls = []
    const docker = async args => {
      calls.push(args)
      if (args[0] === 'image') return { code: has(args.at(-1)) ? 0 : 1, stdout: '', stderr: '' }
      return pull
    }
    return {
      result: await pullSupabaseImages({ docker, sandbox }, { postgres: 17 }, () => {}),
      pulled: calls.filter(c => c[0] === 'pull').map(c => c[1]),
    }
  }
  const ok = { code: 0, stdout: '', stderr: '' }
  const { postgres17, auth, storage, rest, kong } = SUPABASE_IMAGES
  assert.deepEqual(await run(() => false, ok), {
    result: { kind: 'pulled' },
    pulled: [postgres17, auth, storage, rest, kong],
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
  const begun = [
    healthy('supabase-db'),
    done('supabase-roles'),
    healthy('supabase-auth'),
    healthy('supabase-storage'),
  ]
  const diagnose = (states, tail = []) =>
    diagnoseSupabaseStart(
      INSTALL,
      states,
      async () => tail,
      () => ({ skipped: [], realtime: [] }),
    )
  const migration = await diagnose(
    [...begun, done('supabase-migrate', 1)],
    [
      'ERROR:  42P01: relation "realtime.messages" does not exist',
      'kovo error: migration 004_x.sql failed',
    ],
  )
  assert.deepEqual([migration.service, migration.fixBy], ['supabase-migrate', 'compose_file'])
  assert.match(migration.hint, /migration 004_x\.sql failed.*`supabase\.skipMigrations`/)
  const stale = await diagnose(
    [healthy('supabase-db'), done('supabase-roles', 2)],
    ['FATAL:  password authentication failed'],
  )
  assert.deepEqual([stale.fixBy, stale.fixes[0].command], ['kovo', 'kovo lab down --json'])
  const version = await diagnose(
    [done('supabase-db', 1)],
    [
      'FATAL:  database files are incompatible with server',
      'DETAIL:  The data directory was initialized by PostgreSQL version 17, which is not compatible with this version 15.20.',
    ],
  )
  assert.deepEqual([version.service, version.fixBy], ['supabase-db', 'kovo'])
  assert.deepEqual(
    version.fixes.map(f => f.command),
    ['kovo lab down --json'],
  )
  assert.match(
    version.hint,
    /another Postgres version than `supabase\.postgres`.*`kovo lab down --json`/,
  )
  assert.doesNotMatch(version.hint, /update Kovo/)
  const crashed = await diagnose(
    [done('supabase-db', 1)],
    ['FATAL:  could not map anonymous shared memory'],
  )
  assert.match(crashed.hint, /update Kovo/, 'any other database failure deletes nothing')
  assert.deepEqual(crashed.fixes, [])
  const seeded = ['migrate', 'bootstrap', 'seed'].map(s => done(`supabase-${s}`))
  const bucket = await diagnose(
    [...begun, ...seeded, done('supabase-buckets', 1)],
    ['kovo error: PUT /bucket/a of Supabase Storage answered 400 {}'],
  )
  assert.deepEqual([bucket.service, bucket.fixBy], ['supabase-buckets', 'compose_file'])
  assert.match(bucket.hint, /`supabase\.storage\.buckets`: PUT \/bucket\/a/)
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
