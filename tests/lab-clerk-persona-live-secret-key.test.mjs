// `kovo persona add --create-in-clerk` creates (or re-keys) Clerk users with the secret key `personaClerk` hands back
// (`packages/cli/src/lab-clerk.mjs`). A lab runs Clerk in test mode only, so that key must be a development `sk_test_`
// key: a production `sk_live_` key hand-copied into `.kovo/.env` would point persona creation at a live Clerk
// instance. Keys Kovo stores itself are checked (`readStoredApp` → `checkedKeys`); this pins the user-supplied path.
// A lab with any live key does not start in the first place, at a boot or a restore: the last tests here.
// Temp dirs only; no Clerk request is made.
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { standInLab } from './helpers/stand-in-lab.mjs'

const ROOT = resolve(import.meta.dirname, '..')
const { personaClerk } = await import(
  pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'lab-clerk.mjs')).href
)

const DEV_SK = 'sk_test_UserOwnFakeSecretZ9y8X7w6V5u4'
// Joined at run time: a literal live-shaped key, even a fake one, trips secret scanners on push.
const LIVE_SK = ['sk', 'live', 'UserOwnFakeSecretZ9y8X7w6V5u4'].join('_')
const DEV_PK = `pk_test_${Buffer.from('own-keys-34.clerk.accounts.dev$').toString('base64')}`

/** A repo whose `.kovo/lab.json` runs Clerk in test mode, with `env` as its `.kovo/.env`. */
function labRepo(t, env) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-persona-clerk-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const home = join(root, 'home')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(home, { recursive: true })
  writeFileSync(
    join(repo, '.kovo', 'lab.json'),
    JSON.stringify({ vendors: { clerk: { use: 'test' } } }),
  )
  writeFileSync(join(repo, '.kovo', '.env'), env, { mode: 0o600 })
  return { home, repo }
}

test('clean twin: a development sk_test_ key in .kovo/.env is the key persona creation uses', t => {
  const { home, repo } = labRepo(
    t,
    `CLERK_SECRET_KEY=${DEV_SK}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${DEV_PK}\n`,
  )
  const clerk = personaClerk(home, 'app-a', repo)
  assert.equal(clerk.kind, 'clerk')
  assert.equal(clerk.secretKey, DEV_SK)
})

test('a production sk_live_ key in .kovo/.env (no publishable key) is never handed to persona creation', t => {
  // No publishable key → `signIn` is null → `cmdPersonaAdd` skips the server-side sign-in registration (which would
  // refuse a pk_live_ Frontend API) and goes straight to POST /v1/users with this key.
  const { home, repo } = labRepo(t, `CLERK_SECRET_KEY=${LIVE_SK}\n`)
  const clerk = personaClerk(home, 'app-a', repo)
  assert.ok(
    clerk.kind !== 'clerk' || /^sk_test_/.test(clerk.secretKey),
    `personaClerk handed back ${clerk.secretKey?.slice(0, 8)}…`,
  )
})

test('a production sk_live_ key beside a development pk_test_ key is never handed to persona creation', t => {
  // A pk_test_ key passes the server's development-FAPI check, so registration succeeds and creation proceeds.
  const { home, repo } = labRepo(
    t,
    `CLERK_SECRET_KEY=${LIVE_SK}\nNEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=${DEV_PK}\n`,
  )
  const clerk = personaClerk(home, 'app-a', repo)
  assert.ok(
    clerk.kind !== 'clerk' || /^sk_test_/.test(clerk.secretKey),
    `personaClerk handed back ${clerk.secretKey?.slice(0, 8)}…`,
  )
})

const BODY = 'A1b2C3d4'.repeat(3)
const LIVE = {
  STRIPE_SECRET_KEY: ['sk', 'live', BODY].join('_'),
  STRIPE_RESTRICTED_KEY: ['rk', 'live', BODY].join('_'),
  STRIPE_PUBLISHABLE_KEY: ['pk', 'live', BODY].join('_'),
  CLERK_PUBLISHABLE_KEY: ['pk', 'live', btoa('clerk.app-a.example$')].join('_'),
}

/** The start failed over this variable before any container changed, and nothing Kovo said or wrote holds a part of the key. */
function assertRefused({ state, home }, result, says, value) {
  assert.equal(result.kind, 'failed', JSON.stringify(result))
  assert.equal(result.stage, 'validate')
  assert.match(result.hint, says)
  assert.match(result.hint, /A scan changes data.*Put the vendor's test key/)
  assert.deepEqual(state.verbs, [])
  // A first boot that is refused has not even made the home.
  const names = existsSync(home) ? readdirSync(home, { recursive: true }) : []
  const files = names.map(rel => join(home, rel))
  const written = files.filter(file => statSync(file).isFile()).map(file => readFileSync(file))
  const said = [JSON.stringify(result), ...written].join('\n')
  for (const part of [value, value.split('_')[2], 'clerk.app-a.example', '_live_'])
    assert.ok(!said.includes(part), 'a part of the key shows')
}

test('a live key in .kovo/.env stops a boot and a restore before any container starts; other values do not', async t => {
  const lab = await standInLab(t)
  const env = text => writeFileSync(join(lab.repo, '.kovo', '.env'), text)
  const refuses = async start => {
    for (const [name, value] of Object.entries(LIVE)) {
      env(`# keys\nexport ${name}="${value}"\n`)
      const result = await start()
      assertRefused(
        lab,
        result,
        new RegExp(`^\\.kovo/\\.env:2 sets ${name} to a live key\\.`),
        value,
      )
      const isMaybeClerk = name !== 'STRIPE_PUBLISHABLE_KEY'
      assert.equal(result.hint.includes('makes a Clerk development app by itself'), isMaybeClerk)
    }
  }
  await refuses(lab.boot)

  env(
    [
      `STRIPE_SECRET_KEY=sk_test_${BODY}`,
      `CLERK_SECRET_KEY=${DEV_SK}`,
      `CLERK_PUBLISHABLE_KEY=${DEV_PK}`,
      `NODE_AUTH_TOKEN=ghp_${'Z9y8X7w6'.repeat(5)}`,
      `NOTE="never put ${LIVE.STRIPE_SECRET_KEY} here"`,
      `# OLD=${LIVE.STRIPE_SECRET_KEY}`,
    ].join('\n'),
  )
  const booted = await lab.boot()
  assert.equal(booted.kind, 'ready', JSON.stringify(booted))
  const restored = await lab.restore()
  assert.equal(restored.kind, 'ready', JSON.stringify(restored))

  await refuses(lab.restore)
})

test('a live key that compose puts into a service from elsewhere stops a boot and a restore too', async t => {
  const lab = await standInLab(t)
  const { web } = lab.model.services
  const value = LIVE.STRIPE_SECRET_KEY
  const says = /^The lab file gives a live key to STRIPE_SECRET_KEY of service web:/
  web.environment = { STRIPE_SECRET_KEY: value }
  assertRefused(lab, await lab.boot(), says, value)
  web.environment = { STRIPE_SECRET_KEY: `sk_test_${BODY}`, EMPTY: null }
  assert.equal((await lab.boot()).kind, 'ready')
  web.build = { context: lab.repo, args: { STRIPE_SECRET_KEY: value } }
  assertRefused(lab, await lab.restore(), says, value)
})
