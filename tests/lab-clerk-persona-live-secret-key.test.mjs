// `kovo persona add --create-in-clerk` creates (or re-keys) Clerk users with the secret key `personaClerk` hands back
// (`packages/cli/src/lab-clerk.mjs`). A lab runs Clerk in test mode only, so that key must be a development `sk_test_`
// key: a production `sk_live_` key hand-copied into `.kovo/.env` would point persona creation at a live Clerk
// instance. Keys Kovo stores itself are checked (`readStoredApp` → `checkedKeys`); this pins the user-supplied path.
// Temp dirs only; no Clerk request is made.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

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
