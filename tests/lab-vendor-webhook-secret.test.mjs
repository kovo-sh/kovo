// `.kovo/lab.json` `vendors.<name>.webhookSecretEnv` (`packages/cli/src/lab-vendors.mjs`): for a faked vendor whose app
// verifies webhooks, Kovo mints the signing secret into `.kovo/.env` once (mode 0600, git-ignored), keeps any value
// already there, never puts it anywhere else, and refuses a bad variable name or a vendor whose fake sends no webhooks.
// Temp dirs only: no Docker, network or real home dir.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const vendors = await import(pathToFileURL(join(SRC, 'lab-vendors.mjs')).href)

function repoWith(t, manifest) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-lab-webhook-secret-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  writeFileSync(join(repo, '.kovo', 'lab.json'), `${JSON.stringify(manifest)}\n`)
  return repo
}
const envFile = repo => join(repo, '.kovo', '.env')

test('a faked Stripe with webhookSecretEnv gets a whsec_ secret minted into .kovo/.env once, and nowhere else', async t => {
  const repo = repoWith(t, {
    vendors: {
      stripe: { uses: ['subscriptions', 'webhooks'], webhookSecretEnv: 'STRIPE_WEBHOOK_SECRET' },
    },
  })
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  const first = readFileSync(envFile(repo), 'utf8')
  assert.match(first, /^STRIPE_WEBHOOK_SECRET=whsec_[0-9a-f]{48}\n$/)
  assert.equal(statSync(envFile(repo)).mode & 0o777, 0o600)
  const secret = first.trim().split('=')[1]
  assert.equal(
    JSON.stringify(settled).includes(secret),
    false,
    'the settlement never carries the secret',
  )
  assert.equal(readFileSync(join(repo, '.kovo', 'lab.json'), 'utf8').includes(secret), false)
  assert.match(readFileSync(join(repo, '.kovo', '.gitignore'), 'utf8'), /\.env/)
  await vendors.settleLabVendors(repo)
  assert.equal(readFileSync(envFile(repo), 'utf8'), first, 'a second boot keeps the same secret')
  const manifest = JSON.parse(readFileSync(join(repo, '.kovo', 'lab.json'), 'utf8'))
  assert.equal(
    manifest.vendors.stripe.webhookSecretEnv,
    'STRIPE_WEBHOOK_SECRET',
    'the recorded decision keeps the setting',
  )
})

test('a value already in .kovo/.env is kept, and a vendor in test mode gets nothing minted', async t => {
  const repo = repoWith(t, {
    vendors: { stripe: { uses: ['webhooks'], webhookSecretEnv: 'STRIPE_WEBHOOK_SECRET' } },
  })
  writeFileSync(envFile(repo), 'OTHER=1\nSTRIPE_WEBHOOK_SECRET=whsec_userset\n', { mode: 0o600 })
  await vendors.settleLabVendors(repo)
  assert.equal(
    readFileSync(envFile(repo), 'utf8'),
    'OTHER=1\nSTRIPE_WEBHOOK_SECRET=whsec_userset\n',
  )

  const testMode = repoWith(t, {
    vendors: {
      stripe: {
        uses: ['webhooks'],
        webhookSecretEnv: 'STRIPE_WEBHOOK_SECRET',
        use: 'test',
        decidedBy: 'user',
        accepted: [],
      },
    },
  })
  assert.equal((await vendors.settleLabVendors(testMode)).kind, 'settled')
  assert.throws(() => readFileSync(envFile(testMode)), /ENOENT/)
})

test('webhookSecretEnv must name a variable, and only for a vendor whose fake sends webhooks', async t => {
  const bad = await vendors.settleLabVendors(
    repoWith(t, { vendors: { stripe: { uses: ['webhooks'], webhookSecretEnv: 'whsec_abc' } } }),
  )
  assert.equal(bad.kind, 'invalid')
  assert.match(bad.reason, /vendors\.stripe\.webhookSecretEnv must be the name of the variable/)
  const none = await vendors.settleLabVendors(
    repoWith(t, {
      vendors: { github: { uses: ['other'], webhookSecretEnv: 'GITHUB_WEBHOOK_SECRET' } },
    }),
  )
  assert.equal(none.kind, 'invalid')
  assert.match(
    none.reason,
    /vendors\.github\.webhookSecretEnv: Kovo's GitHub fake sends no webhooks/,
  )
})
