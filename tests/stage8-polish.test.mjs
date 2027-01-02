/**
 * Polish from the Linux VM retest of test accounts and lab seeding (hermetic: no Docker, network or real home):
 *   - roles but no tenants: two roles in one tenant cover `privilege`, and cross-tenant is reported not applicable,
 *     with hints that match the guide's account rules;
 *   - distinct users: one sign-in account added under two handles or tenants is a duplicate and counts once; accounts
 *     with no sign-in identity are reported unconfirmed, never assumed distinct;
 *   - a labelled one-shot seed: `sh.kovo.one-shot` marks it, and the boot waits for it to exit within its wall clock;
 *   - the CLI redactor keeps the word "persona" in the server's sign-in failure advice.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const load = rel => import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', rel)).href)
const { personaCoverage, personaView } = await load('persona-scan.mjs')
const oneshot = await load('lab-oneshot.mjs')
const { redactText } = await load('fix-prompt.mjs')

/** A persona as `projectData()` returns it; `email` is the stored sign-in email of a login persona. */
const stored = (
  handle,
  tenantRef,
  privilege,
  { authKind = 'login', email = `${handle}@app-a.test` } = {},
) =>
  personaView({
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    tenantRef,
    privilege,
    authKind,
    loginConfig: authKind === 'login' ? { adapter: 'browser_session', email } : null,
    originAllowlist: ['http://app-a-web:3000'],
    signInCheck: { outcome: 'ok', path: '/account', checkedAt: 1, accountKeys: [] },
  })

test('roles but no tenants: an admin and a member in one tenant cover privilege, cross-tenant not applicable', () => {
  const coverage = personaCoverage([
    stored('ada', 'app', 'admin'),
    stored('alice', 'app', 'member'),
  ])
  assert.equal(coverage.kind, 'covered')
  assert.deepEqual(coverage.pairs, ['privilege'])
  assert.deepEqual(coverage.notApplicable, ['cross_tenant'])
  assert.deepEqual(coverage.accounts, { duplicates: [], unconfirmed: [], notWorking: [] })
  assert.match(coverage.hint, /not applicable: every account is in one tenant/)
  assert.doesNotMatch(coverage.hint, /its own --tenant/, 'never the opposite of the guide')
})

test('a lone role-holder gets both guide rules: another tenant, or another role in the same tenant', () => {
  const coverage = personaCoverage([stored('ada', 'app', 'admin')])
  assert.equal(coverage.kind, 'thin')
  assert.deepEqual(coverage.missing, ['cross_tenant'])
  assert.match(
    coverage.hint,
    /with roles, add an account with a different --privilege in the same --tenant/,
  )
  assert.match(coverage.hint, /without roles, give each user its own --tenant/)
})

test('one sign-in account under two handles or tenants is a duplicate and counts once', () => {
  const twice = [
    stored('alice', 'org-a', 'member'),
    stored('alice2', 'org-b', 'member', { email: 'alice@app-a.test' }),
  ]
  const coverage = personaCoverage(twice)
  assert.equal(coverage.kind, 'thin', 'the second handle adds no tenant')
  assert.deepEqual(coverage.missing, ['cross_tenant'])
  assert.deepEqual(coverage.accounts, {
    duplicates: [['alice', 'alice2']],
    unconfirmed: [],
    notWorking: [],
  })
  assert.match(coverage.hint, /alice and alice2 sign in as the same account/)
  const sameRole = personaCoverage([
    stored('ada', 'app', 'admin'),
    stored('ada-m', 'app', 'member', { email: 'ada@app-a.test' }),
  ])
  assert.equal(sameRole.kind, 'thin', 'one account under two roles covers no privilege pair')
  assert.deepEqual(sameRole.pairs, [])
  const distinct = personaCoverage([
    stored('alice', 'org-a', 'member'),
    stored('bob', 'org-b', 'member'),
  ])
  assert.equal(distinct.kind, 'covered')
  assert.deepEqual(distinct.accounts, { duplicates: [], unconfirmed: [], notWorking: [] })
  assert.equal(distinct.hint, '')
})

test('accounts without a sign-in identity are reported unconfirmed, never assumed distinct', () => {
  const coverage = personaCoverage([
    stored('alice', 'org-a', 'member'),
    stored('bob', 'org-b', 'member', { authKind: 'cookie' }),
    stored('carol', 'org-c', 'member', { authKind: 'bearer' }),
  ])
  assert.equal(coverage.kind, 'covered')
  assert.deepEqual(coverage.accounts, {
    duplicates: [],
    unconfirmed: ['bob', 'carol'],
    notWorking: [],
  })
  assert.match(coverage.hint, /could not confirm that bob, carol are distinct accounts/)
  assert.equal(
    personaCoverage([stored('bob', 'org-b', null, { authKind: 'cookie' })]).accounts.unconfirmed
      .length,
    0,
  )
  const view = stored('alice', 'org-a', 'member')
  assert.match(view.accountKey, /^[0-9a-f]{64}$/)
  assert.ok(!JSON.stringify(view).includes('alice@app-a.test'), 'the view never carries the email')
})

test('only the sh.kovo.one-shot label marks a seed nobody waits on', () => {
  const model = {
    services: {
      seed: { labels: { [oneshot.ONE_SHOT_LABEL]: 'true' } },
      other: { labels: { [oneshot.ONE_SHOT_LABEL]: 'false' } },
      web: {},
    },
  }
  assert.deepEqual([...oneshot.labelledOneShots(model)], ['seed'])
  const all = oneshot.oneShotServices(model)
  assert.ok(all.has('seed') && !all.has('other') && !all.has('web'))
})

test('a labelled seed still running at the boot deadline fails, naming it', async () => {
  let now = 0
  const ctx = { now: () => now, sleep: async ms => void (now += ms) }
  const running = { service: 'seed', state: 'running', exitCode: null, health: '' }
  const states = async () => ({ kind: 'known', states: [running] })
  const outcome = await oneshot.awaitLabelledOneShots(ctx, states, new Set(['seed']), 1_000)
  assert.equal(outcome.kind, 'failed')
  assert.equal(outcome.service, 'seed')
  assert.match(outcome.hint, /still running when the boot wait ended/)
  const none = await oneshot.awaitLabelledOneShots(
    ctx,
    async () => assert.fail('no ps without a labelled seed'),
    new Set(),
    0,
  )
  assert.deepEqual(none, { kind: 'done' })
})

test('the server sign-in failure advice survives CLI redaction with the word "persona"', () => {
  for (const file of ['sign-in-completion.ts', 'persona-auth-login.ts', 'persona-auth-json.ts']) {
    const source = readFileSync(join(ROOT, 'src', 'server', 'boundary', 'auth', file), 'utf8')
    // The steps of a browser sign-in give no advice of their own: its end does.
    if (file !== 'persona-auth-login.ts')
      assert.ok(source.includes('use a cookie-based or token-based'), file)
    assert.ok(
      !/Bearer persona/i.test(source),
      `${file}: "Bearer persona" reads as an Authorization value`,
    )
  }
  const advice =
    'Kovo never bypasses CAPTCHA / anti-bot challenges — use a cookie-based or token-based persona instead).'
  assert.equal(redactText(advice), advice)
})
