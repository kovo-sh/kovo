/**
 * `kovo lab restore` of a lab with a Supabase stack (`packages/cli/src/lab-restore.mjs`): like a boot, it proves that the
 * stack refuses forged credentials and lists it in the result. A stack that accepts one is stopped, and a lab file that asks
 * for another stack than the recorded one is refused. Fake engine and temp dirs only (no Docker, no network).
 */
import assert from 'node:assert/strict'
import { readFileSync, writeFileSync } from 'node:fs'
import { test } from 'node:test'
import { PUBLIC_CLI_DEFAULTS } from '../packages/cli/src/lab-supabase-checks.mjs'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'

test('a restart reruns the checks of a boot and lists the stack like one', async t => {
  const { ready, restore, state, env } = await booted(t, MANIFEST)
  const secrets = readFileSync(env, 'utf8')
  const again = await restore()
  assert.equal(again.kind, 'ready', JSON.stringify(again))
  assert.deepEqual(again.credentialChecks, ready.credentialChecks)
  assert.ok(again.credentialChecks.length > 0)
  assert.ok(again.credentialChecks.every(c => c.result === 'refused'))
  assert.deepEqual(again.vendors, ready.vendors)
  assert.equal(again.vendors.at(-1).vendor, 'supabase')
  assert.equal(readFileSync(env, 'utf8'), secrets, 'a restart keeps the secrets')
  assert.deepEqual(
    state.steps.map(s => [s.step, s.total]),
    [
      [1, 4],
      [2, 4],
      [3, 4],
      [4, 4],
    ],
  )
  for (const line of secrets.trim().split('\n')) {
    const value = line.slice(line.indexOf('=') + 1)
    assert.ok(!JSON.stringify(again).includes(value), line.split('=')[0])
    assert.ok(!state.calls.join('\n').includes(value), line.split('=')[0])
  }
})

test('any forged credential that gets a 2xx fails the restart, and the lab is stopped', async t => {
  const { restore, state } = await booted(t, MANIFEST)
  const { credentialChecks } = await restore()
  const gateway = credentialChecks.filter(c => c.service !== 'Supabase Postgres')
  const controls = state.asked - gateway.length
  assert.ok(controls > 0 && gateway.length > 0)
  for (const [i, check] of gateway.entries()) {
    const failed = await restore((a, n) => (n === controls + i ? { ...a, status: 200 } : a))
    assert.equal(failed.kind, 'failed', check.tried)
    assert.deepEqual([failed.stage, failed.fixBy], ['health', 'kovo'])
    assert.ok(failed.hint.includes(check.tried), failed.hint)
    assert.match(failed.hint, /`kovo lab boot --json`/)
    assert.deepEqual(
      failed.credentialChecks.filter(c => c.result !== 'refused'),
      [{ ...check, result: 'accepted' }],
    )
    assert.deepEqual(state.verbs, ['up', 'down'])
  }
  const dead = await restore(a => ({ ...a, status: 0 }))
  assert.equal(dead.kind, 'failed', 'a stack that answers nothing proves nothing')
})

test("a public default of the Supabase CLI put into the lab's secrets is replaced before the restart", async t => {
  const { restore, env, secret } = await booted(t, MANIFEST)
  const { jwtSecret } = PUBLIC_CLI_DEFAULTS
  writeFileSync(env, readFileSync(env, 'utf8').replace(secret('JWT_SECRET'), jwtSecret))
  assert.equal((await restore()).kind, 'ready')
  assert.notEqual(secret('JWT_SECRET'), jwtSecret)
})

test('a lab file that asks for another stack than the recorded one is refused before anything starts', async t => {
  const { restore, state, write } = await booted(t, MANIFEST)
  const changed = more => ({ supabase: { ...MANIFEST.supabase, ...more } })
  for (const manifest of [
    {},
    changed({ auth: { enableSignup: false } }),
    changed({ storage: { buckets: { a: { public: true } } } }),
  ]) {
    write(manifest)
    const refused = await restore()
    assert.deepEqual(
      [refused.kind, refused.stage],
      ['failed', 'validate'],
      JSON.stringify(manifest),
    )
    assert.match(
      refused.hint,
      /`supabase` in \.kovo\/lab\.json changed since .* `kovo lab boot --json`/,
    )
    assert.deepEqual(state.verbs, [])
  }
  write(changed({ postgres: 14 }))
  assert.match((await restore()).hint, /set 15 or 17/)
  write(MANIFEST)
  assert.equal((await restore()).kind, 'ready')
})

test('a lab without Supabase restarts as before, and one turned on since is refused', async t => {
  const { restore, state, write } = await booted(t, {})
  const plain = await restore()
  assert.equal(plain.kind, 'ready', JSON.stringify(plain))
  assert.deepEqual([plain.credentialChecks, state.asked], [[], 0])
  assert.equal(state.steps.at(-1).total, 3)
  write(MANIFEST)
  const refused = await restore()
  assert.equal(refused.kind, 'failed')
  assert.match(refused.hint, /changed since this lab was booted/)
})
