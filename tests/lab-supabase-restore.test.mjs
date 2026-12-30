/**
 * `kovo lab restore` of a lab with a Supabase stack (`packages/cli/src/lab-restore.mjs`): like a boot, it proves that the
 * stack refuses forged credentials and lists it in the result. A stack that accepts one is stopped, and a lab file that asks
 * for another stack than the recorded one is refused. A boot stops a stack that accepts one too. Fake engine and temp dirs only (no Docker, no network).
 */
import assert from 'node:assert/strict'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { readLabRecord, writeLabRecord } from '../packages/cli/src/lab-record.mjs'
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

test('any forged credential that gets a 2xx fails the boot, and the lab is stopped', async t => {
  const { boot, state } = await booted(t, MANIFEST)
  const { credentialChecks } = await boot()
  const gateway = credentialChecks.filter(c => c.service !== 'Supabase Postgres')
  const controls = state.asked - gateway.length
  for (const [i, check] of gateway.entries()) {
    const failed = await boot((a, n) => (n === controls + i ? { ...a, status: 200 } : a))
    assert.equal(failed.kind, 'failed', check.tried)
    assert.ok(failed.hint.includes(check.tried), failed.hint)
    assert.match(failed.hint, /Kovo stopped the lab; the data in its volumes stays\. Nothing/)
    assert.deepEqual(state.verbs, ['up', 'down'])
  }
  // No clear answer: the lab goes on, and its logs say why.
  const dead = await boot(a => ({ ...a, status: 0 }))
  assert.equal(dead.kind, 'failed')
  assert.match(dead.hint, /What runs of the lab goes on running \(web\)/)
  assert.deepEqual(state.verbs, ['up'])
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
    changed({ auth: { legacyJwtSecret: true } }),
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

const SQL = {
  'supabase/baseline.sql': '',
  'supabase/other.sql': '',
  ...Object.fromEntries(
    ['001', '002', '003', '004'].map(v => [`supabase/migrations/${v}_x.sql`, '']),
  ),
}
const fromSql = more => ({
  supabase: {
    ...MANIFEST.supabase,
    ...{ schemaFiles: ['baseline.sql'], migrationsAfter: '001', skipMigrations: ['003'] },
    ...more,
  },
})
/** Settings the services get as arguments, folders or an image, which no variable of theirs shows. */
const OTHER_SQL = {
  schemaFiles: fromSql({ schemaFiles: ['other.sql'] }),
  migrationsAfter: fromSql({ migrationsAfter: '002' }),
  skipMigrations: fromSql({ skipMigrations: ['004'] }),
  'skipMigrations, taken out': fromSql({ skipMigrations: [] }),
  seed: fromSql({ seed: ['other.sql'] }),
  postgres: fromSql({ postgres: 15 }),
}
/** The record as a Kovo wrote it that had no label for the whole block. */
function makeOlder({ home, repo }) {
  const project = labProjectName(repo)
  const record = readLabRecord(home, project)
  const override = record.restore.override.replace(
    /,"sh\.kovo\.lab-supabase-block":"[0-9a-f]{64}"/,
    '',
  )
  writeLabRecord(home, project, { ...record, restore: { ...record.restore, override } })
  return record.restore.override !== override
}

for (const older of [false, true]) {
  const by = older ? 'an older Kovo' : 'this Kovo'

  test(`a restart of a lab ${by} booted refuses each changed setting of its SQL, and runs an unchanged one`, async t => {
    const pc = await booted(t, fromSql(), undefined, undefined, SQL)
    assert.ok(!older || makeOlder(pc))
    for (const [name, manifest] of Object.entries(OTHER_SQL)) {
      pc.write(manifest)
      const refused = await pc.restore()
      assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'], name)
      assert.match(
        refused.hint,
        /`supabase` in \.kovo\/lab\.json changed since .* `kovo lab boot --json`/,
        name,
      )
      assert.deepEqual(pc.state.verbs, [], name)
    }
    pc.write(fromSql())
    const again = await pc.restore()
    assert.equal(again.kind, 'ready', JSON.stringify(again))
    assert.deepEqual(again.vendors, pc.ready.vendors)
  })
}

test('after an update of Kovo that changes the stack, a restart asks for a boot and does not blame the lab file', async t => {
  const { home, repo, restore, boot, state } = await booted(t, MANIFEST)
  const project = labProjectName(repo)
  const record = readLabRecord(home, project)
  const override = record.restore.override.replace(
    /("sh\.kovo\.lab-supabase-settings":")[0-9a-f]{64}/,
    `$1${'0'.repeat(64)}`,
  )
  assert.notEqual(override, record.restore.override)
  writeLabRecord(home, project, { ...record, restore: { ...record.restore, override } })
  const refused = await restore()
  assert.deepEqual([refused.kind, refused.stage], ['failed', 'validate'])
  assert.doesNotMatch(refused.hint, /lab\.json changed/)
  assert.match(refused.hint, /Kovo was updated.*keeps the data.*`kovo lab boot --json`/)
  assert.deepEqual(state.verbs, [])
  assert.equal((await boot()).kind, 'ready')
  assert.deepEqual(state.verbs, ['up'], 'a boot takes nothing down')
  assert.equal((await restore()).kind, 'ready')
})

test('a restart does not mind the order of the keys, nor a migration added since, which only a boot applies', async t => {
  const { write, restore, repo } = await booted(t, fromSql(), undefined, undefined, SQL)
  write({ supabase: Object.fromEntries(Object.entries(fromSql().supabase).reverse()) })
  assert.equal((await restore()).kind, 'ready')
  writeFileSync(join(repo, 'supabase/migrations/005_x.sql'), '')
  assert.equal((await restore()).kind, 'ready')
})

test('for a lab of an older Kovo a changed list of migrations may be a changed setting, and the answer says so', async t => {
  const pc = await booted(t, fromSql(), undefined, undefined, SQL)
  assert.ok(makeOlder(pc))
  const added = join(pc.repo, 'supabase/migrations/005_x.sql')
  writeFileSync(added, '')
  const refused = await pc.restore()
  assert.equal(refused.kind, 'failed')
  assert.match(
    refused.hint,
    /or the list of its migration and seed files did \(an older Kovo booted it/,
  )
  rmSync(added)
  assert.equal((await pc.restore()).kind, 'ready')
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
