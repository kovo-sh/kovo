/**
 * An app whose database is one SQL file of the repo (`supabase.schemaFiles` in `.kovo/lab.json`), not its migrations folder:
 * what the lab runs, what it reports, and what it refuses. No engine. The real Postgres is in `lab-supabase-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { diagnoseSupabaseStart, supabaseReports } from '../packages/cli/src/lab-supabase.mjs'
import { booted, MANIFEST } from './helpers/lab-supabase-booted.mjs'
import { block, lab, override } from './helpers/lab-supabase-repo.mjs'

const INSTALL = { platform: 'linux', env: {}, installSource: () => ({ kind: 'package' }) }
const FILES = {
  'supabase/baseline.sql': 'create table public.a (id int);',
  'supabase/seed.sql': '',
  // Two with one version, as a folder nobody runs any more may have.
  'supabase/migrations/001_a.sql': '',
  'supabase/migrations/001_b.sql': '',
  'supabase/migrations/002_c.sql': '',
  'supabase/migrations/003_d.sql': '',
  'supabase/migrations/004_e.sql': '',
}
/** What a one-shot's script gets, after `sh -c <script> sh`. */
const argsOf = service => service.entrypoint.slice(4)
/** Its bind mounts, as `source -> target`; every one must be read-only and never made up by the engine. */
const mounts = service =>
  (service.volumes ?? []).map(({ type, source, target, read_only, bind }) => {
    assert.deepEqual([type, read_only, bind], ['bind', true, { create_host_path: false }])
    return `${source} -> ${target}`
  })

test('a schema file is loaded instead of the migrations folder, and the seed runs after it', t => {
  const world = lab(t, block({ schemaFiles: ['baseline.sql'] }), FILES)
  const { doc, supabase } = override(world)
  assert.deepEqual([supabase.schemaFiles, supabase.migrations], [['supabase/baseline.sql'], []])
  const migrate = doc.services['supabase-migrate']
  assert.deepEqual(argsOf(migrate), ['/repo/supabase/baseline.sql'])
  assert.deepEqual(mounts(migrate), [
    '/repo/supabase -> /supabase',
    '/repo/supabase/baseline.sql -> /repo/supabase/baseline.sql',
  ])
  assert.deepEqual(argsOf(doc.services['supabase-seed']), ['seed.sql'])
  // The accounts are made in between, so a seed row may refer to one.
  assert.ok(doc.services['supabase-bootstrap'].depends_on['supabase-migrate'])
  assert.ok(doc.services['supabase-seed'].depends_on['supabase-bootstrap'])

  const [report] = supabaseReports(supabase)
  assert.deepEqual(
    report.settings.find(s => s.name === 'schemaFiles'),
    { name: 'schemaFiles', value: ['supabase/baseline.sql'], from: 'lab.json' },
  )
  const left = report.untested.find(u => u.includes('migrations folder'))
  assert.match(left, /5 files, the last 004_e\.sql.*supabase\.migrationsAfter/)
})

test('migrations newer than the schema file run after it, without the ones skipped', t => {
  const more = { schemaFiles: ['baseline.sql'], migrationsAfter: '002', skipMigrations: ['003'] }
  const { doc, supabase } = override(lab(t, block(more), FILES))
  assert.deepEqual(argsOf(doc.services['supabase-migrate']), [
    '/repo/supabase/baseline.sql',
    '004_e.sql',
  ])
  assert.ok(supabase.untested.includes('skipped migration 003_d.sql'))
  assert.ok(!supabase.untested.some(u => u.includes('migrations folder')))
  // An older one is in the file, by the user's own word.
  assert.deepEqual(
    supabase.settings.find(s => s.name === 'migrationsAfter'),
    { name: 'migrationsAfter', value: '002', from: 'lab.json' },
  )
  const [report] = supabaseReports(supabase)
  assert.match(
    report.note,
    /Left out 3 of 5 migrations, up to 002_c\.sql: supabase\.migrationsAfter says the schema files hold them\. /,
  )
  const all = lab(t, block({ schemaFiles: ['baseline.sql'], migrationsAfter: '000' }), FILES)
  assert.match(all.read().reason, /two migrations have the version 001/)
})

const after = (t, migrationsAfter, versions) =>
  lab(t, block({ schemaFiles: ['baseline.sql'], migrationsAfter }), {
    'supabase/baseline.sql': '',
    ...Object.fromEntries(versions.map(v => [`supabase/migrations/${v}_x.sql`, ''])),
  })

test('a migrationsAfter that no migration has is refused with the nearest versions, instead of leaving migrations out', t => {
  const days = ['20261101000000', '20261201000000', '20261215000000']
  for (const [value, versions, says] of [
    // Unpadded: as text, `2` comes after every one of them.
    ['2', ['001', '002', '003'], /\(nearest: 002\): it would leave out 3 of 3 migrations/],
    ['0002', ['001', '002', '003'], /\(nearest: 002\): it would leave out 0 of 3 migrations/],
    // A digit missing, a digit too many, and a day that has none.
    [
      '2026120100000',
      days,
      /\(nearest: 20261101000000, 20261201000000\): it would leave out 1 of 3/,
    ],
    [
      '202612010000000',
      days,
      /\(nearest: 20261215000000, 20261201000000\): it would leave out 2 of 3/,
    ],
    [
      '20261202000000',
      days,
      /\(nearest: 20261201000000, 20261215000000\): it would leave out 2 of 3/,
    ],
    ['20270101000000', days, /\(nearest: 20261215000000\): it would leave out 3 of 3/],
  ]) {
    const read = after(t, value, versions).read()
    assert.equal(read.kind, 'invalid', value)
    assert.match(
      read.reason,
      new RegExp(`\\.migrationsAfter is ${value}, and no migration has that version`),
    )
    assert.match(read.reason, says)
    assert.match(read.reason, /or "0" when they hold none of those there/)
  }
  const skip = lab(t, block({ skipMigrations: ['3'] }), { 'supabase/migrations/003_d.sql': '' })
  assert.match(
    skip.read().reason,
    /skipMigrations has 3, and no migration has that version \(nearest: 003\)/,
  )
})

test('the answer counts the migrations left out: all, some, or none when their files are gone', t => {
  const days = ['20261101000000', '20261201000000']
  for (const [value, ran, says] of [
    ['20261201000000', 0, /Left out 2 of 2 migrations, up to 20261201000000_x\.sql: /],
    ['20261101000000', 1, /Left out 1 of 2 migrations, up to 20261101000000_x\.sql: /],
    // The file's last version, whose migration the app has deleted with all older ones; and the same without knowing it.
    [
      '20261031000000',
      2,
      /No migration was left out: none of the 2 in the folder is as old as .* \(20261031000000\)/,
    ],
    ['0', 2, /No migration was left out: none of the 2 in the folder is as old as .* \(0\)/],
  ]) {
    const supabase = after(t, value, days).read()
    assert.equal(supabase.kind, 'on', supabase.reason)
    assert.equal(supabase.migrations.length, ran, value)
    assert.match(supabaseReports(supabase)[0].note, says)
  }
})

test('several files run in the order given, also from other folders and without a supabase folder', t => {
  const files = { 'db/1 types.sql': '', 'db/tables.sql': '', '.kovo/seed.sql': '' }
  const more = {
    schemaFiles: ['../db/tables.sql', '../db/1 types.sql'],
    seed: ['../.kovo/seed.sql'],
  }
  const { doc } = override(lab(t, block(more), files))
  const migrate = doc.services['supabase-migrate']
  assert.deepEqual(argsOf(migrate), ['/repo/db/tables.sql', '/repo/db/1 types.sql'])
  assert.deepEqual(mounts(migrate), [
    '/repo/db/tables.sql -> /repo/db/tables.sql',
    '/repo/db/1 types.sql -> /repo/db/1 types.sql',
  ])
  const seed = doc.services['supabase-seed']
  assert.deepEqual(mounts(seed), ['/repo/.kovo/seed.sql -> /.kovo/seed.sql'])
  // The seed script opens `/supabase/../.kovo/seed.sql`, so that folder must be there.
  assert.ok(seed.tmpfs.includes('/supabase'))
})

test('a link to a file in the repo is followed; one that leads out, and a file outside, are refused', t => {
  const away = mkdtempSync(join(tmpdir(), 'kovo-supabase-away-'))
  t.after(() => rmSync(away, { recursive: true, force: true }))
  writeFileSync(join(away, 'outside.sql'), '')
  const world = lab(t, block({ schemaFiles: ['linked.sql'] }), { ...FILES, 'db/all.sql': '' })
  const link = join(world.repo, 'supabase', 'linked.sql')
  symlinkSync(join('..', 'db', 'all.sql'), link)
  assert.deepEqual(argsOf(override(world).doc.services['supabase-migrate']), ['/repo/db/all.sql'])
  rmSync(link)
  symlinkSync(join(away, 'outside.sql'), link)
  assert.match(world.read().reason, /schemaFiles names linked\.sql.* leads out of the repo/)

  mkdirSync(join(world.repo, '..', 'none'), { recursive: true })
  t.after(() => rmSync(join(world.repo, '..', 'none'), { recursive: true, force: true }))
  for (const [file, why] of [
    ['../../outside.sql', /leads out of the repo/],
    ['../../../etc/hosts.sql', /leads out of the repo/],
    ['none.sql', /Kovo looked for supabase\/none\.sql/],
    ['supabase/baseline.sql', /Kovo looked for supabase\/supabase\/baseline\.sql/],
    ['migrations', /is not a \.sql file/],
    ['*.sql', /Kovo looked for supabase\/\*\.sql/],
  ]) {
    const read = lab(t, block({ schemaFiles: [file] }), FILES).read()
    assert.equal(read.kind, 'invalid', file)
    assert.match(read.reason, why, file)
  }
})

test('refuses settings that say nothing', t => {
  for (const [more, why] of [
    [{ schemaFiles: [] }, /\.schemaFiles must list/],
    [{ schemaFiles: 'baseline.sql' }, /\.schemaFiles must list/],
    [{ migrationsAfter: '002' }, /\.migrationsAfter needs `supabase\.schemaFiles`/],
    [{ schemaFiles: ['baseline.sql'], migrationsAfter: 2 }, /\.migrationsAfter must be/],
    [{ schemaFiles: ['baseline.sql'], migrationsAfter: '002_c.sql' }, /\.migrationsAfter must be/],
  ]) {
    const read = lab(t, block(more), FILES).read()
    assert.equal(read.kind, 'invalid', JSON.stringify(more))
    assert.match(read.reason, why)
  }
})

test('a refused seed says which file Kovo looked for, and where a file that makes the tables goes', t => {
  // The setup that found this: `dir` named an empty folder, so the app's own `supabase` folder was not "the supabase folder".
  const world = lab(t, block({ dir: '.kovo/empty', seed: ['../../supabase/baseline.sql'] }), {
    ...FILES,
    '.kovo/empty/.keep': '',
  })
  const { reason } = world.read()
  assert.match(reason, /Kovo looked for supabase\/baseline\.sql/)
  assert.match(reason, /`supabase\.dir` makes \.kovo\/empty the supabase folder/)
  assert.match(reason, /`supabase\.schemaFiles`/)
})

test('a statement that fails is reported with its file and line', async () => {
  const failed = [{ service: 'supabase-migrate', state: 'exited', health: '', exitCode: 1 }]
  const diagnose = lines =>
    diagnoseSupabaseStart(
      INSTALL,
      failed,
      async () => lines,
      () => ({ skipped: [], realtime: [] }),
    )
  const diagnosis = await diagnose([
    'psql:/repo/supabase/baseline.sql:4211: ERROR:  42P01: relation "public.plans" does not exist',
    'LOCATION:  RangeVarGetRelidExtended, namespace.c:433',
    'kovo error: schema file supabase/baseline.sql failed',
  ])
  assert.deepEqual([diagnosis.kind, diagnosis.fixBy], ['failed', 'compose_file'])
  assert.match(
    diagnosis.hint,
    /schema file supabase\/baseline\.sql failed at line 4211: relation "public\.plans" does not exist/,
  )
  assert.match(diagnosis.hint, /Do not edit the app's SQL/)
  assert.doesNotMatch(diagnosis.hint, /skipMigrations/)

  const later = await diagnose([
    'psql:/supabase/migrations/004_e.sql:1: ERROR:  42P07: relation "a" already exists',
    'kovo error: migration 004_e.sql failed after the schema files',
  ])
  assert.match(later.hint, /`supabase\.migrationsAfter` must be the last version they hold/)

  const other = await diagnose([
    'kovo error: this database was made with other `supabase.schemaFiles`',
  ])
  assert.equal(other.fixBy, 'kovo')
  assert.deepEqual(
    other.fixes.map(f => f.command),
    ['kovo lab down --json'],
  )
})

test('a lab made from a schema file restarts as it was booted', async t => {
  const manifest = { supabase: { ...MANIFEST.supabase, schemaFiles: ['baseline.sql'] } }
  const { ready, restore, state, repo } = await booted(t, manifest, undefined, undefined, FILES)
  const again = await restore()
  assert.equal(again.kind, 'ready', JSON.stringify(again))
  assert.deepEqual(again.vendors, ready.vendors)
  assert.deepEqual(state.verbs, ['up'])
  rmSync(join(repo, 'supabase', 'baseline.sql'))
  const gone = await restore()
  assert.deepEqual([gone.kind, gone.stage], ['failed', 'validate'])
  assert.match(gone.hint, /schemaFiles names baseline\.sql/)
  assert.deepEqual(state.verbs, [])
})

test('an app without the setting runs its migrations folder as before', t => {
  const { 'supabase/migrations/001_b.sql': _, ...files } = FILES
  const { doc, supabase } = override(lab(t, block(), files))
  const migrate = doc.services['supabase-migrate']
  assert.deepEqual(argsOf(migrate), ['001_a.sql', '002_c.sql', '003_d.sql', '004_e.sql'])
  assert.deepEqual(mounts(migrate), ['/repo/supabase -> /supabase'])
  assert.deepEqual(migrate.tmpfs, ['/tmp'])
  assert.ok(!supabase.settings.some(s => /schemaFiles|migrationsAfter/.test(s.name)))
  assert.ok(!supabase.untested.some(u => u.includes('migrations folder')))
})
