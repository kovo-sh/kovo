// A lab-only Supabase seed may live in the repo's `.kovo/` folder, next to the lab file, instead of the app's own
// `supabase/` folder. It reaches the seed service as a read-only file; nothing else of `.kovo/` (its `.env`) does.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { test } from 'node:test'
import { block, lab, override } from './helpers/lab-supabase-repo.mjs'

const MIGRATION = { 'supabase/migrations/001_a.sql': 'select 1;' }
const REFUSED = /not a \.sql file in the supabase folder or the repo's \.kovo folder/

/** The bind mounts of a service, as `source -> target`; every one must be read-only and never made up by the engine. */
const mounts = service =>
  service.volumes.map(({ type, source, target, read_only, bind }) => {
    assert.deepEqual([type, read_only, bind], ['bind', true, { create_host_path: false }])
    return `${source} -> ${target}`
  })
/** The files the seed script opens: its arguments, each read as `/supabase/<argument>`. */
const opened = (service, count) =>
  service.entrypoint.slice(-count).map(file => posix.normalize(`/supabase/${file}`))

test('a seed in .kovo is accepted and mounted by itself where the seed script opens it', t => {
  const seed = ['seed.sql', '../.kovo/seed.sql']
  const files = { ...MIGRATION, 'supabase/seed.sql': '', '.kovo/seed.sql': '' }
  const { doc, supabase } = override(lab(t, block({ seed }), files))
  assert.deepEqual(supabase.seeds, seed)
  const service = doc.services['supabase-seed']
  assert.deepEqual(opened(service, 2), ['/supabase/seed.sql', '/.kovo/seed.sql'])
  assert.deepEqual(mounts(service), [
    '/repo/supabase -> /supabase',
    '/repo/.kovo/seed.sql -> /.kovo/seed.sql',
  ])
  assert.deepEqual(mounts(doc.services['supabase-migrate']), ['/repo/supabase -> /supabase'])
})

test('a nested supabase folder reaches the .kovo folder of the repo, not one of its own', t => {
  const files = { 'apps/web/supabase/migrations/001_a.sql': '', '.kovo/sql/seed.sql': '' }
  const at = seed => lab(t, block({ dir: 'apps/web/supabase', seed: [seed] }), files)
  const { doc } = override(at('../../../.kovo/sql/seed.sql'))
  const service = doc.services['supabase-seed']
  assert.deepEqual(opened(service, 1), ['/.kovo/sql/seed.sql'])
  assert.deepEqual(mounts(service), [
    '/repo/apps/web/supabase -> /supabase',
    '/repo/.kovo/sql/seed.sql -> /.kovo/sql/seed.sql',
  ])
  const wrong = at('../.kovo/sql/seed.sql').read()
  assert.match(wrong.reason, REFUSED)
  assert.ok(wrong.reason.includes('a lab-only seed is ../../../.kovo/seed.sql'), wrong.reason)
})

test('a seed in the supabase folder is still accepted, with no other mount', t => {
  const files = { ...MIGRATION, 'supabase/seeds/a.sql': '' }
  const { doc, supabase } = override(lab(t, block({ seed: ['./seeds/a.sql'] }), files))
  assert.deepEqual(supabase.seeds, ['seeds/a.sql'])
  const service = doc.services['supabase-seed']
  assert.deepEqual(opened(service, 1), ['/supabase/seeds/a.sql'])
  assert.deepEqual(mounts(service), ['/repo/supabase -> /supabase'])
})

test('refuses a file outside both folders, a pattern, another kind of file and a missing one', t => {
  const files = { ...MIGRATION, 'outside.sql': '', '.kovo/seed.sql': '', '.kovo/seed.sh': '' }
  for (const seed of [
    '../outside.sql',
    '../.kovo/../outside.sql',
    '../.kovo/*.sql',
    '*.sql',
    '../.kovo/seed.sh',
    '../.kovo/none.sql',
    "../.kovo/a'b.sql",
  ]) {
    const read = lab(t, block({ seed: [seed] }), {
      ...files,
      ...(seed.includes("'") ? { ".kovo/a'b.sql": '' } : {}),
    }).read()
    assert.equal(read.kind, 'invalid', seed)
    assert.match(read.reason, REFUSED, seed)
  }
})

test('refuses a symlink that leaves its folder, and a .kovo folder that leaves the repo', t => {
  const files = { ...MIGRATION, 'outside.sql': '' }
  const world = lab(t, block({ seed: ['../.kovo/seed.sql'] }), files)
  symlinkSync(join(world.repo, 'outside.sql'), join(world.repo, '.kovo', 'seed.sql'))
  assert.match(world.read().reason, REFUSED)

  const own = lab(t, block({ seed: ['linked.sql'] }), files)
  symlinkSync(join(own.repo, 'outside.sql'), join(own.repo, 'supabase', 'linked.sql'))
  assert.match(own.read().reason, REFUSED)

  const away = mkdtempSync(join(tmpdir(), 'kovo-supabase-away-'))
  t.after(() => rmSync(away, { recursive: true, force: true }))
  const linked = lab(t, block({ seed: ['../.kovo/seed.sql'] }), files)
  mkdirSync(join(away, 'lab'))
  writeFileSync(
    join(away, 'lab', 'lab.json'),
    JSON.stringify(block({ seed: ['../.kovo/seed.sql'] })),
  )
  writeFileSync(join(away, 'lab', 'seed.sql'), '')
  rmSync(join(linked.repo, '.kovo'), { recursive: true })
  symlinkSync(join(away, 'lab'), join(linked.repo, '.kovo'))
  assert.match(linked.read().reason, REFUSED)
})
