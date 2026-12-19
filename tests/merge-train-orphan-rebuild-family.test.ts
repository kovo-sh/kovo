/**
 * Orphan-repair rebuild detection stays inside one stream family (scripts/lib/merge-train-orphan-rebuild.mts
 * `liveRebuildOf`): a rebuild of `<base>-rN` is `<base>-rM` / `<base>-nrM` with the same base and M > N; an
 * unrelated stream's later round (`y-r3`, `x-extra-r3`) never suppresses the repair.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const rb = await import(
  pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-orphan-rebuild.mts')).href
)

const noLive = { owners: [], unreadable: [] }
const queued = (stream: string) => ({
  branch: `agents/${stream}`,
  sha: 'a'.repeat(40),
  stream,
  state: 'queued',
})
const rebuildOf = (of: string, candidate: string): string | null =>
  rb.liveRebuildOf({ stream: of }, { live: noLive, entries: [queued(candidate)] })

test('x-r3 (and x-nr3) rebuild x-r2; unsuffixed x is generation 0', () => {
  assert.equal(rebuildOf('x-r2', 'x-r3'), 'x-r3')
  assert.equal(rebuildOf('x-r2', 'x-nr3'), 'x-nr3')
  assert.equal(rebuildOf('x', 'x-r1'), 'x-r1')
})

test('another stream family or an older/equal generation is never a rebuild', () => {
  assert.equal(rebuildOf('x-r2', 'y-r3'), null)
  assert.equal(rebuildOf('x-r2', 'x-extra-r3'), null)
  assert.equal(rebuildOf('x-extra-r2', 'x-r3'), null)
  assert.equal(rebuildOf('x-r3', 'x-r2'), null)
  assert.equal(rebuildOf('x-r2', 'x-r2'), null)
})

test('a live dispatcher declaring a same-family later round counts; an unrelated one does not', () => {
  const live = (streams: string[]) => ({ owners: [{ streams }], unreadable: [] })
  assert.equal(
    rb.liveRebuildOf({ stream: 'x-r2' }, { live: live(['y-r9', 'x-r4']), entries: [] }),
    'x-r4',
  )
  assert.equal(
    rb.liveRebuildOf({ stream: 'x-r2' }, { live: live(['x-extra-r9']), entries: [] }),
    null,
  )
})
