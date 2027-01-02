/**
 * Two branches that edit oracle specs merge without a conflict, into exactly the text the merged specs compile to. Real
 * process: each branch runs `oracle-spec-snapshots.mts --write` from its own temp root over the real registry (a load
 * hook edits the route rows), then `git merge-file` merges what they wrote.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCRIPT = 'scripts/lib/oracle-spec-snapshots.mts'
const SNAPSHOTS = 'tests/fixtures/oracle-specs'

/** One edit of a route row: `text` is appended to its `summary` or its `note`. */
type Edit = readonly [route: string, field: 'summary' | 'note', text: string]

/** A `--import` module under which every edited route row carries its added text. */
const editHook = (edits: readonly Edit[]): string => `
import { registerHooks } from 'node:module'
registerHooks({ load(url, context, nextLoad) {
  const loaded = nextLoad(url, context)
  const mine = ${JSON.stringify(edits)}.filter(([route]) => url.endsWith('/' + route + '.route.ts'))
  if (mine.length === 0) return loaded
  const source = String(loaded.source)
  const at = source.search(/export const spec\\b/)
  if (at < 0) throw new Error('the route row declaration moved: ' + url)
  const added = mine.map(([, field, text]) =>
    field + ': UNEDITED.' + field + ' + ' + JSON.stringify(text)).join(', ')
  return { ...loaded, source: source.slice(0, at) + source.slice(at).replace('export const spec', 'const UNEDITED') +
    '\\nexport const spec = { ...UNEDITED, ' + added + ' }\\n' }
} })`

test('edits of different specs, and of different lines of one spec, merge into the merged specs', async t => {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-oracle-specs-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const branch = async (name: string, edits: readonly Edit[]): Promise<string> => {
    const root = join(scratch, name)
    mkdirSync(join(root, 'scripts/lib'), { recursive: true })
    mkdirSync(join(root, SNAPSHOTS), { recursive: true })
    symlinkSync(join(REPO_ROOT, 'src'), join(root, 'src'))
    copyFileSync(join(REPO_ROOT, SCRIPT), join(root, SCRIPT))
    for (const file of readdirSync(join(REPO_ROOT, SNAPSHOTS)))
      copyFileSync(join(REPO_ROOT, SNAPSHOTS, file), join(root, SNAPSHOTS, file))
    writeFileSync(join(root, SNAPSHOTS, 'route.retired.txt'), '{}\n')
    writeFileSync(join(root, 'hook.mjs'), editHook(edits))
    const run = (...args: string[]) =>
      spawnAsync(
        t,
        process.execPath,
        ['--import', join(root, 'hook.mjs'), join(root, SCRIPT), ...args],
        { cwd: root, signal: t.signal },
      )
    const stale = await run()
    assert.equal(stale.status, 1, 'an edited spec without its committed text fails')
    for (const [route] of edits)
      assert.ok(stale.stderr.includes(`route.${route}.txt differs`), stale.stderr)
    assert.match(stale.stderr, /route\.retired\.txt has no oracle spec/)
    const wrote = await run('--write')
    assert.equal(wrote.status, 0, wrote.stderr)
    const fresh = await run()
    assert.equal(fresh.status, 0, fresh.stderr)
    return join(root, SNAPSHOTS)
  }
  const ourEdits: readonly Edit[] = [
    ['csrf_bypass', 'note', ' Edited by ours.'],
    ['header_contract', 'summary', ' Edited by ours.'],
  ]
  const theirEdits: readonly Edit[] = [
    ['browser_csrf', 'note', ' Edited by theirs.'],
    ['header_contract', 'note', ' Edited by theirs.'],
  ]
  const [ours, theirs, both] = await Promise.all([
    branch('ours', ourEdits),
    branch('theirs', theirEdits),
    branch('both', [...ourEdits, ...theirEdits]),
  ])
  const base = join(REPO_ROOT, SNAPSHOTS)
  const files = readdirSync(base)
  assert.deepEqual(readdirSync(both), files)
  const editedBothSides: string[] = []
  for (const file of files) {
    const text = (dir: string): string => readFileSync(join(dir, file), 'utf8')
    const [b, o, th] = [text(base), text(ours), text(theirs)]
    if (o === b || th === b) {
      assert.equal(o === b ? th : o, text(both), file)
      continue
    }
    editedBothSides.push(file)
    const merged = spawnSync(
      'git',
      ['merge-file', '-p', join(ours, file), join(base, file), join(theirs, file)],
      { encoding: 'utf8' },
    )
    assert.equal(merged.status, 0, `${file} conflicts:\n${merged.stdout}`)
    assert.equal(merged.stdout, text(both), file)
  }
  assert.deepEqual(editedBothSides, ['route.header_contract.txt'])
})
