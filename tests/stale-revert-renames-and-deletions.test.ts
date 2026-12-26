/**
 * scripts/lib/stale-revert-guard.mts — renames are not reverts. A branch that renames a recently added file (git `-M`
 * rename detection vs the merge-base) restores nothing; a bare deletion of it, or a restore of older content, still
 * flags, and each finding says which (`kind`). Histories are fast-import streams (tests/helpers/git-fixture-template.ts).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { findStaleReverts } from '../scripts/lib/stale-revert-guard.mts'
import {
  FIXTURE_GIT_DATE,
  FIXTURE_GIT_IDENTITY,
  fastImportRepo,
} from './helpers/git-fixture-template.ts'

const BODY = Array.from({ length: 30 }, (_, i) => `export const v${i} = ${i}\n`).join('')
type Files = Readonly<Record<string, string | null>>

/** Stream builder: `root`, then first-parent `land`ings on main (a --no-ff merge of a side commit), then `branch`es. */
function history() {
  const parts: string[] = []
  let mark = 0
  const data = (body: string) => `data ${Buffer.byteLength(body)}\n${body}\n`
  const { name, email } = FIXTURE_GIT_IDENTITY
  const when = `${Date.parse(FIXTURE_GIT_DATE) / 1000} +0000`
  const commit = (ref: string, msg: string, files: Files, from?: number, merge?: number) => {
    mark += 1
    parts.push(
      `commit refs/heads/${ref}\nmark :${mark}\ncommitter ${name} <${email}> ${when}\n${data(msg)}`,
      from === undefined ? '' : `from :${from}\n`,
      merge === undefined ? '' : `merge :${merge}\n`,
      ...Object.entries(files).map(([p, body]) =>
        body === null
          ? `D ${JSON.stringify(p)}\n`
          : `M 100644 inline ${JSON.stringify(p)}\n${data(body)}`,
      ),
      '\n',
    )
    return mark
  }
  let main = commit('main', 'root', { 'src/x.ts': 'v1\n' })
  return {
    land(stream: string, files: Files) {
      const side = commit(`agents/${stream}`, `work on ${stream}`, files, main)
      main = commit('main', `Merge agents/${stream} (merge batch)`, files, main, side)
    },
    branch(stream: string, files: Files) {
      return commit(stream, `fix ${stream}`, files, main)
    },
    /** Land an existing branch commit; `files` are its changes. */
    landTip(tip: number, files: Files) {
      main = commit('main', 'Merge a finished branch (merge batch)', files, main, tip)
    },
    /** A commit on top of `tip` that merges main in; `files` is what differs from `tip`. */
    stack(stream: string, tip: number, files: Files) {
      return commit(stream, `Merge main into ${stream}`, files, tip, main)
    },
    check(t: TestContext, tipMark: number) {
      const root = mkdtempSync(join(tmpdir(), 'kovo-srg-rename-'))
      t.after(() => rmSync(root, { recursive: true, force: true }))
      const { repo, marks } = fastImportRepo(`${parts.join('')}done\n`, join(root, 'repo'))
      const v = findStaleReverts({ repo, target: 'main', tip: marks.get(tipMark)! })
      assert.equal(v.kind, 'conclusive')
      return v.kind === 'conclusive' ? v.value.map(r => `${r.kind} ${r.path}`) : []
    },
  }
}

test('renaming a recently added file is not a STALE_REVERT', t => {
  const h = history()
  h.land('add-parity', { 'src/parity.settle.ts': BODY })
  const tip = h.branch('rename', { 'src/parity.settle.ts': null, 'src/parity.variant.ts': BODY })
  assert.deepEqual(h.check(t, tip), [])
})

test('a rename with light edits (above git default similarity) is still a rename', t => {
  const h = history()
  h.land('add-parity', { 'src/parity.settle.ts': BODY })
  const edited = `${BODY}export const extra = 1\n`
  const tip = h.branch('rename-edit', {
    'src/parity.settle.ts': null,
    'src/parity.variant.ts': edited,
  })
  assert.deepEqual(h.check(t, tip), [])
})

test('a bare deletion of a recently added file still flags as a deletion', t => {
  const h = history()
  h.land('add-test', { 'tests/new.test.ts': BODY })
  const tip = h.branch('drop', { 'tests/new.test.ts': null })
  assert.deepEqual(h.check(t, tip), ['deletion tests/new.test.ts'])
})

test('restoring older content still flags as a restore', t => {
  const h = history()
  h.land('v2', { 'src/x.ts': 'v2\n' })
  const tip = h.branch('stale', { 'src/x.ts': 'v1\n' })
  assert.deepEqual(h.check(t, tip), ['restore src/x.ts'])
})

test('a rename beside a restore of superseded content still flags the restore', t => {
  const h = history()
  h.land('add-a', { 'src/a.ts': BODY })
  h.land('v2', { 'src/x.ts': 'v2\n' })
  const tip = h.branch('mixed', { 'src/a.ts': null, 'src/b.ts': BODY, 'src/x.ts': 'v1\n' })
  assert.deepEqual(h.check(t, tip), ['restore src/x.ts'])
})

test('a branch stacked on a landed one, with main merged in, owns none of main content', t => {
  // 2026-12-26: two merge bases (the landed branch, the merged main); against the first, `src/x.ts` read as its change.
  const stacked = (own: Files) => {
    const h = history()
    const lower = h.branch('lower', { 'src/lower.ts': 'lower\n' })
    h.land('v2', { 'src/x.ts': 'v2\n' })
    const tip = h.stack('upper', lower, { 'src/x.ts': 'v2\n', 'src/upper.ts': 'upper\n', ...own })
    h.landTip(lower, { 'src/lower.ts': 'lower\n' })
    h.land('v3', { 'src/x.ts': 'v3\n' })
    return h.check(t, tip)
  }
  assert.deepEqual(stacked({}), [])
  assert.deepEqual(
    stacked({ 'src/x.ts': 'v1\n' }),
    ['restore src/x.ts'],
    'its own restore still flags',
  )
})

test('a stale deletion that conflicts with a later edit on main still flags with two merge bases', t => {
  const h = history()
  const lower = h.branch('lower', { 'src/lower.ts': 'lower\n' })
  h.land('add-new', { 'src/new.ts': BODY })
  const tip = h.stack('upper', lower, { 'src/upper.ts': 'upper\n' })
  h.landTip(lower, { 'src/lower.ts': 'lower\n' })
  h.land('edit-new', { 'src/new.ts': `${BODY}export const more = 1\n` })
  // Modify/delete: merge-tree leaves main's version in the merged tree and only lists the path as conflicted.
  assert.deepEqual(h.check(t, tip), ['deletion src/new.ts'])
})
