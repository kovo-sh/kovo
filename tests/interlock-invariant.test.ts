/**
 * `scripts/static-invariants/interlock.mts` reports exactly the `// refused` lines of its violating fixture, so no part of it
 * hides behind another, and catches each fault when it is planted in a copy of the real files of this checkout.
 */
import assert from 'node:assert/strict'
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/interlock.mts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const scratch = mkdtempSync(join(tmpdir(), 'kovo-interlock-rule-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const checked = (root: string): readonly string[] => invariant.check(createRepoContext(root))
function tree(files: FixtureFiles): string {
  const root = mkdtempSync(join(scratch, 'tree-'))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const places = (messages: readonly string[]): string[] =>
  messages.map(m => m.split(':').slice(0, 2).join(':')).sort()

test('exactly the marked lines of the violating fixture are refused', () => {
  const files = invariant.fixtures.violating
  const marked = Object.entries(files).flatMap(([rel, text]) =>
    text.split('\n').flatMap((line, i) => (line.includes('// refused') ? [`${rel}:${i + 1}`] : [])),
  )
  assert.equal(marked.length, 17)
  assert.deepEqual(places(checked(tree(files))), marked.sort())
})

test('the nearest correct code and this checkout hold', () => {
  assert.deepEqual(checked(tree(invariant.fixtures.clean)), [])
  assert.deepEqual(checked(REPO), [])
})

test('a renamed library function or a store that no longer opens its database is reported', () => {
  const { clean } = invariant.fixtures
  const renamed = { ...clean, 'src/server/interlock/memory.ts': 'export function hold() {}\n' }
  assert.match(checked(tree(renamed)).join('\n'), /memory\.ts: no longer declares keep/)
  const moved = { ...clean, 'src/server/store.ts': 'export class Store {}\n' }
  assert.match(checked(tree(moved)).join('\n'), /store\.ts: Store no longer opens the store/)
})

/** One fault of each part: the file of this checkout, the code it replaces there, the fault, and what the rule says. */
const PLANTED: readonly (readonly [string, string, string, RegExp])[] = [
  [
    'src/server/storage/repos/frontier-store.ts',
    'this.db = opts.db\n',
    "this.db = typeof opts.db === 'string' ? new DatabaseSync(opts.db) : opts.db\n",
    /opens a database for writing that may be Kovo's own/,
  ],
  [
    'src/server/session-query/run-db.ts',
    'openReadOnlySqlite(runDbPath(dataDir))',
    'new DatabaseSync(runDbPath(dataDir))',
    /opens a database for writing that may be Kovo's own/,
  ],
  [
    'src/server/storage/run-machine.ts',
    'Pause: s => Run.Paused(s)',
    'Pause: s => (Date.now() > 0 ? Run.Paused(s) : ignore)',
    /reads Date\.now in the file of a machine/,
  ],
  [
    'src/server/runtime/lab/lab-machine.ts',
    'const textOf = ',
    'let boots = 0\nconst textOf = ',
    /keeps the variable `boots` beside its machine/,
  ],
  [
    'src/server/storage/repos/findings-remediation.ts',
    'unwrapOrThrow(this.patches.send(id, event), no => new Error(no))',
    'this.patches.send(id, event)',
    /drops the answer of `this\.patches\.send`/,
  ],
  [
    'src/server/storage/repos/verification-leads.ts',
    'unwrapOrThrow(this.reviews.send(leadId, OnReview.Decide({ decision })), no => new Error(no))',
    'void this.reviews.send(leadId, OnReview.Decide({ decision }))',
    /drops the answer of `this\.reviews\.send`/,
  ],
  [
    'src/server/storage/repos/runs-steps-audit.ts',
    'return this.run(runId)',
    "void ({ kind: 'Paused' } as unknown as RunState); return this.run(runId)",
    /makes a `RunState` with a cast/,
  ],
]

test('each fault planted in a copy of the real files is caught, and nothing else', t => {
  const root = mkdtempSync(join(scratch, 'copy-'))
  cpSync(join(REPO, 'src'), join(root, 'src'), { recursive: true })
  for (const [rel, old, fault, message] of PLANTED) {
    const text = readFileSync(join(REPO, rel), 'utf8')
    assert.equal(text.split(old).length, 2, `${rel} holds the code once: ${old}`)
    writeFileSync(
      join(root, rel),
      text.replace(old, () => fault),
    )
    const said = checked(root)
    writeFileSync(join(root, rel), text)
    assert.equal(said.length, 1, said.join('\n'))
    assert.ok(said[0]!.startsWith(`${rel}:`), said[0])
    assert.match(said[0]!, message)
    t.diagnostic(said[0]!)
  }
})
