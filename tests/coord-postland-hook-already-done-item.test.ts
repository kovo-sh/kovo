/**
 * Real-process guard: the drainer's reconcile marks a landed claim done at its branch tip, while the main-landing bus
 * names the merge commit. `coord-postland-hook.mts --once` must settle such an item (reporting the sha it is done at)
 * and keep going, not hold its cursor forever. An id the backlog does not know still holds the cursor.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'coord-postland-hook.mts')
const AT = '2026-12-20T00:00:00.000Z'
const TIP = 'c'.repeat(40)
const MERGE_A = 'a'.repeat(40)
const MERGE_B = 'b'.repeat(40)

const landing = (stream: string, sha: string) =>
  JSON.stringify({
    schemaVersion: 1,
    sha,
    branch: `agents/${stream}`,
    stream,
    priority: 'normal',
    changedFiles: ['scripts/x.mts'],
    touchesKernel: false,
    mergedAt: AT,
  })

type Row = { id: string; status: 'open' | 'claimed' | 'done'; landedSha?: string }

const item = (id: string, state: Omit<Row, 'id'>): Row => ({
  id,
  ...state,
  ...{
    source: 'test',
    track: 'infra',
    priority: 'p2',
    urgency: 'pull',
    files: ['scripts/x.mts'],
    summary: `item ${id}`,
    createdAt: AT,
    updatedAt: AT,
  },
})

function fixture(t: TestContext, items: readonly Row[]) {
  const dir = mkdtempSync(join(tmpdir(), 'postland-done-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const backlog = join(dir, 'backlog.jsonl')
  const cursorFile = join(dir, 'cache', 'postland-cursor.json')
  writeFileSync(backlog, items.map(i => `${JSON.stringify(i)}\n`).join(''))
  writeFileSync(
    join(dir, 'main-landings.jsonl'),
    `${landing('s-a', MERGE_A)}\n${landing('s-b', MERGE_B)}\n`,
  )
  const hook = (...args: string[]) =>
    spawnSync(
      process.execPath,
      [
        SCRIPT,
        ...args,
        '--json',
        '--events',
        join(dir, 'main-landings.jsonl'),
        '--cache-dir',
        join(dir, 'cache'),
        '--backlog-file',
        backlog,
      ],
      { encoding: 'utf8' },
    )
  return {
    hook,
    register: (stream: string, backlogIds: readonly string[]) => {
      const r = hook('--register', JSON.stringify({ stream, backlogIds }))
      assert.equal(r.status, 0, r.stderr)
    },
    cursor: (): string | null =>
      existsSync(cursorFile)
        ? (JSON.parse(readFileSync(cursorFile, 'utf8')) as { sha: string }).sha
        : null,
    shas: () =>
      Object.fromEntries(
        readFileSync(backlog, 'utf8')
          .trim()
          .split('\n')
          .map(line => JSON.parse(line) as Row)
          .map(i => [i.id, i.landedSha]),
      ),
  }
}

test('--once settles an item already done at another sha and processes later landings', t => {
  const f = fixture(t, [
    item('s-a', { status: 'done', landedSha: TIP }),
    item('s-a-extra', { status: 'open' }),
    item('s-b', { status: 'claimed' }),
  ])
  f.register('s-a', ['s-a', 's-a-extra'])
  f.register('s-b', ['s-b'])
  const r = f.hook('--once')
  assert.equal(r.status, 0, r.stderr)
  const { landed } = JSON.parse(r.stdout) as {
    landed: { stream: string; actions: { backlog: unknown } }[]
  }
  assert.deepEqual(
    landed.map(l => [l.stream, l.actions.backlog]),
    [
      ['s-a', { kind: 'done', ids: ['s-a-extra'], doneElsewhere: [{ id: 's-a', landedSha: TIP }] }],
      ['s-b', { kind: 'done', ids: ['s-b'], doneElsewhere: [] }],
    ],
  )
  assert.equal(f.cursor(), MERGE_B)
  // The first recorded landing sha stands; its still-open sibling is marked at this landing.
  assert.deepEqual(f.shas(), { 's-a': TIP, 's-a-extra': MERGE_A, 's-b': MERGE_B })
})

test('--once still holds the cursor on a backlog id the store does not know', t => {
  const f = fixture(t, [item('s-b', { status: 'claimed' })])
  f.register('s-a', ['s-a'])
  f.register('s-b', ['s-b'])
  const r = f.hook('--once')
  assert.equal(r.status, 1)
  assert.match(r.stderr, /cursor held: s-a@a+: backlog: unknown backlog id\(s\): s-a/)
  assert.equal(f.cursor(), null)
  assert.deepEqual(f.shas(), { 's-b': undefined })
})
