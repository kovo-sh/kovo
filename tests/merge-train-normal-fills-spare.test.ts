/**
 * E2L-NORMAL-STARVE a: while a ticket enqueued `critical` is ready, the P0 batch's spare slots (after the criticals,
 * the rider, drum feeders and highs) fill with the oldest lane-compatible `normal`, then `low` tickets
 * (merge-train-priority.mts selectPriorityBatch `spareFill`), so a steady critical stream never parks the normal lane
 * for hours. Criticals still lead and keep every slot; the claim line counts the filled normals (`normal_fill=<n>`).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { formatClaimLine, selectPriorityBatch } from '../scripts/lib/merge-train-priority.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const QUEUE = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'lib',
  'merge-train-queue.mjs',
)
// The untyped queue module (its .d.mts declares the public surface only).
const q = {
  ...(await import(pathToFileURL(QUEUE).href)),
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
}
const MIN = 60_000
const NOW = Date.parse('2026-12-18T17:00:00Z')
const at = (minAgo: number) => new Date(NOW - minAgo * MIN).toISOString()
const NO_BOOST = { boostMs: 0, nowMs: NOW }
const sha = (i: number) => i.toString(16).padStart(40, 'a')

type T = {
  branch: string
  sha: string
  priority: string
  enqueuedAt: string
  nonKernel: boolean
  gateLane?: string
  needsDocker?: boolean
}
const ticket = (
  branch: string,
  i: number,
  priority: string,
  minAgo: number,
  nonKernel = true,
): T => ({
  branch,
  sha: sha(i),
  priority,
  enqueuedAt: at(minAgo),
  nonKernel,
})
const names = (xs: readonly T[]) => xs.map(e => e.branch)

test('a P0 batch fills its spare slots with the oldest normal tickets after the high', () => {
  const ready = [
    ticket('n1', 1, 'normal', 360),
    ticket('h1', 2, 'high', 300),
    ticket('n2', 3, 'normal', 240),
    ticket('n3', 4, 'normal', 150),
    ticket('c1', 5, 'critical', 10),
  ]
  const sel = selectPriorityBatch(ready, 'critical', 6, NO_BOOST, null)
  assert.equal(sel.lane, 'critical')
  // c1 leads; n1 is the rider (oldest normal/high), then h1, then the remaining normals oldest first.
  assert.deepEqual(names(sel.picked), ['c1', 'n1', 'h1', 'n2', 'n3'])
  assert.deepEqual(names(sel.piggybacked), ['n1', 'h1', 'n2', 'n3'])
  assert.match(
    formatClaimLine(sel.picked, sel, 0),
    / lane=critical n=5 \(\+1 high \+3 normal\) rider=n1 normal_fill=2$/,
  )
  // Without a rider-eligible normal older than the high, the highs still precede every filled normal.
  const highFirst = selectPriorityBatch(
    [ticket('h1', 2, 'high', 400), ...ready.filter(e => e.branch !== 'h1')],
    'critical',
    6,
    NO_BOOST,
    null,
  )
  assert.deepEqual(names(highFirst.picked), ['c1', 'h1', 'n1', 'n2', 'n3'])
})

test('normal tickets fill before low tickets; criticals keep every slot', () => {
  const ready = [
    ticket('low1', 1, 'low', 500),
    ticket('n1', 2, 'normal', 300),
    ticket('n2', 3, 'normal', 200),
    ticket('c1', 4, 'critical', 10),
  ]
  assert.deepEqual(names(selectPriorityBatch(ready, null, 4, NO_BOOST, null).picked), [
    'c1',
    'n1',
    'n2',
    'low1',
  ])
  assert.deepEqual(names(selectPriorityBatch(ready, null, 3, NO_BOOST, null).picked), [
    'c1',
    'n1',
    'n2',
  ])
  const sixCritical = [
    ...Array.from({ length: 6 }, (_, i) => ticket(`c${i}`, 10 + i, 'critical', 60 - i)),
    ticket('n1', 1, 'normal', 400),
    ticket('h1', 2, 'high', 300),
  ]
  const full = selectPriorityBatch(sixCritical, null, 6, NO_BOOST, null)
  assert.deepEqual(names(full.picked), ['c0', 'c1', 'c2', 'c3', 'c4', 'c5'])
  assert.deepEqual(full.piggybacked, [])
  assert.doesNotMatch(formatClaimLine(full.picked, full, 0), /normal_fill/)
})

test('a normal ticket outside the batch lane (kernel class or gate lane) is not added', () => {
  const ready = [
    ticket('n-kernel', 1, 'normal', 300, false),
    ticket('n-fast', 2, 'normal', 250),
    ticket('c1', 3, 'critical', 10),
  ]
  // A non-kernel critical lead: the kernel normal stays queued (the rider is not a filler: unchanged rule).
  const nonKernelLed = selectPriorityBatch(ready.slice(1), null, 6, NO_BOOST, null)
  assert.deepEqual(names(nonKernelLed.picked), ['c1', 'n-fast'])
  const withKernelNormal = selectPriorityBatch(
    [ticket('h1', 4, 'high', 400), ...ready],
    null,
    6,
    NO_BOOST,
    null,
  )
  assert.deepEqual(names(withKernelNormal.picked), ['c1', 'h1', 'n-fast'])
  // A kernel critical lead: only kernel normals fill.
  const kernelLed = selectPriorityBatch(
    [ticket('h1', 4, 'high', 400), ticket('c-k', 5, 'critical', 5, false), ...ready.slice(0, 2)],
    null,
    6,
    NO_BOOST,
    null,
  )
  assert.deepEqual(names(kernelLed.picked), ['c-k', 'h1', 'n-kernel'])
  // Gate lane: a FULL critical never carries a scoped filler; unhinted normals ride either.
  const gated = selectPriorityBatch(
    [
      ticket('h1', 4, 'high', 400),
      { ...ticket('n-scoped', 6, 'normal', 300), gateLane: 'scoped' },
      ticket('n-plain', 7, 'normal', 200),
      { ...ticket('n-full', 8, 'normal', 100), gateLane: 'full' },
      { ...ticket('c1', 3, 'critical', 10), gateLane: 'full' },
    ],
    null,
    6,
    NO_BOOST,
    null,
  )
  assert.deepEqual(names(gated.picked), ['c1', 'h1', 'n-plain', 'n-full'])
  // Docker side: the critical's own; a normal that needs a Docker suite never rides one that does not.
  const sided = selectPriorityBatch(
    [
      ticket('h1', 4, 'high', 400),
      { ...ticket('n-docker', 6, 'normal', 300), needsDocker: true },
      ticket('n-plain', 7, 'normal', 200),
      { ...ticket('n-none', 8, 'normal', 100), needsDocker: false },
      { ...ticket('c1', 3, 'critical', 10), needsDocker: false },
    ],
    null,
    6,
    NO_BOOST,
    null,
  )
  assert.deepEqual(names(sided.picked), ['c1', 'h1', 'n-plain', 'n-none'])
})

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-normal-fill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('dequeueReadyBatch claims the filled normals and logs normal_fill in the claim line', t => {
  const dir = seedThisHostTrainRecord(tempDir(t))
  const file = join(dir, 'merge-train-queue.json')
  const env = { ...process.env, KOVO_STATE_DIR: dir, KOVO_GATE_STATE_DIR: dir }
  const entry = (branch: string, i: number, priority: string, minAgo: number) => ({
    ...ticket(branch, i, priority, minAgo),
    state: 'queued',
    attempts: 0,
    infraFaults: 0,
    updatedAt: at(minAgo),
  })
  writeFileSync(
    file,
    JSON.stringify({
      schema: q.readQueue(join(dir, 'absent.json')).schema,
      entries: [
        entry('agents/n1', 1, 'normal', 300),
        entry('agents/n2', 2, 'normal', 200),
        entry('agents/c1', 3, 'critical', 5),
      ],
    }),
  )
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  let claimed: string[]
  try {
    claimed = (q.dequeueReadyBatch({ file, soloSlots: 4, env }) as { branch: string }[]).map(
      e => e.branch,
    )
  } finally {
    process.stderr.write = write
  }
  assert.deepEqual(claimed, ['agents/c1', 'agents/n1', 'agents/n2'])
  const claimLine = lines.find(l => l.startsWith('merge-train-queue: claimed '))
  assert.match(
    String(claimLine),
    /lane=critical n=3 \(\+2 normal\) rider=agents\/n1 normal_fill=1 /,
  )
})
