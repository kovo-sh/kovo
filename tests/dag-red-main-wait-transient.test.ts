/**
 * QA 8222489f9: a red-main wait whose re-merge comes back `still-queued` (the merge train still owns the ticket at
 * its own wait deadline) keeps waiting and re-checks it; only a terminal verdict, or this wait's deadline, ends it.
 * Hermetic: injected clock / sleep, no lock file, stubbed re-merge (<1s).
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

type Rec = Record<string, any>
const dag = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as Rec

const blockedRow = () => ({ stream: 's', branch: 'agents/s', exit: 1, detail: 'blocked-red-main' })
const STILL_QUEUED = { exit: 1, status: 'STILL_QUEUED', line: 'merge-train: STILL_QUEUED agents/s' }

async function wait(outcomes: Rec[], waitSec = 60) {
  const dir = mkdtempSync(join(tmpdir(), 'dag-transient-'))
  try {
    let t = 0
    const events: string[] = []
    const said: string[] = []
    const out = await dag.waitRedMainThenRemerge(blockedRow(), {
      lockFile: join(dir, 'main-red.lock'), // never created
      waitSec,
      pollMs: 1000,
      now: () => t,
      sleep: async (ms: number) => void (events.push(`sleep:${ms}`), (t += ms)),
      remerge: async () => (events.push('remerge'), outcomes.shift() ?? STILL_QUEUED),
      say: (l: string) => said.push(l),
    })
    return { out, events, said }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('red-main wait: still-queued is transient', () => {
  it('a still-queued re-merge is re-checked until the train lands it', async () => {
    const merged = { exit: 0, status: 'MERGED', line: 'merge-train: MERGED agents/s' }
    const r = await wait([STILL_QUEUED, STILL_QUEUED, merged])
    assert.equal(r.out.exit, 0, r.said.join('\n'))
    assert.equal(r.out.detail, null)
    assert.equal(r.events.filter(e => e === 'remerge').length, 3)
    r.events.forEach((e, i) => {
      if (e === 'remerge' && i > 0) assert.equal(r.events[i - 1], 'sleep:1000', r.events.join(' '))
    })
    assert.ok(
      r.said.some(l => l.includes('DAG_WAIT_STILL_QUEUED job=s')),
      r.said.join('\n'),
    )
  })

  it('a terminal failure after still-queued ends the wait at once', async () => {
    const failed = { exit: 1, status: 'GATE_FAILED', line: 'merge-train: GATE_FAILED agents/s' }
    const r = await wait([STILL_QUEUED, failed])
    assert.equal(r.out.detail, 'merge-failed')
    assert.equal(r.events.filter(e => e === 'remerge').length, 2)
  })

  it('bounded: a ticket still queued at the deadline returns still-queued, never landed', async () => {
    const r = await wait([], 5)
    assert.equal(r.out.detail, 'still-queued')
    assert.equal(r.out.exit, 1)
    const n = r.events.filter(e => e === 'remerge').length
    assert.ok(n >= 2 && n <= 6, `bounded by waitSec / pollMs, got ${n}`)
  })
})
