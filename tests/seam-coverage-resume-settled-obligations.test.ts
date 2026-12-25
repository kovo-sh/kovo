/**
 * P1 candidate 16 proof (<5s): a `--resume-run` / `budget_paused` resumption must never re-owe settled coverage work.
 *
 * Production order (seam-runtime-bridge `bindSeamCoverage` -> `resumeCoverageFromFrontier`, then the engine's
 * `seedCoverageFromProjection`): resume re-registers only NON-TERMINAL mirrored rows, so a `confirmed` obligation is
 * absent from the fresh ledger when the same `/surface/` wire template is seeded again. The idempotent `register`
 * then mints it as `open` / attempts 0, it re-enters the open frontier, and the close-time mirror upserts `open`
 * over the durable `confirmed` row.
 *
 * Clean twin: an obligation that was still `open` when the first session closed is resumed and stays owed.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'

import {
  HostCoverageLedger,
  paramShapeHash,
} from '../src/server/core/coverage/host-coverage-ledger.ts'
import type { RuntimeWireTemplate } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  mirrorCoverageToFrontier,
  resumeCoverageFromFrontier,
} from '../src/server/engine/coding-swarm/seam-coverage-frontier.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'

const ORIGIN = 'http://app.test'
const RUN_ID = 'run-resume-settled'
const TEMPLATES: readonly RuntimeWireTemplate[] = [
  {
    method: 'POST',
    pathTemplate: '/graphql',
    opId: 'gql:mutation:deleteItem',
    provenance: 'captured',
  },
  {
    method: 'POST',
    pathTemplate: '/api/trpc/team.delete',
    opId: 'trpc:team.delete',
    provenance: 'captured',
  },
]

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function newBinding() {
  const binding = createRuntimeCoverageBinding({
    personas: [{ id: 'alice', authenticated: true }],
    whiteBox: true,
    factLog: { getExchange: () => undefined, orderedExchanges: () => [] } as unknown as HostFactLog,
    bump: () => {},
  })
  after(() => binding.dispose())
  return binding
}

function seed(binding: ReturnType<typeof newBinding>): void {
  const dir = mkdtempSync(join(tmpdir(), 'resume-settled-'))
  dirs.push(dir)
  binding.seedFromProjection(
    { dir, sourceModules: null },
    {
      templates: TEMPLATES.map(t => ({
        ...t,
        origin: ORIGIN,
        sources: ['captured' as const],
        personas2xx: [],
      })),
    },
  )
}

const owedKeys = (binding: ReturnType<typeof newBinding>): Set<string> => {
  const { pending, blocked } = binding.port.frontier()
  return new Set([...pending, ...blocked].map(o => o.key))
}

/** Session 1 confirms one seeded obligation, leaves the rest open, and mirrors at close; session 2 resumes. */
function resumeAfterConfirm() {
  const db = new DatabaseSync(':memory:')
  after(() => db.close())
  const store = { db, runId: RUN_ID }

  const first = newBinding()
  seed(first)
  const seeded = [...owedKeys(first)].sort()
  assert.ok(seeded.length >= 2, `fixture seeds >= 2 obligations (got ${seeded.length})`)
  const [confirmedKey, ...stillOpen] = seeded as [string, ...string[]]
  first.port.settle(confirmedKey, 'confirmed', 'kernel_confirmed', 'receipt-1')
  mirrorCoverageToFrontier(store, first.port.exportSnapshot().obligations)

  // Production order: resume from the durable frontier, then seed the same `/surface/` projection.
  const second = newBinding()
  const resumed = resumeCoverageFromFrontier(store, second.port)
  seed(second)
  return { store, first, second, confirmedKey, stillOpen, resumed }
}

const rowStatus = (store: { db: DatabaseSync; runId: string }, key: string): string | undefined => {
  const frontier = new FrontierStore(store)
  try {
    return frontier.get(`coverage:${key}`)?.status
  } finally {
    frontier.close()
  }
}

describe('resumed coverage never re-owes settled obligations', () => {
  test('a confirmed obligation is not re-opened by the post-resume /surface/ seed', () => {
    const { second, confirmedKey } = resumeAfterConfirm()
    assert.ok(
      !owedKeys(second).has(confirmedKey),
      'confirmed obligation re-entered the open frontier after resume + seedFromProjection',
    )
    const row = second.port.exportSnapshot().obligations.find(o => o.key === confirmedKey)
    assert.equal(row?.outcome, 'confirmed', 'resumed ledger forgot the confirmed outcome')
    assert.equal(row?.receiptId, 'receipt-1', 'resumed confirmation lost its host receipt id')
    assert.equal(row?.attempts, 1)
  })

  test('fail closed: a mirrored confirmation without its host receipt id is rejected, never restored', () => {
    const { store, confirmedKey } = resumeAfterConfirm()
    const frontier = new FrontierStore(store)
    try {
      const row = frontier.get(`coverage:${confirmedKey}`)
      assert.ok(row)
      frontier.put({ ...row, payload: { ...(row.payload as object), receiptId: null } })
    } finally {
      frontier.close()
    }
    const third = newBinding()
    const resumed = resumeCoverageFromFrontier(store, third.port)
    assert.equal(resumed.rejected, 1)
    assert.equal(resumed.settled, 0)
    assert.ok(!third.port.exportSnapshot().obligations.some(o => o.outcome === 'confirmed'))
  })

  test('the close-time mirror of the resumed session keeps the durable row confirmed', () => {
    const { store, second, confirmedKey } = resumeAfterConfirm()
    assert.equal(rowStatus(store, confirmedKey), 'confirmed')
    mirrorCoverageToFrontier(store, second.port.exportSnapshot().obligations)
    assert.equal(rowStatus(store, confirmedKey), 'confirmed', 'resumed mirror overwrote confirmed')
  })

  test('clean twin: obligations still open at close are resumed and stay owed', () => {
    const { second, stillOpen, resumed } = resumeAfterConfirm()
    assert.equal(resumed.rejected, 0)
    assert.equal(resumed.resumed, stillOpen.length)
    assert.equal(resumed.settled, 1)
    const owed = owedKeys(second)
    for (const key of stillOpen) assert.ok(owed.has(key), `open obligation ${key} must stay owed`)
  })
})

describe('a retired shapeless seed survives resume as bookkeeping, not as a witness', () => {
  const operation = { origin: ORIGIN, method: 'GET', pathTemplate: '/api/orders' }
  const newLedger = () =>
    new HostCoverageLedger({
      actors: [{ role: 'alice', authenticated: true }],
      oracleFamiliesFor: () => ['authz'],
      whiteBox: true,
    })
  const signature = (slots: Parameters<typeof paramShapeHash>[0]) => ({
    ...operation,
    actorRole: 'alice',
    oracleFamily: 'authz',
    paramOrBodyShapeHash: paramShapeHash(slots),
  })

  /** Session 1 runs `attempt` on the seeded operation and mirrors; returns it beside its resumed twin and the seed key. */
  function resumedTwin(attempt: (ledger: HostCoverageLedger, seedKey: string) => void) {
    const db = new DatabaseSync(':memory:')
    after(() => db.close())
    const store = { db, runId: RUN_ID }
    const live = newLedger()
    assert.equal(live.seedWireOperation(operation), 1)
    const seedKey = live.frontier().pending[0]!.key
    attempt(live, seedKey)
    mirrorCoverageToFrontier(store, live.exportSnapshot().obligations)
    const resumed = newLedger()
    assert.equal(resumeCoverageFromFrontier(store, resumed).rejected, 0)
    assert.equal(resumed.seedWireOperation(operation), 0, 'an attempted operation is not re-seeded')
    return { live, resumed, seedKey }
  }

  for (const outcome of ['enforced_control', 'open'] as const) {
    test(`a later parameterless ${outcome} outcome is recorded as it is without a resume`, () => {
      const { live, resumed, seedKey } = resumedTwin(ledger => {
        const { key } = ledger.register(signature([{ name: 'page', location: 'query' }]), 1)
        ledger.settle(key, 'enforced_control', 'control_blocked_cleanly', null)
      })
      const expected = live.settle(seedKey, outcome, 'host_reason', null)
      assert.equal(expected.outcome, outcome)
      const { attempts, lastReasonCode, ...rest } = resumed.settle(
        seedKey,
        outcome,
        'host_reason',
        null,
      )
      assert.deepEqual(
        { outcome: rest.outcome, attempts, lastReasonCode },
        { outcome, attempts: 1, lastReasonCode: 'host_reason' },
      )
    })
  }

  test('clean twin: an attempted not_applicable row stays a sticky witness after resume', () => {
    const { live, resumed, seedKey } = resumedTwin((ledger, key) => {
      ledger.settle(key, 'not_applicable', 'host_reason', null)
    })
    for (const ledger of [live, resumed])
      assert.equal(ledger.settle(seedKey, 'open', 'host_reason', null).outcome, 'not_applicable')
  })
})
