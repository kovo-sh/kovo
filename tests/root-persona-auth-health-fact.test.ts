/**
 * Root persona auth health (< 5s, $0, C87 M2): the run ledger's shared send fold tallies every brokered send per
 * persona, and the Root's per-turn `[host progress]` footer carries the raw unthresholded `persona_401` counts of every
 * host-attested authenticated persona (Harness Law #3: a fact, never a hold, a threshold or a reflection).
 *
 *   (1) an authenticated persona with 10 sends / 6x 401 renders raw counts; call #1 of `finish_scan` is accepted;
 *   (2) the anonymous and unattested personas are never listed; no authenticated 401 elides the segment (lossless 0s);
 *   (3) the footer carries persona ids and counts only, never a credential value.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  authenticatedPersonaSends,
  renderPersonaAuth401Counts,
  renderPersonaLoginRedirects,
} from '../src/server/engine/coding-swarm/persona-auth-401-rate.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const NOW = 1_000_000
const SECRET_COOKIE = 'sid=s3cr3t-cookie-value'
const SECRET_BEARER = 'Bearer eyJhbGciOi-secret-token'
const SECRET_PASSWORD = 'hunter2-password'

/** Host-attested roster; the extra credential fields stand in for vault material the fact must never echo. */
const PERSONAS = [
  { id: 'alice', authenticated: true, cookie: SECRET_COOKIE },
  { id: 'bob', authenticated: true, authorization: SECRET_BEARER },
  { id: 'anonymous', authenticated: false, password: SECRET_PASSWORD },
]

/** Fold `statuses` for `persona` through the shared run-ledger send tally (floor and worker explore alike). */
function sends(
  ledger: ReturnType<typeof createSwarmRunLedger>,
  persona: string,
  statuses: number[],
): void {
  for (const status of statuses) tallyLedgerSend(ledger, persona, status, null, null)
}

function harness(ledger: ReturnType<typeof createSwarmRunLedger>) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: ledger.sends403, sends: ledger.sends }),
    authenticatedPersonaSends: () => authenticatedPersonaSends(ledger.sendsByPersona, PERSONAS),
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(6, 1),
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 6, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 1 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { root, counters, finish }
}

describe('root persona_401 footer host fact', () => {
  it('renders an authenticated persona mostly answered 401 as raw counts, never a hold', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401, 401, 200, 401, 401, 404, 401, 200, 401, 200])
    sends(ledger, 'bob', [200, 200, 200, 200, 200, 200])
    const { root, counters, finish } = harness(ledger)
    assert.match(root.hostFacts(), / persona_401=alice:6\/10,bob:0\/6( |$)/)
    assert.doesNotMatch(root.hostFacts(), /persona_auth_401_rate/)
    // Still mostly 401, yet call #1 of finish_scan is applied: a fact, never a gate.
    assert.deepEqual(await finish(), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'done',
    })
    assert.equal(
      counters.some(
        c => c.startsWith('root.finish.refused') || c.startsWith('root.finish.reflection'),
      ),
      false,
    )
  })

  it('never lists the anonymous or an unattested persona; no authenticated 401 elides the segment', () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [200, 200, 200, 200, 200, 200, 200, 200, 200, 200])
    sends(ledger, 'anonymous', [401, 401, 401, 401, 401, 401, 401, 401, 401, 401])
    sends(ledger, 'unattested', [401, 401, 401, 401, 401, 401])
    assert.doesNotMatch(harness(ledger).root.hostFacts(), /persona_401=/)
    assert.deepEqual(authenticatedPersonaSends(ledger.sendsByPersona, PERSONAS), [
      { persona: 'alice', sends: 10, status401: 0, loginRedirects: 0 },
    ])
    // No minimum-sends threshold: a single 1/1 expiry renders.
    assert.equal(
      renderPersonaAuth401Counts([{ persona: 'bob', sends: 1, status401: 1, loginRedirects: 0 }]),
      ' persona_401=bob:1/1',
    )
  })

  it('counts sign-in redirects beside the 401s, and no other redirect', () => {
    const ledger = createSwarmRunLedger()
    tallyLedgerSend(ledger, 'alice', 302, null, '/en/login')
    tallyLedgerSend(ledger, 'alice', 303, null, '/orders/:id')
    tallyLedgerSend(ledger, 'alice', 302, null, null)
    tallyLedgerSend(ledger, 'alice', 200, null, null)
    tallyLedgerSend(ledger, 'bob', 200, null, null)
    tallyLedgerSend(ledger, 'anonymous', 302, null, '/login')
    const text = harness(ledger).root.hostFacts()
    assert.match(text, / persona_login_redirect=alice:1\/4,bob:0\/1( |$)/)
    assert.doesNotMatch(text, /persona_401=/)
    assert.equal(renderPersonaLoginRedirects([]), '')
  })

  it('carries persona ids and counts only, never a credential value', () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401, 401, 401, 401, 401, 200])
    sends(ledger, 'bob', [401, 401, 401, 200, 200])
    sends(ledger, 'anonymous', [401, 401, 401, 401, 401])
    const text = harness(ledger).root.hostFacts()
    assert.match(text, / persona_401=alice:5\/6,bob:3\/5( |$)/)
    for (const secret of [
      SECRET_COOKIE,
      SECRET_BEARER,
      SECRET_PASSWORD,
      's3cr3t',
      'eyJ',
      'hunter2',
    ])
      assert.equal(text.includes(secret), false, `footer leaked ${secret}`)
    assert.doesNotMatch(text, /anonymous/)
  })
})
