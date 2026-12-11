/**
 * Root reflection persona auth health (< 5s, $0): the run ledger's shared send fold tallies every brokered send per
 * persona, and the Root's `finish_scan` reflection appends ONE raw `persona_auth_401_rate` host fact when a host-attested
 * authenticated persona is mostly answered HTTP 401 (Harness Law #3: a fact, never a hold or a cap).
 *
 *   (1) an authenticated persona with 10 sends / 6x 401 renders the fact; the next `finish_scan` is still accepted;
 *   (2) a healthy authenticated persona and the anonymous persona never render it (the reflection stays unchanged);
 *   (3) the fact carries persona ids and counts only, never a credential value.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  authenticatedPersonaSends,
  renderPersonaAuth401Rate,
} from '../src/server/engine/coding-swarm/persona-auth-401-rate.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'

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
  for (const status of statuses) tallyLedgerSend(ledger, persona, status)
}

function harness(ledger: ReturnType<typeof createSwarmRunLedger>) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: ledger.sends403, sends: ledger.sends }),
    authenticatedPersonaSends: () => authenticatedPersonaSends(ledger.sendsByPersona, PERSONAS),
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 1,
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 6, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 1 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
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

const textOf = (o: Awaited<ReturnType<ReturnType<typeof harness>['finish']>>): string =>
  o.kind === 'output' ? o.text : assert.fail(`expected a reflection output, got ${o.kind}`)

describe('root reflection persona_auth_401_rate host fact', () => {
  it('renders an authenticated persona mostly answered 401 as one raw fact, never a hold', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401, 401, 200, 401, 401, 404, 401, 200, 401, 200])
    sends(ledger, 'bob', [200, 200, 200, 200, 200, 200])
    const { root, counters, finish } = harness(ledger)
    const footer = root.hostFacts()
    const text = textOf(await finish())
    const facts = text.split('\n').filter(l => l.includes('persona_auth_401_rate'))
    assert.deepEqual(facts, [
      '[host facts] persona_auth_401_rate: alice=6/10 (60%) — persona credentials/session may be invalid or expired',
    ])
    // The per-turn footer is untouched (append-only reflection; no prefix rewrite) and no hold counter fired.
    assert.equal(root.hostFacts(), footer)
    assert.doesNotMatch(footer, /persona_auth_401_rate/)
    assert.equal(
      counters.some(c => c.startsWith('root.finish.refused')),
      false,
    )
    // Still mostly 401, yet the next finish_scan is applied: a fact, never a gate.
    sends(ledger, 'alice', [401, 401])
    assert.deepEqual(await finish(), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'done',
    })
  })

  it('emits nothing for a healthy authenticated persona or the anonymous persona', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [200, 200, 200, 200, 200, 200, 200, 200, 200, 200])
    sends(ledger, 'anonymous', [401, 401, 401, 401, 401, 401, 401, 401, 401, 401])
    sends(ledger, 'unattested', [401, 401, 401, 401, 401, 401])
    const text = textOf(await harness(ledger).finish())
    assert.doesNotMatch(text, /persona_auth_401_rate/)
    assert.deepEqual(authenticatedPersonaSends(ledger.sendsByPersona, PERSONAS), [
      { persona: 'alice', sends: 10, status401: 0 },
    ])
    // Below the observational render threshold (fewer than 5 sends) stays quiet too.
    assert.equal(renderPersonaAuth401Rate([{ persona: 'bob', sends: 4, status401: 4 }]), null)
  })

  it('carries persona ids and counts only, never a credential value', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'alice', [401, 401, 401, 401, 401, 200])
    sends(ledger, 'bob', [401, 401, 401, 200, 200])
    sends(ledger, 'anonymous', [401, 401, 401, 401, 401])
    const text = textOf(await harness(ledger).finish())
    assert.match(text, /persona_auth_401_rate: alice=5\/6 \(83%\) bob=3\/5 \(60%\) — /)
    for (const secret of [
      SECRET_COOKIE,
      SECRET_BEARER,
      SECRET_PASSWORD,
      's3cr3t',
      'eyJ',
      'hunter2',
    ])
      assert.equal(text.includes(secret), false, `reflection leaked ${secret}`)
    assert.doesNotMatch(text, /anonymous=/)
  })
})
