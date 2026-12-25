/**
 * Prove feedback completeness + actor-scoped dispositions (Rung 1, hermetic, `$0`, zero internal mocks):
 *
 *   - structural completeness property: every non-empty diagnostic field of a rejection (`expectedRoles.missing`,
 *     `literalIdLint`, `autoMatrixSweep`) appears in the rendered plain text, the `--json` v2 document AND the staged
 *     `exchanges/p<N>.json`, on EVERY miss of one session (never only the first), for every field subset;
 *   - an `enforced_control` denial (one persona's `403`) is `actor`-scoped: it never settles the operation for other
 *     personas (the route ledger keeps the operation unproved, the peer reject fact names the refused persona), while
 *     an operation-wide `not_applicable` still settles it;
 *   - the 4 tenancy premise-gap codes classify `open` (another persona pair can still witness the flaw).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import { classifyProveOutcome } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  ExploreScriptExchange,
  ProofScriptExpectedRoles,
  ProofScriptLiteralIdLint,
  ProofScriptOutcome,
  ProofScriptTimelineExchange,
  ProveAutoMatrixReading,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { KovoRunRecipeCards } from '../src/server/engine/coding-swarm/kovo-run-prove-render.ts'
import { renderProveRun } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  proveDispositionOf,
  settlesOperation,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { rejectedProveOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'

const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'prove-diag-'))
  dirs.push(d)
  return d
}

const ROLES: ProofScriptExpectedRoles = {
  settlement: 'tenancy_read',
  required: ['victimSetup', 'probe'],
  present: ['victimSetup'],
  missing: ['probe'],
}
const LINT: readonly ProofScriptLiteralIdLint[] = [
  { step: 2, segment: '4242', path: '/api/orders/4242' },
  { step: 3, segment: '9191', path: '/api/invoices/9191' },
]
const SWEEP: ProveAutoMatrixReading = {
  wire: 'no_wire_leak',
  summary: 'group owner->peer: 3 cells probed, 0 leaked',
  leakCells: [],
}

interface DiagSubset {
  readonly roles: boolean
  readonly lint: boolean
  readonly sweep: boolean
}

/** Every subset of the three diagnostic fields (the property's input space, exhaustive). */
const SUBSETS: readonly DiagSubset[] = [0, 1, 2, 3, 4, 5, 6, 7].map(n => ({
  roles: (n & 1) !== 0,
  lint: (n & 2) !== 0,
  sweep: (n & 4) !== 0,
}))

const rejection = (s: DiagSubset): ProofScriptOutcome => ({
  confirmed: false,
  oracle: 'cross_tenant_read',
  round: 1,
  failedStage: 'settlement',
  reasonCode: 'missing_host_victim_canary',
  // A complete role contract still rides the outcome: only a non-empty `missing` is a diagnostic to surface.
  expectedRoles: s.roles ? ROLES : { ...ROLES, present: ROLES.required, missing: [] },
  ...(s.lint ? { literalIdLint: LINT } : {}),
  ...(s.sweep ? { autoMatrixSweep: SWEEP } : {}),
})

/** Every non-empty diagnostic of `s` as the leaf strings a reader must find (property oracle). */
const expectedLeaves = (s: DiagSubset): string[] => [
  ...(s.roles ? ROLES.missing : []),
  ...(s.lint ? LINT.flatMap(l => [l.segment, l.path]) : []),
  ...(s.sweep ? [SWEEP.summary] : []),
]

describe('prove diagnostics: structural completeness across repeated misses', () => {
  it('every non-empty field appears in text, --json v2 and p<N>.json on every miss', () => {
    const scratch = new WorkerScratch(tmp(), undefined)
    const cards = new KovoRunRecipeCards()
    let seq = 0
    for (const subset of SUBSETS) {
      // Three identical misses per subset: the 2nd and 3rd must carry the same guidance as the 1st.
      for (let miss = 1; miss <= 3; miss += 1) {
        for (const output of ['text', 'json'] as const) {
          seq += 1
          const outcome = rejection(subset)
          const req = {
            oracle: 'cross_tenant_read',
            dryRun: false,
            script: 'x',
            output,
            savedSeq: seq,
          }
          const r = renderProveRun(req, outcome, cards)
          const label = `${JSON.stringify(subset)} miss=${miss} ${output}`
          for (const leaf of expectedLeaves(subset))
            assert.ok(r.text.includes(leaf), `${label}: ${leaf}`)
          if (output === 'text') {
            const lines = r.text.split('\n')
            assert.equal(
              lines.some(l => l.startsWith('roles: ')),
              subset.roles,
              `${label}: roles line`,
            )
            assert.equal(
              lines.filter(l => l.startsWith('lint: ')).length,
              subset.lint ? 2 : 0,
              label,
            )
            assert.equal(
              lines.some(l => l.startsWith('sweep: ')),
              subset.sweep,
              `${label}: sweep line`,
            )
          } else {
            const doc = JSON.parse(r.text) as { diagnostics: Record<string, unknown> }
            assert.deepEqual(doc.diagnostics, {
              expectedRoles: subset.roles ? ROLES : null,
              literalIdLint: subset.lint ? LINT : [],
              autoMatrixSweep: subset.sweep ? SWEEP : null,
              trace: [],
              candidateRejects: [],
            })
          }
          scratch.stageProveRun(
            seq,
            {
              script: req.script,
              output: r.text,
              exitCode: r.exitCode,
              outcome,
              confirmed: r.confirmed,
              mode: null,
              opKey: null,
              dryRun: false,
            },
            () => {},
          )
          const saved = JSON.parse(
            readFileSync(join(scratch.exploreDir, `p${seq}.json`), 'utf8'),
          ) as { diagnostics: Record<string, unknown> }
          assert.deepEqual(
            saved.diagnostics,
            {
              expectedRoles: subset.roles ? ROLES : null,
              literalIdLint: subset.lint ? LINT : [],
              autoMatrixSweep: subset.sweep ? SWEEP : null,
              trace: [],
              candidateRejects: [],
            },
            `${label}: p${seq}.json`,
          )
        }
      }
    }
  })
})

const hop = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ProofScriptTimelineExchange => ({
  exchangeId: `x-${persona}-${status}`,
  persona,
  method,
  path,
  wireRoute: path,
  status,
})

const exploreEx = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e-${persona}-${path}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${persona}`,
  foreignCanaryHits: [],
})

describe('actor-scoped dispositions: one persona 403 never retires the route swarm-wide', () => {
  const input = {
    oracle: 'cross_tenant_read',
    opId: 'GET /api/orders/7',
    targetPath: '/api/orders/7',
  }
  const denied = (timeline: readonly ProofScriptTimelineExchange[]) =>
    proveDispositionOf(input, { confirmed: false, reasonCode: 'probe_not_2xx', timeline })

  it('keys the denial by the refused persona and leaves the operation open for every other persona', () => {
    const d = denied([
      hop('owner', 'POST', '/api/orders', 201),
      hop('peer', 'GET', '/api/orders/7', 403),
    ])
    assert.equal(d.kind, 'not_applicable')
    assert.deepEqual(d.scope, { kind: 'actor', persona: 'peer' })
    assert.equal(settlesOperation(d), false)

    const ledger = new SwarmRouteLedger({
      target: 'http://127.0.0.1:9',
      counter: () => {},
      personas: [
        { id: 'owner', authenticated: true, tenant: 't1', role: 'r' },
        { id: 'peer', authenticated: true, tenant: 't2', role: 'r' },
        { id: 'other', authenticated: true, tenant: 't3', role: 'r' },
      ],
      onAnomaly: () => {},
    })
    void ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [
        exploreEx('owner', 'GET', '/api/orders/7', 200),
        exploreEx('other', 'GET', '/api/orders/7', 200),
      ],
      personaCount: 3,
      plane: tmp(),
    })
    const unproved = () => ledger.unprovedLive2xxOps().map(r => r.op)
    assert.deepEqual(unproved(), ['GET /api/orders/:id'])
    ledger.settleProve(d)
    assert.deepEqual(unproved(), ['GET /api/orders/:id'], "peer's 403 leaves owner/other open")
    ledger.settleProve(
      proveDispositionOf(input, { confirmed: false, reasonCode: 'oracle_not_routable' }),
    )
    assert.deepEqual(
      unproved(),
      ['GET /api/orders/:id'],
      "one oracle's not_applicable leaves the route open for every other oracle",
    )
    ledger.settleProve(proveDispositionOf(input, { confirmed: true, receiptId: 'rc-1' }))
    assert.deepEqual(unproved(), [], 'a confirmation closes the route')

    const reject = rejectedProveOf(input, { confirmed: false }, d, 'w1')
    assert.deepEqual(reject?.scope, { kind: 'actor', persona: 'peer' })
  })

  it('several refused personas name no single actor; a timeline refusing nobody is a gap', () => {
    const two = denied([
      hop('peer', 'GET', '/api/orders/7', 403),
      hop('other', 'GET', '/api/orders/7', 404),
    ])
    assert.deepEqual(two.scope, { kind: 'actor', persona: null })
    assert.equal(settlesOperation(two), false)
    assert.deepEqual(denied([]).scope, { kind: 'actor', persona: null })
    const otherRoute = denied([hop('peer', 'GET', '/api/invoices/7', 403)])
    assert.equal(otherRoute.kind, 'kernel_open')
    assert.deepEqual(otherRoute.scope, { kind: 'operation' })
    assert.equal(settlesOperation(otherRoute), false)
  })

  it('an operation-wide verdict and a confirmation keep operation scope', () => {
    const confirmed = proveDispositionOf(input, { confirmed: true, receiptId: 'rc-1' })
    assert.deepEqual(confirmed.scope, { kind: 'operation' })
    assert.equal(settlesOperation(confirmed), true)
  })
})

describe('tenancy premise gaps stay open', () => {
  it('classifies the 4 tenancy premise-gap codes as open, never not_applicable', () => {
    for (const code of [
      'same_tenant_not_cross_tenant',
      'peer_tier_asymmetric',
      'prober_platform_scope',
      'prober_tenant_ancestor',
    ]) {
      assert.equal(
        classifyProveOutcome({ confirmed: false, reasonCode: code, failedStage: code }),
        'open',
        code,
      )
      const d = proveDispositionOf(
        { oracle: 'cross_tenant_read', opId: 'GET /api/orders/7' },
        {
          confirmed: false,
          reasonCode: code,
        },
      )
      assert.equal(d.kind, 'kernel_open', code)
      assert.equal(settlesOperation(d), false, code)
    }
  })
})
