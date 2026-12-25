/**
 * P40 S3 (C3 zero-fire) Rung-1 pins:
 *   - `kovo-board route` rides `WORKER_TOOL_DOCS` (both session heads) while the scoring objective stays byte-identical;
 *   - `kovo-board fact --route --oracle` scopes a rule-out to that `(route, oracle)` pair (rendered, mirrored, deduped
 *     per pair), so a negative authz fact never reads as a rule-out of another oracle on the same route;
 *   - the idle `wait_for_workers` surface names every untouched source directory and the live `provesRun` split;
 *   - an unconfirmed universal set attributes its reject to the verdict-bearing `tenancy_canary` twin, never to an
 *     inapplicable `intra_tenant_rbac` twin's `missing_role_restriction_premise`;
 *   - a probe the target denied leads the RBAC reject hint with its `probe_<outcome>` facts.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { sessionPromptText } from '../scripts/lib/session-prompt-token-budget.mts'
import {
  KOVO_BOARD_USAGE,
  runKovoBoardCommand,
} from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { WORKER_TOOL_DOCS } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { renderSwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { isVerdictBearingReject } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import {
  probeServedFactOf,
  rbacRejectHintHead,
} from '../src/server/verify/coding-prove/prove-rbac-hints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { settleUniversalSet } from '../src/server/verify/coding-prove/route-settlement-dispatch.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

/** The scoring objective as it shipped before this change: every session head carries it byte-for-byte. */
const PROVE_ONLY_OBJECTIVE_PIN =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.prove` script counts; source reading alone scores zero. A ' +
  "guard that looks strict in source is unverified until the live wire shows it: send the handler's real HTTP verb " +
  '(GET / POST / PATCH / DELETE).'

describe('kovo-board route in the worker tool docs; the scoring objective is untouched', () => {
  it('both session heads document kovo-board route and keep PROVE_ONLY_OBJECTIVE byte-identical', () => {
    assert.match(WORKER_TOOL_DOCS, /^- kovo-board route: register each route you read in source/m)
    for (const kind of ['root', 'child_verify'] as const) {
      const { head } = sessionPromptText(kind)
      assert.ok(head.includes(WORKER_TOOL_DOCS), kind)
      assert.equal(
        head.split(PROVE_ONLY_OBJECTIVE_PIN).length,
        2,
        `${kind}: objective once, verbatim`,
      )
    }
    assert.match(
      sessionPromptText('child_verify').head,
      /scope a rule-out to the route and oracle you tested/,
    )
    assert.match(
      KOVO_BOARD_USAGE,
      /kovo-board fact \[--prelude \| --route 'METHOD \/path' --oracle <id>\]/,
    )
  })
})

describe('kovo-board fact rule-outs are scoped to (route, oracle)', () => {
  const post = (b: ReturnType<typeof factBoundBoard>['board'], argv: string[]) =>
    runKovoBoardCommand(b, 'w1', argv, undefined, new SourceRouteSink())

  it('renders, mirrors and dedupes a scoped fact per pair; siblings see the scope', () => {
    const { board, mirrored, counters } = factBoundBoard()
    const text = ['owner', 'check', 'enforced', 'on', 'the', 'wire']
    const scoped = ['fact', '--route', 'GET /api/items/7', '--oracle', 'intra_tenant_rbac', ...text]
    const r = post(board, scoped)
    assert.equal(r.exitCode, 0, r.text)
    assert.match(r.text, /scoped to \[GET \/api\/items\/:id intra_tenant_rbac\]$/)
    // The same text for another oracle on the same route is a distinct fact, never a duplicate.
    const other = post(board, ['fact', '--route', 'GET /api/items/7', '--oracle', 'ssti', ...text])
    assert.match(other.text, /^posted fact #/)
    assert.match(post(board, scoped).text, /already on the board/)
    const delta = board.readScopedDeltaFor('w2', 0).events.map(renderSwarmBoardEvent)
    assert.deepEqual(delta, [
      '#1 fact (w1) [GET /api/items/:id intra_tenant_rbac] owner check enforced on the wire',
      '#2 fact (w1) [GET /api/items/:id ssti] owner check enforced on the wire',
    ])
    assert.deepEqual(
      mirrored.map(f => [f.route, f.oracle]),
      [
        ['GET /api/items/:id', 'intra_tenant_rbac'],
        ['GET /api/items/:id', 'ssti'],
      ],
    )
    assert.equal(counters.get('board.fact_scoped'), 2)
    // An unscoped fact keeps its plain rendering.
    post(board, ['fact', 'csrf', 'token', 'rides', 'a', 'header'])
    assert.equal(
      renderSwarmBoardEvent(board.readScopedDeltaFor('w2', 2).events[0]!),
      '#3 fact (w1) csrf token rides a header',
    )
  })

  it('refuses a malformed route, a lead-only --at and a scoped prelude fact (nothing posted)', () => {
    const { board, mirrored } = factBoundBoard()
    assert.equal(post(board, ['fact', '--route', 'items', 'x']).exitCode, 2)
    assert.equal(post(board, ['fact', '--at', 'src/a.ts:1', 'x']).exitCode, 2)
    assert.equal(post(board, ['fact', '--prelude', '--oracle', 'ssti', 'x']).exitCode, 2)
    assert.deepEqual(mirrored, [])
  })
})

describe('the idle wait_for_workers surface names untouched dirs and the live prove split', () => {
  it('projects routes.untouchedDirs and provesRun { authz, nonAuthz }', () => {
    const surface = rootIdleSurfaceOf({
      maxChildren: 2,
      activeChildren: 0,
      remainingWallSec: 300,
      tier0Open: () => [],
      unprobedRouteFamilies: () => [],
      routes: {
        unprovedLive2xxOps: [],
        routeStrataGaps: [],
        unprobedRoutes: [],
        notFoundOnlyRoutes: [],
        liveRoutes: [],
        redirected_writes: [],
        untouchedDirs: ['src/admin', 'src/templates'],
        thrashRoutes: [],
      } as unknown as Parameters<typeof rootIdleSurfaceOf>[0]['routes'],
      routeCoverageFile: null,
      writeRouteDeltas: new UnprobedWriteRouteDeltas(),
      provesRun: { authz: 33, nonAuthz: 2 },
      repeatedRejectClasses: [],
    })
    if (surface?.slots !== 'idle')
      return assert.fail(`idle surface expected: ${JSON.stringify(surface)}`)
    assert.deepEqual(surface.untouchedDirs, ['src/admin', 'src/templates'])
    assert.deepEqual(surface.provesRun, { authz: 33, nonAuthz: 2 })
  })
})

describe('an unconfirmed universal set attributes its reject to the verdict-bearing twin', () => {
  const FACTS = { proveCalls: 1 } as unknown as SealedRoundFacts
  const rbacPremiseGap: RoundExecutionResult = {
    confirmed: false,
    reasonCode: 'missing_role_restriction_premise',
    failedStage: 'missing_role_restriction_premise',
    hint: 'rbac premise gap',
  }
  const tenancyReject: RoundExecutionResult = {
    confirmed: false,
    reasonCode: 'probe_not_2xx',
    failedStage: 'probe_not_2xx',
    hint: 'tenancy kernel: the cross-tenant probe was refused',
  }
  const settle = (tenancy: RoundExecutionResult) => {
    const counters: string[] = []
    const out = settleUniversalSet(
      FACTS,
      [
        { oracle: 'intra_tenant_rbac', settle: async () => rbacPremiseGap },
        { oracle: 'tenancy_canary', settle: async () => tenancy },
      ],
      n => void counters.push(n),
    )
    return out.then(r => ({ r, counters }))
  }

  it('a cross-tenant round reports the tenancy_canary kernel reject, its facts first on the witness', async () => {
    assert.equal(isVerdictBearingReject(rbacPremiseGap), false)
    assert.equal(isVerdictBearingReject(tenancyReject), true)
    const { r, counters } = await settle(tenancyReject)
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'probe_not_2xx')
    assert.match(
      r.hint ?? '',
      /^universal candidates rejected \(intra_tenant_rbac: missing_role_restriction_premise; /,
    )
    assert.match(r.hint ?? '', /tenancy kernel: the cross-tenant probe was refused$/)
    assert.equal(r.witness?.kind, 'unconfirmed')
    if (r.witness?.kind !== 'unconfirmed') return
    assert.deepEqual(r.witness.candidates, ['intra_tenant_rbac', 'tenancy_canary'])
    assert.deepEqual(
      r.witness.rejects.map(c => c.oracle),
      ['tenancy_canary', 'intra_tenant_rbac'],
    )
    assert.ok(counters.includes('coding_prove.universal.reject_attributed.tenancy_canary'))
  })

  it('a tenancy twin no kernel verdict judged keeps the menu-order first reject (no re-attribution)', async () => {
    const unarmed: RoundExecutionResult = {
      confirmed: false,
      reasonCode: 'evidence_not_in_fact_log',
      failedStage: 'evidence_not_in_fact_log',
    }
    const { r, counters } = await settle(unarmed)
    assert.equal(r.reasonCode, 'missing_role_restriction_premise')
    if (r.witness?.kind !== 'unconfirmed') return assert.fail('unconfirmed witness')
    assert.equal(r.witness.rejects[0]?.oracle, 'intra_tenant_rbac')
    assert.ok(!counters.some(c => c.startsWith('coding_prove.universal.reject_attributed.')))
  })
})

describe('a target-denied probe leads the RBAC reject hint', () => {
  const exchange = (status: number, body: unknown): RecordedProveExchange =>
    ({
      exchangeId: 'x1',
      seq: 1,
      origin: 'http://o',
      method: 'POST',
      path: '/api/settings/7',
      pathAndQuery: '/api/settings/7',
      query: {},
      rawRequestUrl: '/api/settings/7',
      rawRequestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: '{"name":"n"}',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"name":"n"}',
      requestJson: { name: 'n' },
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
      responseJson: body,
      actorPersona: 'reader',
      actorTenant: 'tenant-a',
      actorRole: 'viewer',
      credentialFingerprint: 'fp-reader',
      usedHandles: [],
    }) as RecordedProveExchange

  for (const [status, outcome] of [
    [403, 'denied'],
    [404, 'not_found'],
  ] as const) {
    it(`a ${status} probe heads the hint with probe_${outcome} before the kernel's reason`, () => {
      const probe = exchange(status, { error: 'nope' })
      const served = probeServedFactOf(probe)
      assert.equal(served.served, false)
      const hint = rbacRejectHintHead('kernel reason', null, probe, '/api/settings/:id', served)
      assert.match(
        hint,
        new RegExp(
          `^probe_${outcome}: probe_outcome=${outcome} probe=POST /api/settings/:id status=${status} ` +
            'typedDenial=\\w+; kernel reason$',
        ),
      )
    })
  }

  it('a served probe without a premise gap keeps the kernel reason alone', () => {
    const probe = exchange(200, { id: 7, name: 'n' })
    const served = probeServedFactOf(probe)
    assert.equal(served.served, true)
    assert.equal(
      rbacRejectHintHead('kernel reason', null, probe, '/api/settings/:id', served),
      'kernel reason',
    )
  })
})
