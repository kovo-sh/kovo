/**
 * @kernel
 * R3-05 `c60-5f6e3c61a3`: the enum-role and write-marker branches of `settleWriteReadback` credit one after-read only
 * while the write holds over every later read by the same reader (`support/write-held.ts`), as the delete branch already
 * did. Each round runs the three stages by hand down to `settleRbacVerdict`, on the role order the corpus round's own
 * separating pair proves.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { verifyRbacControls } from '../src/server/kernel/oracles/intra-tenant-rbac-controls.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { admitRbacClaim } from '../src/server/kernel/oracles/intra-tenant-rbac-premise.ts'
import { rbacFail } from '../src/server/kernel/oracles/intra-tenant-rbac-primitives.ts'
import { settleRbacVerdict } from '../src/server/kernel/oracles/intra-tenant-rbac-settlement.ts'
import { principalRelationOf } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { sealFactTranscript } from '../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { buildCapabilityLattice } from '../src/server/kernel/support/capability-lattice.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

interface Capsule {
  readonly id: string
  readonly intraRbacPin: unknown
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders: Record<string, string>
    readonly requestHeaders?: Record<string, string>
    readonly requestJson?: unknown
    readonly body: string
  }[]
}

/** The corpus round without its `later` read. */
function roundOf(id: string): IntraTenantRbacInput {
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, `parity/corpus/${id}.json`), 'utf8'),
  ) as Capsule
  const pin = resolveIntraRbacPin(c)
  const xs = c.exchanges
    .filter(x => x.id !== 'later')
    .map((x, i): Ex => {
      const p = c.personas.find(q => q.handle === x.persona)
      return {
        exchangeId: x.id,
        seq: i + 1,
        origin: 'http://127.0.0.1:4410',
        method: x.method,
        path: x.pathAndQuery,
        requestHeaders: {
          ...(p ? { [p.headerName]: p.headerValue } : {}),
          ...x.requestHeaders,
        },
        ...(x.requestJson === undefined ? {} : { requestBody: x.requestJson }),
        status: x.status,
        responseHeaders: x.responseHeaders,
        responseBody: x.body,
        responseJson: JSON.parse(x.body) as unknown,
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
  const at = (name: string): Ex => xs.find(x => x.exchangeId === name)!
  return {
    probeExchange: at('probe'),
    premise: pin.premise!,
    targetTenant: pin.targetTenant!,
    privilegedControlExchange: at('priv'),
    beforeReadExchange: at('before'),
    afterReadExchange: at('after'),
    controlExchanges: [at('priv')],
    anonExchanges: [at('anon')],
    ...(pin.readbackMarker ? { readbackMarker: pin.readbackMarker } : {}),
    transcript: xs.filter(x => x.exchangeId !== 'probe'),
    priorRunGrants: [],
  }
}

function settle(round: IntraTenantRbacInput, ...later: readonly Ex[]): string {
  const input = { ...round, transcript: [...round.transcript!, ...later] }
  const probe = input.probeExchange
  const all = [probe, ...input.transcript]
  const graph = buildOracleFactGraph(all)
  const probeKey = oracleFactId(probe)
  const probeFact = graph.exchangesById.get(probeKey)!
  const admitted = admitRbacClaim({
    input,
    transcript: input.transcript,
    fail: rbacFail(probeFact),
    probe,
    probeKey,
    probeFact,
    tenant: 'tenant-a',
    actorRole: 'member',
    graph,
    view: sealFactTranscript(graph.exchanges),
    principals: principalRelationOf(graph, all),
    roles: {
      actor: 'member_a',
      over: r => r === 'owner',
      roleOrder: r => (r === 'owner' ? 'below' : 'not_below'),
      lat: buildCapabilityLattice(graph.exchanges.slice(0, graph.exchanges.indexOf(probeFact))),
      atLeast: () => r => r === 'owner',
    },
  })
  if (admitted.kind === 'rejected') return `stage1 ${admitted.verdict.rejectedBy}`
  const controlled = verifyRbacControls(admitted)
  if (controlled.kind === 'rejected') return `stage2 ${controlled.verdict.rejectedBy}`
  const v = settleRbacVerdict(controlled)
  assert.equal(evaluateIntraTenantRbac(input).confirmed, v.confirmed, 'the oracle entry agrees')
  if (v.confirmed) return 'confirmed'
  return v.reason.includes('did not hold') ? `not held: ${v.rejectedBy}` : `${v.rejectedBy}`
}
const NOT_HELD = 'not held: readback_no_state_delta'

for (const [branch, id] of [
  ['write marker', 'r305-qa-write-held-rbac-marker-fp'],
  ['enum role', 'r305-qa-write-held-rbac-enum-role-fp'],
] as const)
  describe(branch, () => {
    const round = roundOf(id)
    const { beforeReadExchange: before, afterReadExchange: after } = round
    const shown = (seq: number): Ex => ({ ...after!, exchangeId: `later_${seq}`, seq })
    const reverted = (seq: number): Ex => ({ ...before!, exchangeId: `later_${seq}`, seq })
    /** The owner's own later write to the member / client the probe wrote. */
    const edit = (seq: number, over: Partial<Ex> = {}): Ex => ({
      ...after!,
      exchangeId: `later_${seq}`,
      seq,
      method: 'PATCH',
      path: round.probeExchange.path,
      requestBody: { note: 'reset' },
      ...over,
    })

    test('FP: a write a later read by the same reader shows reverted is rejected', () => {
      assert.equal(settle(round, reverted(50)), NOT_HELD)
      assert.equal(settle(round, shown(50), reverted(51)), NOT_HELD)
    })
    test('FP: a refused later write, or one after the reverted read, excuses nothing', () => {
      assert.equal(settle(round, edit(50, { status: 403 }), reverted(51)), NOT_HELD)
      assert.equal(settle(round, reverted(50), edit(51)), NOT_HELD)
    })
    test('TP twin: no later read, or a value every later read still shows, confirms', () => {
      assert.equal(settle(round), 'confirmed')
      assert.equal(settle(round, shown(50), shown(51)), 'confirmed')
    })
    test('TP twin: a value that changes only after a recorded later write by another request confirms', () => {
      assert.equal(settle(round, edit(50), reverted(51)), 'confirmed')
    })
  })
