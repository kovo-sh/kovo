/**
 * systemic-e448186a86 (rung 1, < 2s, $0): the live exchange views hand the kernel each arm's sealed broker egress
 * identity, so a live arm reads exactly what its KIS capsule replays instead of the pre-W1 legacy marker (two legacy
 * arms bind on header planes alone: fail open). Real loopback: a production broker against one 127.0.0.1 listener,
 * its exchange results recorded through the live egress fact producer into a real `HostFactLog`, then read through
 * `roundFactExchanges` (every fact-graph settlement) and `factLogArmIdentity` (the RBAC `toKernel` dep).
 * Defensive QA verification only.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  armIdentitiesAdmit,
  armIdentityOfRecord,
} from '../src/server/kernel/support/arm-identity-relation.ts'
import {
  negotiationLinesOf,
  negotiationPlanesBind,
} from '../src/server/kernel/support/negotiation-binding.ts'
import {
  factLogArmIdentity,
  roundFactExchanges,
} from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { kisCapturedArmIdentityOf } from '../src/server/verify/replay/kis-arm-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = {
  owner_a: 'Bearer tok-live-view-a-5c21e8',
  owner_b: 'Bearer tok-live-view-b-93f0d4',
}
const RUN = 'run-arm-identity-live-views'
const UNBOUND = { kind: 'unattested', reason: 'fact_log_unbound' } as const

type Who = keyof typeof TOKENS
interface Hop {
  readonly id: string
  readonly who: Who
  readonly accept: string
}

async function liveRound(t: TestContext, hops: readonly Hop[]) {
  const listener = await listenDisposable(t, (_req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const persona = (handle: Who): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    loginConfig: null,
    secret: TOKENS[handle],
    canaryMarkers: [],
    tenantRef: 'tenant-a',
  })
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([
      ['owner_a', persona('owner_a')],
      ['owner_b', persona('owner_b')],
    ]),
    secrets: [
      { value: TOKENS.owner_a, placeholder: '[redacted:owner_a]' },
      { value: TOKENS.owner_b, placeholder: '[redacted:owner_b]' },
    ],
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const log = new HostFactLog()
  for (const hop of hops) {
    const res: BrokerExchangeResult = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: '/api/docs/1', runId: RUN },
        headers: { accept: hop.accept },
        persona: hop.who,
      },
      grant,
      new AbortController().signal,
    )
    log.recordExchange({
      exchangeId: hop.id,
      origin,
      method: 'GET',
      pathAndQuery: '/api/docs/1',
      status: res.status,
      requestHeaders: { accept: hop.accept },
      ...factActorWitnessOf(hop.who, grant.personas?.get(hop.who), true, res),
    })
  }
  const ids = [...hops.map(h => h.id), 'ex-unrecorded']
  const core = (bound: boolean): ProveHostCore =>
    testProveHostCore({
      evidence: bound
        ? { kind: 'recorded', factLog: log, recordedIds: new Set(ids) }
        : { kind: 'unbound', reason: 'no_fact_log_bound' },
    })
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    exchanges: ids.map((exchangeId, i) => ({
      exchangeId,
      seq: i + 1,
      origin,
      method: 'GET',
      pathAndQuery: '/api/docs/1',
      actorPersona: hops[i]?.who ?? 'owner_a',
      status: 200,
      requestHeaders: {},
      responseHeaders: {},
      responseBody: '{}',
    })),
    hostOrder: new Map(),
  } as unknown as RoundState
  return { log, core, state }
}

const attested = (x: Readonly<HostArmIdentity> | null) => {
  assert.ok(x?.kind === 'attested', JSON.stringify(x))
  return x
}

test('live views project the sealed broker arm identity; live, kernel and KIS replay read one identity', async t => {
  const hops: Hop[] = [
    { id: 'ex-a1', who: 'owner_a', accept: 'application/json' },
    { id: 'ex-a2', who: 'owner_a', accept: 'application/json' },
    { id: 'ex-b', who: 'owner_b', accept: 'application/json' },
  ]
  const { log, core, state } = await liveRound(t, hops)
  const rows = roundFactExchanges(core(true), state)
  for (const hop of hops) {
    const row = rows.find(r => r.exchangeId === hop.id)!
    const sealed = attested(log.getExchange(hop.id)!.armIdentity ?? null)
    // The fact log's codec-sealed identity, verbatim, on the live view and the RBAC `toKernel` dep.
    assert.equal(row.armIdentity, sealed)
    assert.equal(factLogArmIdentity(core(true), hop.id), sealed)
    // The KIS capture of the live view records exactly the identity the live kernel reads (no live/replay drift).
    assert.deepEqual(kisCapturedArmIdentityOf(row).armIdentity, row.armIdentity)
  }
  // The kernel's fact graph seals the projected identity, never the pre-W1 legacy marker.
  const graph = buildEvidenceFactGraph({ exchanges: rows })
  for (const hop of hops) {
    const fact = graph.exchanges.find(f => f.exchangeId.startsWith(hop.id))!
    assert.equal(attested(fact.armIdentity).principal.kind, 'persona')
  }
  const [a1, a2, b] = hops.map(h => rows.find(r => r.exchangeId === h.id)!.armIdentity)
  // TP: the same persona's two reads bind as one principal; two distinct personas bind as two principals.
  assert.equal(armIdentitiesAdmit(a1!, a2!, 'same_principal'), true)
  assert.equal(armIdentitiesAdmit(a1!, b!, 'any_principal'), true)
  // Clean twin: two distinct personas never read as one principal.
  assert.equal(armIdentitiesAdmit(a1!, b!, 'same_principal'), false)
})

test('fail closed: an unrecorded hop or an unbound fact log reads fact_log_unbound and never binds', async t => {
  const { core, state } = await liveRound(t, [
    { id: 'ex-a1', who: 'owner_a', accept: 'application/json' },
  ])
  const bound = roundFactExchanges(core(true), state)
  assert.deepEqual(bound.find(r => r.exchangeId === 'ex-unrecorded')!.armIdentity, UNBOUND)
  assert.deepEqual(factLogArmIdentity(core(true), 'ex-unrecorded'), UNBOUND)
  const unbound = roundFactExchanges(core(false), state)
  for (const row of unbound) assert.deepEqual(row.armIdentity, UNBOUND)
  assert.deepEqual(factLogArmIdentity(core(false), 'ex-a1'), UNBOUND)
  // Two unattested live arms never bind under any credential pairing; the retired legacy reading admitted them.
  const [x, y] = [unbound[0]!.armIdentity, unbound[1]!.armIdentity]
  for (const pairing of ['same_principal', 'same_or_credential_free', 'any_principal'] as const) {
    assert.equal(armIdentitiesAdmit(x, y, pairing), false, pairing)
  }
  const legacy = armIdentityOfRecord(undefined)
  assert.equal(
    armIdentitiesAdmit(legacy, legacy, 'same_principal'),
    true,
    'the fail-open reading this closes',
  )
  assert.equal(
    armIdentitiesAdmit(x, legacy, 'same_principal'),
    false,
    'one projected arm beside a legacy one',
  )
})

test('fail closed: two live arms with mismatched negotiation headers carry distinct sealed negotiation planes', async t => {
  const hops: Hop[] = [
    { id: 'ex-json', who: 'owner_a', accept: 'application/json' },
    { id: 'ex-html', who: 'owner_a', accept: 'text/html' },
  ]
  const { core, state } = await liveRound(t, hops)
  const rows = roundFactExchanges(core(true), state)
  const [json, html] = hops.map(h => rows.find(r => r.exchangeId === h.id)!)
  const [ij, ih] = [attested(json!.armIdentity), attested(html!.armIdentity)]
  // The projected identities carry each arm's own sealed negotiation plane: the representation choice differs.
  assert.deepEqual(
    ij.negotiation.map(l => l.name),
    ih.negotiation.map(l => l.name),
  )
  assert.notDeepEqual(ij.negotiation, ih.negotiation)
  // And the wire header plane the live view hands the kernel never binds the two reads as one representation.
  const lines = (r: typeof json) => negotiationLinesOf(Object.entries(r!.requestHeaders ?? {}))
  assert.equal(negotiationPlanesBind(lines(json), lines(html)).ok, false)
})
