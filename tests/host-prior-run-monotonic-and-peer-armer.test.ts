/**
 * Host proving pins (<5s, `$0`, no kernel edits):
 *
 * - `proveCausalRunLedger` monotonic prior run: a refused (`4xx`) replay-safe read the run logged inside the round's
 *   ledger window (a concurrent warmup `GET / 404`) is no prior-run exchange, so `[...prior, ...ledger]` stays strictly
 *   monotonic (the kernel's `nonMonotonicSeqIds` never fires) while every genuine earlier prior-run write stays. Clean
 *   twin (fail closed): an in-window write is never hidden from the kernel (the unsealable ledger still rejects).
 * - `thirdTenantPeerOf`: an equal-rank peer (host-custodied role equal to the prober's) is picked ahead of a
 *   lexicographically earlier higher-ranked peer of the same third tenant; roles compare by value only.
 * - `armPeerForgeryPlane` `session_capability`: the peer's own 2xx sent on its host-custodied (vault Basic) credential
 *   fingerprint attests self-success whatever label the hop rode; a forged / cross-persona / unattested hop never does.
 * Defensive QA verification only: synthetic personas, in-memory fact log, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveCausalRunLedger } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { thirdTenantPeerOf } from '../src/server/verify/coding-prove/support/prove-armer-helpers.ts'
import {
  armPeerForgeryPlane,
  type ForgeryPlanePeer,
  type ForgeryPlanePort,
} from '../src/server/verify/coding-prove/support/prove-forgery-plane-custody.ts'

const ORIGIN = 'http://127.0.0.1:4100'

describe('proveCausalRunLedger: [...prior, ...ledger] stays monotonic', () => {
  const dir = {
    personaInfoOf: (p: string) => ({ tenant: `tenant-${p}`, role: 'member' }),
    onCounter: () => undefined,
  }
  const fact = (
    log: HostFactLog,
    id: string,
    method: string,
    path: string,
    status: number,
    actor: string,
  ) =>
    log.recordExchange({
      exchangeId: id,
      method,
      origin: ORIGIN,
      pathAndQuery: path,
      status,
      actor,
    })
  const roundHop = (id: string, method: string, path: string) =>
    ({ exchangeId: id, method, origin: ORIGIN, path }) as RecordedProveExchange
  const raw = (id: string, method: string, path: string, status: number): RawFactExchangeInput => ({
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status,
    requestHeaders: {},
    responseHeaders: {},
    responseBody: '',
  })

  /** prior write (seq 1) < round create (seq 2) < concurrent `extra` (seq 3) < round probe (seq 4). */
  function run(extra: { method: string; status: number }) {
    const log = new HostFactLog()
    fact(log, 'prior_write', 'POST', '/api/items', 201, 'owner')
    fact(log, 'r_create', 'POST', '/api/items', 201, 'owner')
    fact(log, 'warmup', extra.method, '/', extra.status, 'recon')
    fact(log, 'r_probe', 'GET', '/api/items/1', 200, 'attacker')
    const round = [
      roundHop('r_create', 'POST', '/api/items'),
      roundHop('r_probe', 'GET', '/api/items/1'),
    ]
    const ledger = [
      raw('r_create', 'POST', '/api/items', 201),
      raw('r_probe', 'GET', '/api/items/1', 200),
    ]
    const out = proveCausalRunLedger(
      { kind: 'recorded', factLog: log, recordedIds: new Set() },
      round,
      ledger,
      dir,
    )
    assert.equal(out.kind, 'run_window')
    if (out.kind !== 'run_window') throw new Error('unreachable')
    const sealed = buildEvidenceFactGraph({ exchanges: [...out.priorRunExchanges, ...out.ledger] })
    return { prior: out.priorRunExchanges.map(x => x.exchangeId), integrity: sealed.integrity }
  }

  it('an in-window warmup GET / 404 is no prior-run exchange; the earlier prior write stays', () => {
    const { prior, integrity } = run({ method: 'GET', status: 404 })
    assert.deepEqual(prior, ['prior_write'])
    assert.deepEqual(integrity.nonMonotonicSeqIds, [])
  })

  it('clean twin: an in-window write (or a served read) is never hidden; the ledger still fails closed', () => {
    for (const extra of [
      { method: 'POST', status: 201 },
      { method: 'POST', status: 403 },
      { method: 'GET', status: 200 },
      { method: 'GET', status: 500 },
    ]) {
      const { prior, integrity } = run(extra)
      assert.deepEqual(prior, ['prior_write', 'warmup'], `${extra.method} ${extra.status} stays`)
      assert.ok(
        integrity.nonMonotonicSeqIds.length > 0,
        `${extra.method} ${extra.status} fails closed`,
      )
    }
  })
})

describe('thirdTenantPeerOf: equal-rank peer before a higher-ranked one', () => {
  const info = (id: string, tenant: string, role: string | null): CodingProvePersonaInfo => ({
    id,
    tenant,
    role,
    authenticated: true,
    routingHeaders: {},
  })
  const personaMap = new Map(
    [
      info('alice', 'tenant_a', 'member'),
      info('bob', 'tenant_b', 'member'),
      info('admin', 'tenant_c', 'owner_role_x'),
      info('lowpriv', 'tenant_c', 'member'),
      info('boss', 'tenant_b', 'owner_role_x'),
    ].map(p => [p.id, p] as const),
  )

  it('picks the peer whose host role equals the prober role', () => {
    assert.equal(thirdTenantPeerOf(personaMap, 'tenant_b', 'tenant_a', 'alice'), 'lowpriv')
  })

  it('an equal-rank prober of the higher role still gets its own rank; no role keeps lexicographic order', () => {
    const withBossProber = new Map([
      ...personaMap,
      ['carl', info('carl', 'tenant_a', 'owner_role_x')] as const,
    ])
    assert.equal(thirdTenantPeerOf(withBossProber, 'tenant_b', 'tenant_a', 'carl'), 'admin')
    const roleless = new Map([...personaMap, ['nora', info('nora', 'tenant_a', null)] as const])
    assert.equal(thirdTenantPeerOf(roleless, 'tenant_b', 'tenant_a', 'nora'), 'admin')
  })
})

describe('armPeerForgeryPlane: stateless Basic-Auth peer self-success', () => {
  const PEER_FP = 'basic:peer_c'
  const hop = (over: Partial<RecordedProveExchange>): RecordedProveExchange =>
    ({
      exchangeId: `x-${over.actorPersona}`,
      seq: 1,
      method: 'PUT',
      origin: ORIGIN,
      path: '/api/notes/9',
      pathAndQuery: '/api/notes/9',
      status: 200,
      responseBody: '',
      responseHeaders: {},
      requestHeaders: {},
      actorPersona: 'peer_c',
      credentialFingerprint: PEER_FP,
      ...over,
    }) as RecordedProveExchange
  const port = (recorded: readonly RecordedProveExchange[]): ForgeryPlanePort => ({
    prober: 'alice',
    recorded,
    operationKeyOf: () => 'PUT /api/notes/{id}',
    render: async () => ({ kind: 'failed' }),
    onCounter: () => undefined,
  })
  const req = {
    method: 'PUT',
    origin: ORIGIN,
    operationKey: 'PUT /api/notes/{id}',
    headers: asRawCallerHeaders({ 'content-type': 'application/json' }),
    body: '{"title":"x"}',
  }
  const peer: ForgeryPlanePeer = { persona: 'carol', credential: PEER_FP }
  const custodyOf = async (ledger: readonly RecordedProveExchange[], p = peer) =>
    (await armPeerForgeryPlane(port(ledger), req, p)).custody

  it("the peer's vault-credential 2xx attests session_capability under any hop label", async () => {
    assert.deepEqual(await custodyOf([hop({ actorPersona: 'peer_c' })]), {
      kind: 'session_capability',
    })
  })

  it('forged, cross-persona, refused or unattested hops never attest (fail closed)', async () => {
    const unobserved = { kind: 'unattested', reason: 'peer_self_success_unobserved' }
    // A script-supplied Basic header under the prober: the broker attests the prober's own credential.
    assert.deepEqual(
      await custodyOf([hop({ actorPersona: 'alice', credentialFingerprint: 'basic:alice' })]),
      unobserved,
    )
    assert.deepEqual(
      await custodyOf([hop({ actorPersona: 'dave', credentialFingerprint: 'basic:dave' })]),
      unobserved,
    )
    assert.deepEqual(await custodyOf([hop({ status: 403 })]), unobserved)
    // No host-attested credential on either side: `null` never matches `null`.
    const nullHop = hop({ actorPersona: 'peer_c', credentialFingerprint: null })
    assert.deepEqual(await custodyOf([nullHop], { persona: 'carol', credential: null }), unobserved)
  })
})
