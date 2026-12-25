/**
 * Rung-1 (<5s, `$0`, no network) pins for the prove-host ergonomics + single-settlement contract:
 *   - canary-ranked `beforeRead`: an untagged write / delete readback prefers the earlier owner 2xx read echoing the
 *     bound victim canary (`coding_prove.before_read.canary_matched`);
 *   - frozen `kovo.state` in proving rounds (snapshot readable, writes round-local, explore file untouched);
 *   - the retired `kovo.matrix` is no sandbox member: a script calling it fails and sends nothing;
 *   - the `kovo.bind({ control })` alias reaches settlement, the deleted `guardAnchor` / `guardScope` keys fail closed
 *     as unknown, and no source guard ever binds a premise (0 FP over the real sealed `createProveHostKernel`).
 * Single settlement (a host-confirmed receipt persists via `persistHostConfirmedReceipt`) is pinned unmocked by
 * `tests/coding-swarm-seam-bridge.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { BoundKernel, IntraTenantRbacInput } from '../src/server/kernel/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  attestedPersonas,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'

const ORIGIN = 'http://127.0.0.1:9'
const CANARY = 'kovo_tc_c46canaryAAAAAAAAAAAAAAAAAAAAA'

const ex = (
  over: Partial<RecordedProveExchange> &
    Pick<RecordedProveExchange, 'exchangeId' | 'seq' | 'actorPersona'>,
): RecordedProveExchange => {
  const method = over.method ?? 'GET'
  const path = over.path ?? '/api/notes/n1'
  const responseJson = over.responseJson ?? {}
  return {
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(responseJson),
    responseJson,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${over.actorPersona}`,
    usedHandles: [],
    ...over,
  } as RecordedProveExchange
}

describe('tenancy: canary-ranked beforeRead', () => {
  const echo = ex({
    exchangeId: 'echo',
    seq: 1,
    actorPersona: 'org_a',
    responseJson: { id: 'n1', ownerId: 'u-7', body: CANARY },
  })
  const unrelated = ex({
    exchangeId: 'other',
    seq: 2,
    actorPersona: 'org_a',
    path: '/api/profile',
    responseJson: { id: 'u-7' },
  })
  const probe = ex({
    exchangeId: 'probe',
    seq: 3,
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
    method: 'PUT',
    path: '/api/notes/n1/content',
    roleTag: 'probe',
  })
  const all = [echo, unrelated, probe]

  it('write mode prefers the earlier owner 2xx read echoing the canary over the latest read', () => {
    const write = selectOwnerReadbacks(all, probe, 'tenant-a', { mode: 'write', canary: CANARY })
    assert.equal(write.beforeRead, echo)
    assert.equal(write.beforeReadBasis, 'canary')
    // Read mode (and a write with no seed canary) keeps the chronological fallback.
    const read = selectOwnerReadbacks(all, probe, 'tenant-a', { mode: 'read', canary: CANARY })
    assert.equal(read.beforeRead, unrelated)
    assert.equal(read.beforeReadBasis, 'latest')
    // An explicit beforeRead tag still wins.
    const tagged = { ...unrelated, roleTag: 'beforeRead' }
    const t = selectOwnerReadbacks([echo, tagged, probe], probe, 'tenant-a', {
      mode: 'delete',
      canary: CANARY,
    })
    assert.equal(t.beforeReadBasis, 'tagged')
  })
})

/** A proving host over a stub broker: every request answers 200 JSON echoing persona + query. */
function stubHost(counters: Map<string, number>) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'c46-ergonomics',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'owner', tenant: 't-a', role: 'owner', authenticated: true, routingHeaders: {} },
      { id: 'member', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
    send: async (persona: string, req: RuntimeHttpRequest) => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ persona, url: req.url }),
    }),
  })
}

describe('sandbox: frozen kovo.state and the retired kovo.matrix', () => {
  it('a proving round reads the frozen snapshot; its writes stay round-local', async () => {
    const counters = new Map<string, number>()
    const out = await stubHost(counters).runProofScript({
      oracle: 'tenancy_canary',
      script:
        "console.log(JSON.stringify(kovo.state.get('cursor')), JSON.stringify(kovo.state.keys()))\n" +
        "kovo.state.set('seen', kovo.round); console.log(JSON.stringify(kovo.state.all()))",
      stateSnapshot: Object.freeze({ cursor: { page: 3 } }),
    })
    assert.equal(out.confirmed, false)
    assert.notEqual(out.errorClass, 'script_error', JSON.stringify(out))
    assert.deepEqual(out.console?.round1, [
      '{"page":3} ["cursor"]',
      '{"cursor":{"page":3},"seen":1}',
    ])
    assert.equal(counters.get('coding_prove.state.round_local_writes'), 1)
  })

  it('kovo.matrix is no sandbox member: a script calling it fails and sends nothing', async () => {
    const counters = new Map<string, number>()
    const host = stubHost(counters)
    const out = await host.runExploreScript({
      script: `return await kovo.matrix({ template: { url: '/api/x' }, owner: 'owner' })`,
    })
    assert.equal(out.ok, false)
    assert.match(out.error?.message ?? '', /Property 'matrix' does not exist/)
    assert.equal(out.exchanges.length, 0)
  })
})

describe('RBAC: no source guard binds a premise; kovo.bind guard keys are unknown', () => {
  const personas = [
    { id: 'owner', tenant: 'tenant-a', role: 'owner' },
    { id: 'member', tenant: 'tenant-a', role: 'member' },
  ]
  const team = (id: string, persona: string, seq: number, roleTag?: string) =>
    ex({
      exchangeId: id,
      seq,
      actorPersona: persona,
      method: 'PATCH',
      path: '/api/teams/42',
      responseJson: { id: '42' },
      ...(roleTag ? { roleTag } : {}),
    })
  const exchanges = () => [
    team('c', 'owner', 1, 'privilegedControl'),
    team('p', 'member', 2, 'probe'),
  ]

  async function settle() {
    let seen: IntraTenantRbacInput | undefined
    // The real sealed kernel behind a pass-through recorder of the premise the host hands it (zero stubbed verdicts).
    const real = createProveHostKernel()
    const kernel: BoundKernel = {
      ...real,
      evaluateIntraTenantRbac: i => {
        seen = i
        return real.evaluateIntraTenantRbac(i)
      },
    }
    const out = await settleProveIntraTenantRbac(
      {
        kernel,
        personas,
        personaInfoOf: p => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
        ensureAnonControl: async () => undefined,
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: () => undefined,
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        factLogSeqOf: () => null,
        memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
      },
      exchanges(),
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      undefined,
      [],
    )
    return { out, premise: seen?.premise ?? null, kernelCalled: seen !== undefined }
  }

  it('no route guard auto-resolves: the real kernel settles the premise-less round (0 FP)', async () => {
    const none = await settle()
    assert.equal(none.out.confirmed, false)
    assert.equal(none.kernelCalled, true)
    assert.equal(none.premise, null)
  })

  it('kovo.bind control alias binds; the deleted guard keys are unknown', () => {
    const rows = [
      ex({
        exchangeId: 'a',
        seq: 1,
        actorPersona: 'owner',
        responseJson: { data: [{ id: 'obj-9' }] },
      }),
      ex({ exchangeId: 'b', seq: 2, actorPersona: 'member' }),
    ]
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, rows, { control: { exchangeId: 'b' } })
    assert.equal(rows[1]!.roleTag, 'control')
    for (const key of ['guardAnchor', 'guardScope'])
      assert.throws(
        () => applyProveBindCall(bindings, rows, { [key]: 'target' }),
        new RegExp(`unknown key\\(s\\): ${key}`),
      )
  })
})
