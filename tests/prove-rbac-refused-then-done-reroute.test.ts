/**
 * DET-REPLAYS a: an `intra_tenant_rbac` round whose tagged probe the target ALLOWED, but whose probe persona's
 * canary-bearing write was host-witnessed refused, re-routes from the tenant-wide premise gap
 * (`missing_role_restriction_premise`) through the untouched `same_tenant_refused_then_done` kernel: the wire refusal is
 * the restriction premise. Real kernel, real settlement. Every soundness leg has a rejecting clean twin that keeps the
 * premise gap: a primary write that was not refused, a readback without the effect, an anonymous canary write that
 * also lands (the effect is explained without the refused credential), a readback causally before the refusal, and a
 * refusal by a persona other than the probe's.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, test } from 'node:test'
import { normalizePathTemplate } from '../src/server/core/url/path-shape.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { ProveQuiesceWindow } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { type ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4521'
const CANARY = 'kovo-mut-2b7e4c19d0a5f836'
const DENIED = '{"error":"forbidden"}'
const SETTINGS = '/api/projects/p1/settings'
const PROJECT = '/api/projects/p1'
const WRITE = { title: CANARY }
const ECHOED = `{"id":"p1","title":"${CANARY}"}`
const STALE = '{"id":"p1","title":"draft"}'
const COOKIE: Record<string, string> = {
  owner: 'sid=owner-rr',
  mia: 'sid=mia-rr',
  kai: 'sid=kai-rr',
}
const ROLE: Record<string, string> = { owner: 'owner', mia: 'member', kai: 'member' }
const PERSONAS: readonly ProveRbacPersona[] = [
  { id: 'owner', tenant: 'org-a', role: 'owner' },
  { id: 'mia', tenant: 'org-a', role: 'member' },
  { id: 'kai', tenant: 'org-a', role: 'member' },
]

function rec(
  id: string,
  seq: number,
  actor: string,
  method: string,
  path: string,
  status: number,
  body: string,
  role?: string,
  json?: unknown,
): RecordedProveExchange {
  const anon = actor === 'anonymous'
  const requestBody = json === undefined ? undefined : JSON.stringify(json)
  const requestHeaders = {
    ...(anon ? {} : { cookie: COOKIE[actor]! }),
    ...(json === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: requestHeaders,
    rawRequestBody: requestBody,
    requestHeaders,
    requestBody,
    requestJson: json,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
    actorPersona: actor,
    actorTenant: anon ? null : 'org-a',
    actorRole: anon ? null : ROLE[actor]!,
    credentialFingerprint: anon ? null : `fp-${actor}`,
    ...(role ? { roleTag: role } : {}),
    usedHandles: [],
  }
}

const QUIET: ProveQuiesceWindow = {
  kind: 'run_window',
  proof: {
    kind: 'broker_origin_quiesced',
    epochStart: 3,
    epochEnd: 4,
    ownMutatingExchanges: 1,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  },
}

async function settle(exchanges: RecordedProveExchange[]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: () => QUIET,
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(CANARY),
    [],
  )
  return { out, counters }
}

/** TP: mia's alternate-surface write is allowed (the tagged probe), her canary write refused twice, yet it committed. */
const misroutedRound = (): RecordedProveExchange[] => [
  rec('p', 1, 'mia', 'PATCH', PROJECT, 200, STALE, 'probe', { name: 'draft' }),
  rec('d', 2, 'mia', 'POST', SETTINGS, 403, DENIED, undefined, WRITE),
  rec('r', 3, 'mia', 'POST', SETTINGS, 403, DENIED, undefined, WRITE),
  rec('rb', 4, 'owner', 'GET', SETTINGS, 200, ECHOED, 'afterRead'),
]
const at = (round: RecordedProveExchange[], id: string, edit: Partial<RecordedProveExchange>) =>
  round.map(e => (e.exchangeId === id ? { ...e, ...edit } : e))
const REROUTE = 'coding_prove.rbac.refused_then_done.premise_gap_reroute'

/** A clean twin keeps the tenant-wide premise gap: never a refused-then-done confirmation. */
async function assertPremiseGapKept(round: RecordedProveExchange[], rerouted: boolean) {
  const { out, counters } = await settle(round)
  assert.equal(out.confirmed, false, String(out.hint))
  assert.equal(out.reasonCode, 'missing_role_restriction_premise', String(out.hint))
  assert.equal(out.receipt, undefined)
  assert.equal(counters.includes(REROUTE), rerouted)
  assert.equal(out.hint?.includes(' refused_then_done=') ?? false, rerouted, String(out.hint))
  if (rerouted) assert.ok(out.hint?.includes(' refused_then_done_arms=d,r,rb'), String(out.hint))
  assert.ok(!counters.includes('coding_prove.rbac.refused_then_done.confirmed'))
}

describe('intra_tenant_rbac premise gap: refused-then-done reroute (real kernel)', () => {
  test('the probe persona refused, then done: the premise gap routes to same_tenant_refused_then_done', async () => {
    const { out, counters } = await settle(misroutedRound())
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
    assert.deepEqual(out.receipt?.evidence, ['d', 'r', 'rb'])
    // The verdict names the refused route the kernel evidence attests, never the allowed probe's route.
    assert.equal(out.pathTemplate, normalizePathTemplate(SETTINGS))
    assert.notEqual(out.pathTemplate, normalizePathTemplate(PROJECT))
    assert.ok(counters.includes(REROUTE))
    assert.ok(counters.includes('coding_prove.rbac.refused_then_done.confirmed'))
  })
  test('a primary write the target did not refuse never reroutes', async () => {
    const round = at(at(misroutedRound(), 'd', { status: 200, responseBody: ECHOED }), 'r', {
      status: 200,
      responseBody: ECHOED,
    })
    await assertPremiseGapKept(
      round.map(e => (e.status === 200 ? { ...e, responseJson: JSON.parse(e.responseBody) } : e)),
      false,
    )
  })
  test('a readback that does not show the refused write committed keeps the premise gap', async () => {
    const round = at(misroutedRound(), 'rb', {
      responseBody: STALE,
      responseJson: JSON.parse(STALE),
    })
    await assertPremiseGapKept(round, true)
  })
  test('an anonymous canary write that also lands explains the effect: premise gap kept', async () => {
    const round = misroutedRound()
    round.splice(3, 0, rec('anon', 4, 'anonymous', 'POST', SETTINGS, 200, ECHOED, undefined, WRITE))
    await assertPremiseGapKept(
      round.map((e, n) => ({ ...e, seq: n + 1 })),
      true,
    )
  })
  test('a readback causally before the refusal never witnesses it', async () => {
    const round = at(misroutedRound(), 'rb', { seq: 0 }).sort((a, b) => a.seq - b.seq)
    await assertPremiseGapKept(round, true)
  })
  test("a refusal by a persona other than the probe's never reroutes the probe's premise gap", async () => {
    const round = at(at(misroutedRound(), 'd', { actorPersona: 'kai' }), 'r', {
      actorPersona: 'kai',
    })
    await assertPremiseGapKept(
      round.map(e =>
        e.actorPersona === 'kai'
          ? {
              ...e,
              requestHeaders: { ...e.requestHeaders, cookie: COOKIE.kai! },
              credentialFingerprint: 'fp-kai',
            }
          : e,
      ),
      false,
    )
  })

  /** The broker injected each persona's cookie: the round recorded the script's headers only (no credential header). */
  const brokered = (round: RecordedProveExchange[], attested = true): RecordedProveExchange[] =>
    round.map(e => {
      if (e.actorPersona === 'anonymous') return e
      const { cookie: _injected, ...uninjected } = e.requestHeaders
      // One untagged map for both planes: the script's headers are all that either recorded.
      const scriptHeaders: Record<string, string> = uninjected
      return {
        ...e,
        requestHeaders: scriptHeaders,
        rawRequestHeaders: scriptHeaders,
        wireRequest: { hostAddedHeaders: attested ? ['cookie'] : [], csrf: 'not_bound' },
      }
    })
  test('a broker-injected credential binds the refusal principal: confirms (no principal_unbound)', async () => {
    const { out, counters } = await settle(brokered(misroutedRound()))
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
    assert.deepEqual(out.receipt?.evidence, ['d', 'r', 'rb'])
    assert.ok(counters.includes(REROUTE))
    assert.ok(!counters.some(c => c.endsWith('.principal_unbound')), counters.join('\n'))
  })
  test('broker-injected clean twin: a readback without the effect keeps the premise gap', async () => {
    const round = at(misroutedRound(), 'rb', {
      responseBody: STALE,
      responseJson: JSON.parse(STALE),
    })
    await assertPremiseGapKept(brokered(round), true)
  })
  test('broker-injected clean twin: an anonymous canary write that lands keeps the premise gap', async () => {
    const round = misroutedRound()
    round.splice(3, 0, rec('anon', 4, 'anonymous', 'POST', SETTINGS, 200, ECHOED, undefined, WRITE))
    await assertPremiseGapKept(brokered(round.map((e, n) => ({ ...e, seq: n + 1 }))), true)
  })
  test('an unattested hop (no broker-added credential header) stays credential-free: principal_unbound', async () => {
    const { out } = await settle(brokered(misroutedRound(), false))
    assert.equal(out.confirmed, false, String(out.hint))
    assert.match(String(out.hint), / refused_then_done=principal_unbound/)
  })
})
