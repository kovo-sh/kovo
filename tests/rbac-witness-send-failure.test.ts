/**
 * A host-brokered role-witness read whose send fails (real 127.0.0.1 server, real kernel, no LLM):
 *   (1) a read that only arms the NEXT round never ends this round's settlement: a refused-then-done sequence beside the
 *       allowed probe still confirms, its clean twin still rejects on the premise gap, and a failed control send of this
 *       round still ends it;
 *   (2) a send that was reset or lapsed its budget recorded no evidence, so a later round of the run sends it again,
 *       while an answered one stays spent.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { NO_FRAMING_HEADERS } from '../src/server/core/http/framing-headers.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { LiveDynamicDenialWitness } from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import {
  brokerPreProbeParentWitness,
  corroborateSingleSoftDenial,
  ensurePreProbeRoleWitness,
  replayReadAsOwner,
  type ReplayPurpose,
} from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import {
  newRoleWitnessAttempts,
  type RoleWitnessAttempts,
} from '../src/server/verify/coding-prove/choreography/role-witness-attempts.ts'
import type { ProveQuiesceWindow } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  ProveHttpTransportError,
  proveSendFailureOf,
} from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'

const TENANT = 'tenant-a'
const JSON_HDR = { 'content-type': 'application/json' }
const DENIED = '{"error":"forbidden"}'
const COLLECTION = '/api/orgs/101/items'
const ITEM = `${COLLECTION}/it_7`

type BoundPort = Extract<RbacMemberAlivePort, { readonly kind: 'bound' }>
/** What the server does to one request: answer it, destroy its socket, or never answer. */
type Fate = 'answer' | 'reset' | 'hang'

/** A loopback app (the owner is served, the member refused) behind a port that fails exactly as the host's sends do. */
async function startApp(
  t: TestContext,
  fateOf: (n: number, path: string) => Fate,
  listing: () => unknown = () => ({ items: [{ id: 'it_7' }] }),
) {
  const hits: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const who = String(req.headers['x-persona'])
    const path = req.url ?? '/'
    const fate = fateOf(hits.push(`${who} ${path}`), path)
    if (fate === 'reset') return void req.socket.destroy()
    if (fate === 'hang') return
    res.writeHead(who === 'owner' ? 200 : 403, JSON_HDR)
    res.end(who === 'owner' ? JSON.stringify(listing()) : DENIED)
  })
  const port = (budgetMs = 5_000): BoundPort => ({
    kind: 'bound',
    budgetMs: () => budgetMs,
    send: async (req, signal): Promise<RecordedRequestExchange> => {
      const headers = { 'x-persona': req.credKey }
      const res = await fetch(`${origin}${req.pathAndQuery}`, { headers, signal }).catch(err => {
        throw proveSendFailureOf(err, 'http')
      })
      return {
        exchangeId: `sent-${hits.length}`,
        origin,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: res.status,
        responseHeaders: JSON_HDR,
        responseBody: await res.text(),
        timestampMs: hits.length,
      }
    },
  })
  return { origin, hits, port }
}

describe('(1) a failed next-round arm beside a confirmable refused-then-done sequence', () => {
  const MARKER = 'kovo-mut-2b7e4c19d0a5f836'
  const SETTINGS = '/api/orgs/101/settings'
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
  const persona = (id: string) => ({
    id,
    tenant: id === 'anonymous' ? null : TENANT,
    role: id === 'anonymous' ? null : id,
  })

  async function settle(
    t: TestContext,
    readback: string,
    over: { fate?: (path: string) => Fate; anonControl?: () => Promise<undefined> } = {},
  ) {
    const app = await startApp(t, (_n, path) => (over.fate ?? (() => 'reset'))(path))
    const hop = (
      exchangeId: string,
      seq: number,
      actor: string,
      method: string,
      pathAndQuery: string,
      status: number,
      responseBody: string,
      roleTag?: string,
    ): RecordedProveExchange => {
      const json = method === 'POST' ? { title: MARKER } : undefined
      const requestBody = json && JSON.stringify(json)
      const requestHeaders = { cookie: `sid=${actor}-rr`, ...(json ? JSON_HDR : {}) }
      const url = new URL(pathAndQuery, app.origin)
      return {
        exchangeId,
        seq,
        origin: app.origin,
        method,
        path: url.pathname,
        pathAndQuery,
        query: Object.fromEntries(url.searchParams),
        rawRequestUrl: url.href,
        rawRequestHeaders: requestHeaders,
        rawRequestBody: requestBody,
        requestHeaders,
        requestBody,
        requestJson: json,
        status,
        responseHeaders: JSON_HDR,
        responseBody,
        responseJson: JSON.parse(responseBody),
        actorPersona: actor,
        actorTenant: TENANT,
        actorRole: actor,
        credentialFingerprint: `fp-${actor}`,
        usedHandles: [],
        ...(roleTag ? { roleTag } : {}),
      }
    }
    const counters: string[] = []
    const out = await settleProveIntraTenantRbac(
      {
        kernel: createKernel(),
        personas: [persona('owner'), persona('member')],
        personaInfoOf: persona,
        credentialFingerprintOf: p => `fp-${p}`,
        roleWitnesses: createRoleWitnessPort(new LiveRoleDenialLedger({ custodyOf: () => [] })),
        ensureAnonControl: over.anonControl ?? (async () => undefined),
        kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
        onCounter: name => void counters.push(name),
        hostOrder: () => ({ sentOrder: null, doneOrder: null }),
        factLogSeqOf: () => null,
        memberAlive: app.port(),
        smallDomainK6: NO_SMALL_DOMAIN_K6,
        wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
        armIdentityOf: NO_ARM_IDENTITY,
        originQuiesce: () => QUIET,
      },
      [
        hop('list', 1, 'member', 'GET', COLLECTION, 403, DENIED),
        hop('p', 2, 'member', 'GET', `${ITEM}?view=full`, 200, '{"id":"it_7"}', 'probe'),
        hop('d', 3, 'member', 'POST', SETTINGS, 403, DENIED),
        hop('r', 4, 'member', 'POST', SETTINGS, 403, DENIED),
        hop('rb', 5, 'owner', 'GET', SETTINGS, 200, readback, 'afterRead'),
      ],
      { oracle: 'intra_tenant_rbac', script: '' },
      undefined,
      markerMintForTest(MARKER),
      [],
    )
    return { out, hits: app.hits, failed: counters.filter(c => c.endsWith('.send_failed')) }
  }

  const COMMITTED = JSON.stringify({ id: 's1', title: MARKER })
  const FRAMING_FAILED = 'coding_prove.auto_armer.rbac_witness.send_failed'
  const PARENT_FAILED = 'coding_prove.auto_armer.rbac_parent_witness.send_failed'
  const GATE_FAILED = 'coding_prove.rbac.collection_gate_owner_replay.send_failed'

  test('only the parent-collection read is reset: the refused write that committed still confirms', async t => {
    const { out, failed } = await settle(t, COMMITTED, {
      fate: path => (path.startsWith(`${COLLECTION}?`) || path === COLLECTION ? 'reset' : 'answer'),
    })
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
    assert.ok(failed.includes(PARENT_FAILED), failed.join('\n'))
    assert.ok(!failed.includes(FRAMING_FAILED), failed.join('\n'))
  })

  test('TP twin: every next-round read is reset, each is counted, and the committed refused write confirms', async t => {
    const { out, failed, hits } = await settle(t, COMMITTED)
    assert.equal(out.confirmed, true, String(out.hint))
    assert.deepEqual(failed, [FRAMING_FAILED, PARENT_FAILED, GATE_FAILED], hits.join('\n'))
  })

  test('clean twin: the refused write never committed, so the round rejects on its premise gap (0 FP)', async t => {
    const { out, failed } = await settle(t, '{"id":"s1","title":"draft"}')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', String(out.hint))
    assert.ok(failed.includes(PARENT_FAILED), failed.join('\n'))
  })

  test("a failed send of this round's own control still ends the settlement unconfirmed", async t => {
    const reset = new ProveHttpTransportError('socket hang up', 'ECONNRESET')
    const anonControl = () => Promise.reject(reset)
    await assert.rejects(settle(t, COMMITTED, { anonControl }), reset)
  })
})

describe('(2) an unanswered witness read is sent again by a later round of the run', () => {
  type Attempt = (
    attempts: RoleWitnessAttempts,
    origin: string,
    port: BoundPort,
  ) => Promise<{ readonly kind: string }>
  const probeOn = (origin: string, pathAndQuery: string) => ({
    origin,
    method: 'GET',
    path: ITEM,
    pathAndQuery,
    actorPersona: 'member',
    status: 200,
    responseHeaders: JSON_HDR,
  })
  const ownerRoute = {
    memberExchange: { persona: 'viewer', method: 'GET', pathAndQuery: '/api/invoices' },
    ownerExchange: { persona: 'owner', method: 'GET', pathAndQuery: '/api/invoices', status: 200 },
  } as unknown as LiveDynamicDenialWitness
  const replay =
    (purpose: ReplayPurpose): Attempt =>
    (attempts, origin, port) => {
      const read = { pathAndQuery: COLLECTION, framingHeaders: NO_FRAMING_HEADERS }
      return replayReadAsOwner({ attempts, port, origin, owner: 'owner', read, purpose })
    }
  const pairInput = { observedIdsOf: () => new Set<never>(), onCounter: () => {} }

  const CASES: readonly [name: string, attempt: Attempt, landed: string, spent: string][] = [
    [
      'read-framing pair',
      (attempts, origin, port) =>
        ensurePreProbeRoleWitness({
          ...pairInput,
          probe: probeOn(origin, `${ITEM}?view=full`),
          unresolved: 'read_premise_no_same_handler_denial',
          witnesses: [],
          ownerCredKey: 'owner',
          attempts,
          port,
        }),
      'brokered',
      'not_armed',
    ],
    [
      'soft-denial corroboration',
      (attempts, origin, port) =>
        corroborateSingleSoftDenial({
          attempts,
          port,
          witnesses: [ownerRoute],
          probe: probeOn(origin, ITEM),
          tenant: TENANT,
          outranks: p => p === 'owner',
        }),
      'sent',
      'skipped',
    ],
    ['owner replay', replay({ kind: 'outcome' }), 'sent', 'already_replayed'],
  ]
  for (const [name, attempt, landed, spent] of CASES)
    for (const fate of ['reset', 'hang'] as const)
      test(`${name}: ${fate} once, then answered, then never re-sent`, async t => {
        const { origin, hits, port } = await startApp(t, n => (n === 1 ? fate : 'answer'))
        const attempts = newRoleWitnessAttempts()
        if (fate === 'reset')
          await assert.rejects(attempt(attempts, origin, port()), ProveHttpTransportError)
        else assert.equal((await attempt(attempts, origin, port(100))).kind, 'budget_exhausted')
        assert.equal((await attempt(attempts, origin, port())).kind, landed)
        const answered = hits.length
        assert.equal((await attempt(attempts, origin, port())).kind, spent)
        assert.equal(hits.length, answered)
      })

  test("a pair whose member read is reset is sent again, and so is a round's own pre-probe pair", async t => {
    const { origin, hits, port } = await startApp(t, n => (n === 2 ? 'reset' : 'answer'))
    const attempts = newRoleWitnessAttempts()
    const roundPairs = new Set<string>()
    const preProbe = () =>
      brokerPreProbeParentWitness({
        ...pairInput,
        probe: probeOn(origin, ITEM),
        ownerCredKeyOf: () => 'owner',
        attempts,
        port: port(),
        roundPairs,
      })
    await assert.rejects(preProbe(), ProveHttpTransportError)
    assert.deepEqual([attempts.pairs.size, roundPairs.size], [0, 0])
    assert.equal((await preProbe()).kind, 'brokered')
    assert.deepEqual(await preProbe(), { kind: 'not_armed', reason: 'already_attempted' })
    assert.equal(hits.length, 4)
  })

  test('a reset listing refresh keeps the served listing and is spent only once answered', async t => {
    const items = [{ id: 'it_1' }]
    const { origin, hits, port } = await startApp(
      t,
      n => (n === 2 ? 'reset' : 'answer'),
      () => ({ items }),
    )
    const attempts = newRoleWitnessAttempts()
    const lists = (itemId: string) =>
      replay({ kind: 'lists_item', itemId })(attempts, origin, port())
    assert.equal((await lists('it_1')).kind, 'sent')
    await assert.rejects(lists('it_7'), ProveHttpTransportError)
    assert.equal((await lists('it_1')).kind, 'already_replayed')
    assert.equal((await lists('it_7')).kind, 'sent')
    assert.equal((await lists('it_7')).kind, 'already_replayed')
    assert.equal(hits.length, 3)
  })
})
