/**
 * Rung 1 (real loopback, real prove host, real kernel): what a planted adapter round stands on once its settlement named
 * the probe. The host sends its own requests after the probe; over GraphQL each of them is a `POST` to the probe's own
 * route, and none is a write the script sent.
 *   - the round stands as an open policy, sealed on the viewer's own served probe (`pmr-f1d8025153fa`);
 *   - the host's decoy read never turns that into `post_probe_mutation_before_settlement` (`pmr-7accf3c47a66`);
 *   - a write the script may have sent after its probe is still caught.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  HostHop,
  withHostHop,
  type HostHopSpan,
} from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adjudicatedProbeMutationOf } from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { adjudicateRoundProbe } from '../src/server/verify/coding-prove/prove-round-probe.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'viewer', tenant: 'tenant-b', role: 'member', token: 'viewer-session-8e04a2f61c' },
  { handle: 'outsider', tenant: 'tenant-c', role: 'member', token: 'outsider-session-1f6d3b8a07' },
]
const DOC = 'doc-7c1e90ab42'
const OWN = 'doc-51d0c2e7b9'

interface GraphqlCall {
  readonly query: string
  readonly variables: Readonly<Record<string, string>>
}

/** A pass issued to the viewer opens every document (the leak); `passes` lists each pass a read was sent with. */
function graphqlDocs(passes: string[]) {
  const issued = new Set<string>()
  let memo = 'plan'
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'login' }]
    if (method !== 'POST' || url.pathname !== '/graphql') return [404, { error: 'not_found' }]
    const { query, variables } = json as unknown as GraphqlCall
    if (query.includes('issuePass')) {
      const pass = randomUUID()
      issued.add(pass)
      return [200, { data: { issuePass: pass } }]
    }
    if (query.includes('saveDoc')) {
      if (actor !== 'owner') return [403, { error: 'denied' }]
      memo = String(variables['memo'])
      return [200, { data: { saveDoc: true } }]
    }
    const pass = String(variables['pass'])
    passes.push(pass)
    if (actor !== 'viewer' || !issued.has(pass)) return [403, { error: 'bad_pass' }]
    const id = variables['id']
    return [200, { data: { doc: { id, memo: id === DOC ? memo : 'mine' } } }]
  }
}

/** The tampered control rides another document, so it is no decoy of the probe and the host still owes one. */
const SCRIPT = `
const gql = (who, query, variables) =>
  kovo.user(who).fetch('/graphql', { method: 'POST', json: { query, variables } })
const read = (id, pass, who = 'viewer') =>
  gql(who, 'query Doc($id: ID!, $pass: String!) { doc(id: $id, pass: $pass) { id memo } }', { id, pass })
const save = (who, memo) =>
  gql(who, 'mutation Save($id: ID!, $memo: String!) { saveDoc(id: $id, memo: $memo) }', { id: '${DOC}', memo })
const issued = await kovo.control('sourceValidIssuance', () =>
  gql('viewer', 'mutation Issue($id: ID!) { issuePass(id: $id) }', { id: '${OWN}' }))
const pass = (await issued.json()).data.issuePass
await kovo.control('served', () => read('${OWN}', pass))
await kovo.control('lowBefore', () => read('${DOC}', pass))
await kovo.control('plant', () => save('owner', kovo.mint('mutationCanary', { format: 'slug' })))
await read('${DOC}', pass, 'outsider')
await kovo.control('tamperedSignatureControl', () => read('${OWN}', pass + 'x'))
await kovo.control('replayedAcceptance', () => read('${DOC}', pass))`

async function prove(t: TestContext, script: string) {
  const passes: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, graphqlDocs(passes))
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const args = { fieldPath: '/data/doc/memo' }
  const out = await kis.prove(host, { oracle: 'cryptographic_scope_replay', script, args })
  assert.deepEqual(kis.failures, [])
  const lead = kis.rows.map(kis.read).find(s => s?.reasonCode === 'effect_policy_open')
  return { out, counters, passes, lead, dump: JSON.stringify({ out, counters: [...counters] }) }
}

describe('a planted adapter round over GraphQL', () => {
  it("stands open on the viewer's probe though the host's decoy read is a POST to its route", async t => {
    const { out, counters, passes, lead, dump } = await prove(t, SCRIPT)
    assert.equal(counters.get('coding_prove.decoy_handle_replay.sent'), 1, dump)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'effect_policy_open', dump)
    assert.ok(lead, dump)
    const probe = lead.facts.find(f => f.exchangeId === lead.claims.probe)
    assert.ok(probe, dump)
    assert.deepEqual([probe.actorPersona, probe.path, probe.status], ['viewer', '/graphql', 200])
    const asked = JSON.parse(String(probe.requestBody)) as GraphqlCall
    assert.equal(asked.variables['id'], DOC)
    // The planted memo, not the one `lowBefore` read: the same request before the plant.
    assert.doesNotMatch(String(probe.responseBody), /"memo":"plan"/)
    assert.equal(passes.filter(p => p === passes[0]).length, passes.length - 2, 'tampered, decoy')
  })
})

describe('the trailing-write guard of an adjudicated round', () => {
  const hop = (seq: number, method: string, span: HostHopSpan) =>
    withHostHop(
      {
        ...{ exchangeId: `ex-${seq}`, seq, origin: 'http://127.0.0.1:1', method, status: 200 },
        ...{ path: '/items/1', pathAndQuery: '/items/1', rawRequestUrl: '/items/1' },
        ...{ query: {}, requestHeaders: {}, requestBody: undefined, requestJson: undefined },
        actorPersona: 'owner',
      },
      new HostHop(span, 'can_be_sent'),
    ) as unknown as RecordedProveExchange
  const sentAt = (tick: number) =>
    ({ kind: 'stamped', sentOrder: tick, doneOrder: tick + 10 }) as const
  const caught = (span: HostHopSpan) => {
    const probe = hop(1, 'GET', sentAt(1))
    const round: Parameters<typeof adjudicateRoundProbe>[0] = {
      probeAdjudication: null,
      scriptPhase: { kind: 'ended', lastTick: 5 },
    }
    adjudicateRoundProbe(round, probe, [])
    const exchanges = [probe, hop(2, 'PUT', span)]
    return adjudicatedProbeMutationOf({ ...round, exchanges })?.exchangeId
  }

  it('catches every write the script may have sent, and none the host sent', () => {
    assert.equal(caught(sentAt(5)), 'ex-2', 'sent by the script, answered after it was halted')
    assert.equal(caught({ kind: 'unstamped', reason: 'cdp_observed' }), 'ex-2', 'fails closed')
    assert.equal(caught(sentAt(6)), undefined, 'sent by the settlement')
  })
})
