/**
 * A `2xx` whose answer Kovo cut keeps its own reading in the run's row table (<5s, $0, unmocked: real recorder -> real
 * `Store` -> real stream -> the real readers of its rows).
 *   TP     a cut protocol write that served one account pairs with the refusal of another.
 *   CLEAN  a whole answer of errors alone, a refusal the headers state and a `204` served nobody; a cut read is read as before.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/graphql/lexer.ts'
import {
  relabelJarAccountDenialRows,
  type ObservedWireRow,
} from '../src/server/orchestration/jar-denial-relabel.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import {
  hydrateWireFact,
  streamRunWireSummaries,
} from '../src/server/verify/leads/run-wire-rows.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const JSON_TYPE = { 'content-type': 'application/json' }

interface Sent {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}
interface Hit {
  readonly who: string | null
  readonly sent: Sent
  readonly status: number
  readonly body: string
  readonly isCut: boolean
  readonly headers?: Readonly<Record<string, string>>
}
const CUT = { status: 200, body: '{"data":{"renameProject":{"id":"7","log":"aaaa', isCut: true }
const WHOLE = { status: 200, body: '{"data":{"renameProject":{"id":"7"}}}', isCut: false }
const ERRORS = { status: 200, body: '{"data":null,"errors":[{"message":"boom"}]}', isCut: false }
const REFUSED = { status: 403, body: '{"error":"forbidden"}', isCut: false }

const graphql = (query: string): Sent => ({
  ...{ method: 'POST', path: '/graphql', body: JSON.stringify({ query }) },
})
const GQL_WRITE = graphql('mutation { renameProject(id: 7) { id } }')
const GQL_READ = graphql('{ renameProject(id: 7) { id } }')
const RPC_WRITE: Sent = {
  ...{ method: 'POST', path: '/rpc' },
  body: '{"jsonrpc":"2.0","id":1,"method":"project.rename","params":{"id":7}}',
}
const ACTION: Sent = {
  ...{ method: 'POST', path: '/projects', body: '[7]' },
  headers: { 'next-action': 'a'.repeat(40), 'content-type': 'text/plain' },
}
/** Past the parser bound: only the names of its roots are recovered (`graphqlJoin`). */
const outlined = (query: string): Sent =>
  graphql(`
    ${'#'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)}
    ${query}
  `)

/** The decoded rows of one recorded run, and what its sibling index shows a lead on another route. */
async function recorded(t: TestContext, hits: readonly Hit[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cut-rows-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const worker = store.makeWorker(run, 'investigation', run.candidates[0]!, 'Explore', 'Explore')
  for (const { who, sent, status, body, isCut, headers } of hits)
    recordWireExchange(store, {
      ...{ run, assignmentId: worker.id, secrets: [] },
      exchange: {
        ...{ origin: ORIGIN, method: sent.method, pathAndQuery: sent.path, personaHandle: who },
        ...{ status, body, bodyTruncated: isCut, mediaType: 'application/json' },
        reqHeaders: sentHeadersOf({ ...JSON_TYPE, ...sent.headers }),
        respHeaders: brokerHeaderFields({ ...JSON_TYPE, ...headers }),
        reqBody:
          sent.body === undefined
            ? null
            : { text: sent.body, truncated: false, wireBytes: Buffer.byteLength(sent.body) },
      },
    })
  const rows = [...streamRunWireSummaries(store, run.id, () => undefined)]
  const paths = new Set(hits.map(h => `${h.sent.method} ${h.sent.path}`))
  const facts = siblingFactIndexOf({
    rows,
    routes: [...paths].map(p => {
      const [method = '', pathTemplate = ''] = p.split(' ')
      return { origin: ORIGIN, method, pathTemplate }
    }),
    personas: new Map(),
    flips: authorityFlipReader(rows),
    readExchange: id => hydrateWireFact(store, run.id, id),
    identities: new Map(),
  })({ origin: ORIGIN, method: 'GET', pathTemplate: '/elsewhere' })
  return { rows, facts, readings: rows.map(r => r.reading) }
}

const servedThenRefused = (sent: Sent, answer: Omit<Hit, 'who' | 'sent'>): Hit[] => [
  { who: 'admin', sent, ...answer },
  { who: 'member', sent, ...REFUSED },
]
const pairsOf = (facts: Awaited<ReturnType<typeof recorded>>['facts']) =>
  facts.flatMap(f =>
    f.kind === 'object_denial' || f.kind === 'route_denial'
      ? [[f.served.persona.handle, f.refused.persona.handle]]
      : [],
  )
const PAIR = [['admin', 'member']]

describe('a cut 2xx is neither served whole nor unanswered', () => {
  for (const [name, sent] of [
    ['GraphQL', GQL_WRITE],
    ['JSON-RPC', RPC_WRITE],
    ['Next.js action', ACTION],
  ] as const)
    test(`TP: a cut ${name} write still pairs with the refusal of another account`, async t => {
      const { readings, facts } = await recorded(t, servedThenRefused(sent, CUT))
      assert.deepEqual(readings, ['served_unread', 'refused'])
      assert.deepEqual(pairsOf(facts), PAIR)
    })

  test('CLEAN: a whole answer of errors alone is unanswered and pairs with nothing', async t => {
    const { readings, facts } = await recorded(t, servedThenRefused(GQL_WRITE, ERRORS))
    assert.deepEqual(readings, ['unanswered', 'refused'])
    assert.deepEqual(facts, [])
  })

  test('a cut read keeps the effect of a whole one', async t => {
    const REST_READ: Sent = { method: 'GET', path: '/projects/7' }
    for (const sent of [GQL_READ, REST_READ]) {
      const cut = await recorded(t, servedThenRefused(sent, CUT))
      const whole = await recorded(t, servedThenRefused(sent, WHOLE))
      assert.deepEqual(cut.readings, ['served_unread', 'refused'])
      assert.deepEqual(whole.readings, ['served', 'refused'])
      assert.deepEqual(pairsOf(cut.facts), PAIR)
      assert.deepEqual(cut.facts, whole.facts)
    }
  })

  test('CLEAN: what the status and the headers say needs no body', async t => {
    const signIn = { ...CUT, headers: { 'x-action-redirect': '/login;push' } }
    const action = await recorded(t, servedThenRefused(ACTION, signIn))
    assert.deepEqual(action.readings, ['unanswered', 'refused'])
    assert.deepEqual(action.facts, [])
    for (const status of [403, 302]) {
      const headers = { location: '/login' }
      const hit = { who: 'admin', sent: GQL_WRITE, status, headers, body: '{', isCut: true }
      const { readings } = await recorded(t, [hit])
      assert.deepEqual(readings, [status === 403 ? 'refused' : 'login'])
    }
    const empty = { status: 204, body: '', isCut: true }
    assert.deepEqual((await recorded(t, servedThenRefused(GQL_WRITE, empty))).readings, [
      'unanswered',
      'refused',
    ])
  })

  test('CLEAN: a cut answer to a document only outlined never shows that every field was answered', async t => {
    for (const query of ['mutation { renameProject(id: 7) { id } }', '{ renameProject { id } }']) {
      const cut = await recorded(t, servedThenRefused(outlined(query), CUT))
      assert.equal(cut.rows[0]?.graphqlJoin?.reading, 'served_unread')
      assert.deepEqual(cut.facts, [])
      const whole = await recorded(t, servedThenRefused(outlined(query), WHOLE))
      assert.equal(whole.rows[0]?.graphqlJoin?.reading, 'served')
      assert.deepEqual(pairsOf(whole.facts), PAIR)
    }
  })
})

describe('the other readers of a cut answer', () => {
  test('a cut read beside a redirect is a serve: it pairs as a whole one does, and clears its own persona', async t => {
    const read: Sent = { method: 'GET', path: '/projects/7' }
    const moved = { status: 302, body: '', isCut: false, headers: { location: '/projects' } }
    for (const answer of [WHOLE, CUT]) {
      const pair: Hit[] = [
        { who: 'admin', sent: read, ...answer },
        { who: 'member', sent: read, ...moved },
      ]
      const kindsOf = async (hits: readonly Hit[]) =>
        (await recorded(t, hits)).facts
          .filter(f => f.kind === 'redirect_denial')
          .map(f => f.refused.persona.handle)
      assert.deepEqual(await kindsOf(pair), ['member'])
      assert.deepEqual(await kindsOf([...pair, { who: 'member', sent: read, ...answer }]), [])
    }
  })

  test('a cut sign-in never stands in for a later whole one: who signed in is read off the body', async t => {
    const headers = { 'set-cookie': 'sid=session-value-1; Path=/; HttpOnly' }
    const REST_LOGIN: Sent = { method: 'POST', path: '/login', body: '{"user":"bob"}' }
    const GQL_LOGIN = graphql('mutation { signIn(user: "bob") { id } }')
    for (const sent of [REST_LOGIN, GQL_LOGIN]) {
      const { rows, facts } = await recorded(t, [
        { who: 'bob', sent, ...CUT, headers },
        { who: 'bob', sent, ...WHOLE, headers },
      ])
      assert.ok(
        rows.every(r => r.issuesCredential),
        sent.path,
      )
      const shown = facts.flatMap(f => (f.kind === 'identity_read' ? [f.read.exchangeId] : []))
      assert.deepEqual(shown, [rows[1]!.id], sent.path)
    }
  })

  test('a cut write of a minted token is named after its account, and answers its refusal', async t => {
    const { rows } = await recorded(t, [
      { who: null, sent: GQL_WRITE, ...CUT },
      { who: null, sent: GQL_WRITE, ...REFUSED },
    ])
    const [persona, tokenHmac] = ['jar-1', 'a'.repeat(64)]
    const custody = { wireCredentialAtoms: [{ name: 'authorization', valueHmac: tokenHmac }] }
    const namesOf = (sealed: readonly ObservedWireRow[]) => {
      const facts = sealed.map(({ id, status }) => ({
        ...{ exchangeId: id, status, actorPersona: persona },
        wireAuthCustody: { kind: 'projected', custody } as unknown as KisFact['wireAuthCustody'],
      }))
      const runGrantCustody = { mintedBearers: [{ persona, provenance: { tokenHmac } }] }
      const snapshot = { facts, runGrantCustody } as unknown as KernelInputSnapshotV1
      const lead = { id: 'lead-1', kisSnapshotId: 'kis-1', evidence: {} }
      const leads = [lead as unknown as StoredVerificationLead]
      return relabelJarAccountDenialRows(rows, { snapshotOf: () => snapshot }, leads).map(
        r => r.personaHandle,
      )
    }
    assert.deepEqual(namesOf(rows), [persona, null])
    assert.deepEqual(namesOf(rows.slice(1)), [null, persona], 'the refusal alone stands')
  })
})
