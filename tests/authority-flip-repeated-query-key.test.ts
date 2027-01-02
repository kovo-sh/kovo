/**
 * Rung-1 (<5s, $0, 127.0.0.1 only): a read refused with `404`, then served across another principal's write, is an
 * authority flip whatever its query looks like. The capsule keeps the whole request line as the probe's path when a query
 * name repeats, so the flip must be matched on the path alone.
 *
 *   CLEAN  the owner's setting opened the record to the whole workspace between the two answers: no live effect, whether or
 *          not a query name repeats;
 *   TP     the app never checks the owner, and the `404` was about another record: the served read stays a live effect.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisLosslessPathOf } from '../src/server/verify/replay/kis-capsule-arms.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'owner_b', tenant: 'org-b', role: 'member', token: 'tok-owner-b-flip-query-71c4' },
  { handle: 'member_a', tenant: 'org-a', role: 'member', token: 'tok-member-a-flip-query-8e02' },
]
/** Who may read a document: anybody, or its owner alone until the owner's setting shares them all. */
type Gate = 'unchecked' | 'opened_by_setting'

const ONE_NAME = '?include=a'
const REPEATED_NAME = '?include=a&include=b'
/** member_a's first read, the probe, and the host's own control read of a document that does not exist. */
const READS = [404, 200, 404]

const forkOf = ({ stateUniverse: ran }: KisFact): string | null =>
  ran?.kind === 'fork' ? ran.forkId : (ran?.kind ?? null)

const requestLineOf = (f: KisFact): string =>
  f.query === undefined || Object.keys(f.query).length === 0
    ? kisLosslessPathOf(f)
    : `${f.path}?${new URLSearchParams(f.query)}`

/** The round's exchanges as the run recorded them, in send order. */
const recordedRows = (facts: readonly KisFact[]) =>
  wireSummariesOf(
    [...facts]
      .sort((a, b) => (a.sentOrder ?? 0) - (b.sentOrder ?? 0))
      .map(f => ({
        ...{ id: f.exchangeId, forkId: forkOf(f), origin: f.origin, method: f.method },
        ...{ pathAndQuery: requestLineOf(f), personaHandle: f.actorPersona, status: f.status },
        ...{ requestHeaders: f.requestHeaders, requestBody: f.requestBody },
        ...{ responseHeaders: f.responseHeaders, responseBody: f.responseBody },
      })),
  )

/** member_a's first read (`first`: the probed document, or one that never existed), owner_b's setting, then the probe. */
async function settledRead(
  t: TestContext,
  gate: Gate,
  query: string,
  first: 'same_document' | 'missing_document',
) {
  const docs = new Map<string, { owner: string | null; note: string }>()
  let theme = 'light'
  const origin = await startJsonFixture(
    t,
    PERSONAS,
    ({ actor, method, url, json }): FixtureReply => {
      if (actor === null) return [401, { error: 'sign in first' }]
      if (url.pathname === '/api/settings') {
        theme = (json as { theme: string }).theme
        return [200, { theme }]
      }
      if (method === 'POST') {
        const id = String(docs.size + 7)
        docs.set(id, { owner: actor, note: (json as { note: string }).note })
        return [201, { id }]
      }
      const id = url.pathname.split('/').at(-1) ?? ''
      const doc = docs.get(id)
      const isOpen = gate === 'unchecked' || theme === 'dark' || doc?.owner === actor
      return doc && isOpen ? [200, { id, ...doc }] : [404, { error: 'not found' }]
    },
  )
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  await kis.prove(host, {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const canary = kovo.mint('victimCanary')
      const made = await kovo.setup(() =>
        kovo.user('owner_b').fetch('/api/docs', { method: 'POST', json: { note: canary } }))
      const { id } = await made.json()
      const read = (who, doc) => kovo.user(who).fetch('/api/docs/' + doc + '${query}')
      await read('member_a', ${first === 'same_document' ? 'id' : "'99'"})
      await kovo.user('owner_b').fetch('/api/settings', { method: 'PUT', json: { theme: 'dark' } })
      await kovo.control(() => read('owner_b', id))
      await kovo.probe(() => read('member_a', id))`,
  })
  assert.deepEqual(kis.failures, [])
  const snapshot = kis.rows.map(kis.read).findLast(s => s !== null)
  assert.ok(snapshot, 'the capsule hydrates')
  const rows = recordedRows(snapshot.facts)
  const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(rows),
  })
  return {
    probePath: snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)?.path,
    reads: rows.filter(r => r.personaHandle === 'member_a').map(r => r.status),
    settled: wire.kind === 'refused' ? wire.reason : wire.kind,
    pollution: pollution?.code ?? null,
  }
}

describe('a 404 read, another principal’s write, then the same read served', () => {
  for (const [query, probePath] of [
    [ONE_NAME, '/api/docs/7'],
    [REPEATED_NAME, `/api/docs/7${REPEATED_NAME}`],
  ] as const) {
    test(`CLEAN: ${query} was opened by the write, so it is no live effect`, async t => {
      assert.deepEqual(await settledRead(t, 'opened_by_setting', query, 'same_document'), {
        ...{ probePath, reads: READS },
        ...{ settled: 'intervening_state_pollution', pollution: PERSONA_AUTHORITY_CHANGED },
      })
    })

    test(`TP: ${query} on an unchecked record, after a 404 about another one`, async t => {
      assert.deepEqual(await settledRead(t, 'unchecked', query, 'missing_document'), {
        ...{ probePath, reads: READS, settled: 'live_effect', pollution: null },
      })
    })
  }
})
