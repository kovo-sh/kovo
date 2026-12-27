/**
 * @kernel
 * `recall-f583d96df3`: `transcriptWriteHeld` read a later credential-free `404` (or a GraphQL `200` envelope refusal)
 * of the written object as an owner read that lost the write, so an app that hides objects from anonymous callers
 * refused real write findings. An attested credential-free refusal is no owner read. An owner `404`, a prior value
 * served to anyone, an unattested or credentialed request and a refused write still reject. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const base = corpusTenancyInput(
  JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity/corpus/v10-tenancy-canary-cross-tenant-write-tp.json'),
      'utf8',
    ),
  ) as PinnedCorpusCase,
)

describe('tenancy_canary write: a trailing read of the written object', () => {
  const after = base.afterReadExchange!
  const anonArm = base.anonExchanges![0]!
  const GONE = { error: 'not_found' }
  const PRIOR = { id: 'item_a2', tenant_id: 'tenant-a', name: 'original' }
  const later = (
    who: TenancyCanaryExchange,
    status: number,
    body: unknown,
  ): TenancyCanaryExchange => ({
    ...who,
    exchangeId: 'later_50',
    seq: 50,
    method: after.method,
    path: after.path,
    requestBody: undefined,
    status,
    responseHeaders: after.responseHeaders,
    responseBody: JSON.stringify(body),
    responseJson: body,
  })
  const verdict = (x?: TenancyCanaryExchange) =>
    judgeRecordedTenancy({ ...base, transcript: [...(base.transcript ?? []), ...(x ? [x] : [])] })
  const rejects = (x: TenancyCanaryExchange): void => {
    const v = verdict(x)
    assert.equal(v.confirmed, false)
  }

  test('TP twin: an anonymous 404 after the readback keeps the finding (now an open policy, Tier 2)', () => {
    assert.equal(verdict().rejectedBy, 'effect_policy_open')
    const v = verdict(later(anonArm, 404, GONE))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  test('FP: the same 404 answered to the owner rejects', () => {
    rejects(later(after, 404, GONE))
  })
  test('FP: the prior value served to the owner rejects', () => {
    rejects(later(after, 200, PRIOR))
  })
  test('FP: the prior value served to an anonymous caller rejects', () => {
    assert.equal(verdict(later(anonArm, 200, PRIOR)).confirmed, false)
  })
  test('FP: a refused probe write never confirms beside an anonymous 404', () => {
    const refused = {
      ...base.probeExchange,
      status: 403,
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
    }
    const transcript = [...(base.transcript ?? []), later(anonArm, 404, GONE)]
    const v = judgeRecordedTenancy({ ...base, probeExchange: refused, transcript })
    assert.equal(v.confirmed, false)
  })
})

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Custody = RawFactExchangeInput['wireAuthCustody']
const [OLD, NEW] = ['old', 'new-value']
const JSON_HDR = { 'content-type': 'application/json' }
const plane = (who: string | null) => ({
  accept: 'application/json',
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})

/** before, probe, readback, then `later`, on the shared predicate. */
function held(round: readonly [Raw, Raw, Raw], ...later: readonly Raw[]): boolean {
  const facts = buildEvidenceFactGraph({
    exchanges: [...round, ...later].map((r, i) => ({
      origin: 'https://app-a.example.test',
      ...r,
      exchangeId: `x${i}`,
      seq: i + 1,
      sentOrder: 10 * i + 1,
      doneOrder: 10 * i + 5,
    })),
  }).exchanges
  return transcriptWriteHeld({
    exchanges: facts,
    before: facts[0]!,
    probe: facts[1]!,
    readback: facts[2]!,
    targetId: 'd42',
    controls: [],
    stillShown: f => (f.responseBody ?? '').includes(NEW),
  })
}

describe('transcriptWriteHeld: which later refusals are no owner read', () => {
  const read = (who: string | null, status: number, body: unknown): Raw => ({
    method: 'GET',
    pathAndQuery: '/api/docs/d42',
    requestHeaders: plane(who),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
  })
  const doc = (title: string) => ({ id: 'd42', title })
  const probe: Raw = {
    ...read('prober', 200, doc(NEW)),
    method: 'PATCH',
    requestBody: JSON.stringify({ title: NEW }),
  }
  const round = [read('owner', 200, doc(OLD)), probe, read('owner', 200, doc(NEW))] as const
  const GONE = { error: 'not_found' }

  test('TP twin: an anonymous 404 holds the write', () => {
    assert.equal(held(round, read(null, 404, GONE)), true)
    assert.equal(held(round, read(null, 404, GONE), read('owner', 200, doc(NEW))), true)
  })
  test('FP: an anonymous 404 never excuses the owner reads beside it', () => {
    assert.equal(held(round, read('owner', 404, GONE)), false)
    assert.equal(held(round, read(null, 404, GONE), read('owner', 200, doc(OLD))), false)
    assert.equal(held(round, read(null, 404, GONE), read('owner', 404, GONE)), false)
  })
  test('FP: a served prior value, a REST 200 error body or a 5xx from an anonymous caller rejects', () => {
    assert.equal(held(round, read(null, 200, doc(OLD))), false)
    assert.equal(held(round, read(null, 200, { error: { code: 'NOT_FOUND' } })), false)
    assert.equal(held(round, read(null, 500, { error: 'boom' })), false)
  })
  test('FP: a 404 beside a credential-free owner is undecidable and rejects', () => {
    const open = [read(null, 200, doc(OLD)), probe, read(null, 200, doc(NEW))] as const
    assert.equal(held(open, read(null, 404, GONE)), false)
  })
  test('FP: a credential-free 404 with no custody seal beside sealed custody rejects', () => {
    const sealed = (atom: string | null): Custody =>
      ({
        kind: 'projected',
        custody: {
          wireCredentialAtoms:
            atom === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: atom }],
          setCookieTransitions: [],
          livenessAblatedAtomHmac: null,
          hostPersonaBinding:
            atom === null
              ? { kind: 'unbound' }
              : { kind: 'persona', personaHandle: 'owner', atomHmacs: [atom] },
        },
      }) as unknown as Custody
    const owned = (r: Raw): Raw => ({ ...r, wireAuthCustody: sealed('hmac-owner') })
    const brokered = [owned(round[0]), round[1], owned(round[2])] as const
    const anon = read(null, 404, GONE)
    assert.equal(held(brokered), true, 'the round alone holds')
    assert.equal(held(brokered, { ...anon, wireAuthCustody: sealed(null) }), true, 'TP twin')
    assert.equal(held(brokered, anon), false)
  })
})

describe('transcriptWriteHeld: a GraphQL 200 envelope refusal', () => {
  const gql = (who: string | null, query: string, response: unknown): Raw => ({
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { ...JSON_HDR, ...plane(who) },
    requestBody: JSON.stringify({ query, variables: { id: 'd42' } }),
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(response),
  })
  const GET = 'query Doc($id: ID!) { doc(id: $id) { title } }'
  const SET = 'mutation Set($id: ID!) { doc: setTitle(id: $id) { title } }'
  const doc = (title: string) => ({ data: { doc: { title } } })
  const errors = [{ message: 'denied', path: ['doc'], extensions: { code: 'FORBIDDEN' } }]
  const REFUSED = { data: { doc: null }, errors }
  const round = [
    gql('owner', GET, doc(OLD)),
    gql('prober', SET, doc(NEW)),
    gql('owner', GET, doc(NEW)),
  ] as const

  test('TP twin: an anonymous envelope refusal that serves no data holds the write', () => {
    assert.equal(held(round, gql(null, GET, REFUSED)), true)
  })
  test('FP: the same envelope answered to the owner, or served data beside the error, rejects', () => {
    assert.equal(held(round, gql('owner', GET, REFUSED)), false)
    assert.equal(held(round, gql(null, GET, { ...doc(OLD), errors })), false)
    assert.equal(held(round, gql(null, GET, doc(OLD))), false)
  })
})
