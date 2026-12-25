/**
 * V6B-03 (rung 1, pure, `<5s`): a peer's typed `2xx` GraphQL / tRPC / JSON-RPC `FORBIDDEN` envelope is a refusal, exactly
 * like a wire `403`, for the same-object denial and for the role line. Every clean twin differs from a credited round by
 * one recorded fact and earns nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { wirePeerDenialsOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const PRINCIPALS = {
  member_a: { actorTenant: 't-a', actorRole: 'member' },
  member_b: { actorTenant: 't-a', actorRole: 'member' },
  admin_a: { actorTenant: 't-a', actorRole: 'admin' },
  viewer_a: { actorTenant: 't-a', actorRole: 'viewer' },
  member_x: { actorTenant: 't-x', actorRole: 'member' },
} as const
type Who = keyof typeof PRINCIPALS
type Request = Pick<KisFact, 'method' | 'path'> & Partial<KisFact>

const JSON_HEADERS = { 'content-type': 'application/json' }
const send = (who: Who, request: Request, body: unknown, over: Partial<KisFact> = {}): KisFact => ({
  exchangeId: who,
  seq: 0,
  origin: 'http://app-a.test',
  requestHeaders: JSON_HEADERS,
  status: 200,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
  actorPersona: who,
  ...PRINCIPALS[who],
  isAnonymous: false,
  ...request,
  ...over,
})
const post = (path: string, body: unknown): Request => ({
  method: 'POST',
  path,
  requestBody: JSON.stringify(body),
})
const gql = (query: string, variables?: object): Request => post('/graphql', { query, variables })
const payroll = (id: number, fields = 'id owner'): Request =>
  gql(`query P($id: Int!) { payroll(id: $id) { ${fields} } }`, { id })
const rpc = (method: string, params: object): Request =>
  post('/rpc', { jsonrpc: '2.0', id: 1, method, params })
const trpc = (id: number): Request => ({
  method: 'GET',
  path: '/api/trpc/payroll.get',
  query: { input: JSON.stringify({ id }) },
})

const gqlError = (code: string) => ({ message: 'refused', extensions: { code } })
const gqlRefusal = (code: string) => ({ data: null, errors: [gqlError(code)] })
const rpcError = (code: number, name: string) => ({
  jsonrpc: '2.0',
  id: 1,
  error: { code, message: 'refused', data: { code: name } },
})
const trpcError = (code: string, httpStatus: number) => ({
  error: { message: 'refused', code: -32003, data: { code, httpStatus } },
})
const PAYROLL = { id: 9, owner: 'Ines Okafor' }
const GQL_SERVED = { data: { payroll: PAYROLL } }

/** The peers other reads of the run rank above any actor; `viewer_a` is ranked above nobody. */
const RANKED: readonly Who[] = ['member_b', 'admin_a', 'member_x']
const roundOf = (...facts: readonly KisFact[]) => {
  const ordered = facts.map((f, seq) => ({ ...f, exchangeId: `x${seq}`, seq }))
  const probe = ordered.at(-1)!
  const ranking = RANKED.flatMap(who =>
    rankedAbove(send(who, { method: 'GET', path: '/' }, ''), probe),
  )
  return { snapshot: exportSnapshotOf([...ordered, ...ranking], probe.exchangeId), probe }
}
const denials = (...facts: readonly KisFact[]): number => {
  const { snapshot, probe } = roundOf(...facts)
  return wirePeerDenialsOf(snapshot, probe).length
}
const witness = (...facts: readonly KisFact[]) => {
  const { snapshot, probe } = roundOf(...facts)
  return counterpartyWitnessOf(snapshot, probe)
}

describe('a typed 2xx refusal of the same object by a peer the wire ranks above the actor', () => {
  const transports = [
    {
      name: 'GraphQL',
      request: payroll(9),
      served: GQL_SERVED,
      refused: gqlRefusal('FORBIDDEN'),
      invalid: gqlRefusal('BAD_USER_INPUT'),
      dead: gqlRefusal('UNAUTHENTICATED'),
    },
    {
      name: 'tRPC',
      request: trpc(9),
      served: { result: { data: PAYROLL } },
      refused: trpcError('FORBIDDEN', 403),
      invalid: trpcError('BAD_REQUEST', 400),
      dead: trpcError('UNAUTHORIZED', 401),
    },
    {
      name: 'JSON-RPC',
      request: rpc('payroll.get', { id: 9 }),
      served: { jsonrpc: '2.0', id: 1, result: PAYROLL },
      refused: rpcError(-32003, 'FORBIDDEN'),
      invalid: rpcError(-32602, 'BAD_REQUEST'),
      dead: rpcError(-32001, 'UNAUTHORIZED'),
    },
  ]
  for (const { name, request, served, refused, invalid, dead } of transports)
    test(`${name}: FORBIDDEN restricts; success, a validation error and a dead session do not`, () => {
      const probe = send('member_a', request, served)
      const peer = (body: unknown): KisFact => send('member_b', request, body)
      assert.equal(denials(peer(refused), probe), 1)
      assert.equal(witness(peer(refused), probe), 'same_object_refused')
      for (const clean of [served, invalid, dead]) {
        assert.equal(denials(peer(clean), probe), 0)
        assert.equal(witness(peer(clean), probe), null)
      }
      // The operation refuses both alike: the probe obtained nothing.
      for (const own of [refused, invalid, dead]) {
        assert.equal(denials(peer(refused), send('member_a', request, own)), 0)
        assert.equal(witness(peer(refused), send('member_a', request, own)), null)
      }
    })

  const probe = send('member_a', payroll(9), GQL_SERVED)
  const typed = gqlRefusal('FORBIDDEN')

  test('it opens the explore floor of the thin wire, and its clean twin does not', () => {
    const settle = (body: unknown): string => {
      const { snapshot } = roundOf(send('member_b', payroll(9), body), probe)
      const explore = {
        ...snapshot,
        oracle: 'explore_unproved',
        claims: { ...snapshot.claims, controls: ['x0'] },
      }
      const settled = thinWireEffectOf(explore, WIRE_ONLY)
      return settled.kind === 'refused' ? settled.reason : settled.kind
    }
    assert.equal(settle(typed), 'live_effect')
    assert.equal(settle(gqlRefusal('BAD_USER_INPUT')), 'wire_read_lacks_counterparty_data')
  })

  test('an ambiguous, partial, cut or multi-status envelope restricts nothing', () => {
    const { responseBody: _, ...parsedOnly } = send('member_b', payroll(9), typed, {
      responseJson: typed,
    })
    const near: Record<string, KisFact> = {
      multiStatus: send('member_b', payroll(9), typed, { status: 207 }),
      alreadyReported: send('member_b', payroll(9), typed, { status: 208 }),
      cut: send('member_b', payroll(9), typed, { responseHeaders: { 'x-kovo-truncated': '1' } }),
      messageOnly: send('member_b', payroll(9), { data: null, errors: [{ message: 'forbidden' }] }),
      nullField: send('member_b', payroll(9), { ...typed, data: { payroll: null } }),
      partial: send('member_b', payroll(9), { ...typed, ...GQL_SERVED }),
      mixed: send('member_b', payroll(9), {
        data: null,
        errors: [gqlError('FORBIDDEN'), gqlError('INTERNAL_SERVER_ERROR')],
      }),
      repeatedKey: send(
        'member_b',
        payroll(9),
        `{"data":{"payroll":{"id":9}},"data":null,"errors":${JSON.stringify(typed.errors)}}`,
      ),
      parsedOnly,
      restBody: send('member_b', { method: 'GET', path: '/graphql' }, typed),
    }
    for (const [name, peer] of Object.entries(near)) assert.equal(denials(peer, probe), 0, name)
  })

  test('an unranked peer, another tenant, object, operation or selection restricts nothing', () => {
    const near: Record<string, KisFact> = {
      unranked: send('viewer_a', payroll(9), typed),
      otherTenant: send('member_x', payroll(9), typed),
      sameActor: send('member_a', payroll(9), typed),
      otherObject: send('member_b', payroll(8), typed),
      otherOperation: send(
        'member_b',
        gql('query P($id: Int!) { bonus(id: $id) { id } }', { id: 9 }),
        typed,
      ),
      widerSelection: send('member_b', payroll(9, 'id owner salary'), typed),
    }
    for (const [name, peer] of Object.entries(near)) assert.equal(denials(peer, probe), 0, name)
    assert.equal(denials(send('admin_a', payroll(9), typed), probe), 1, 'a ranked peer restricts')
    const reflowed = gql('query P($id: Int!) {\n  payroll(id: $id) { id, owner }\n}', { id: 9 })
    assert.equal(denials(send('member_b', reflowed, typed), probe), 1, 'layout is no selection')
  })

  test('a refused write counts only with the request custody of the probe', () => {
    const archive = gql('mutation A($id: Int!) { archive(id: $id) { id } }', { id: 9 })
    const headers = { ...JSON_HEADERS, 'x-client-version': '3' }
    const write = send(
      'member_a',
      archive,
      { data: { archive: { id: 9 } } },
      {
        requestHeaders: headers,
      },
    )
    const peer = (requestHeaders: Record<string, string>): KisFact =>
      send('member_b', archive, typed, { requestHeaders })
    assert.equal(denials(peer(headers), write), 1)
    assert.equal(denials(peer(JSON_HEADERS), write), 0)
    assert.equal(denials(peer(headers), { ...write, responseBody: JSON.stringify(typed) }), 0)
  })
})

describe('a served probe whose recorded answer is unread (pmr-717a7c1dcd54)', () => {
  const CUT = { ...JSON_HEADERS, 'x-kovo-truncated': '1' }
  const writes = [
    {
      name: 'GraphQL',
      request: gql('mutation A($id: Int!) { archive(id: $id) { id } }', { id: 9 }),
      refused: gqlRefusal('FORBIDDEN'),
    },
    {
      name: 'JSON-RPC',
      request: rpc('payroll.archive', { id: 9 }),
      refused: rpcError(-32003, 'FORBIDDEN'),
    },
  ]
  for (const { name, request, refused } of writes)
    test(`${name}: a cut or no-content write keeps the wire 403 of its peer; a typed refusal does not`, () => {
      const peer = send('member_b', request, {}, { status: 403 })
      const { responseBody: _, ...unrecorded } = send('member_a', request, '')
      const unread: Record<string, KisFact> = {
        cut: send('member_a', request, '{"data":{"arch', { responseHeaders: CUT }),
        noContent: send('member_a', request, '', { status: 204 }),
        resetContent: send('member_a', request, '', { status: 205 }),
        noContentUnrecorded: { ...unrecorded, status: 204 },
        blank: send('member_a', request, ''),
        unrecorded,
      }
      const csrf = { ...peer, requestHeaders: {} }
      for (const [answer, probe] of Object.entries(unread)) {
        assert.equal(denials(peer, probe), 1, answer)
        assert.equal(denials(csrf, probe), 0, `${answer}: a 403 without the probe's custody`)
        assert.equal(witness(peer, probe), null, `${answer}: an unread body discloses nothing`)
      }
      assert.equal(denials(peer, send('member_a', request, refused)), 0)
    })

  test('a cut read may have served data; a read answered with no content was served nothing', () => {
    const peer = send('member_b', payroll(9), {}, { status: 403 })
    const read = (body: string, over?: Partial<KisFact>) =>
      denials(peer, send('member_a', payroll(9), body, over))
    assert.equal(read('{"data":{"payroll":{"id":9', { responseHeaders: CUT }), 1)
    assert.equal(read('', { status: 204 }), 0)
    assert.equal(read(''), 0)
  })
})

describe('the role line of an operation that names no object', () => {
  const audit = gql('query { auditLogs { id actor } }')
  const log = { data: { auditLogs: [{ id: 1, actor: 'Ines Okafor' }] } }
  const typed = gqlRefusal('FORBIDDEN')
  const round = (request: Request, body: unknown, refusal: KisFact) =>
    witness(send('admin_a', request, body), refusal, send('member_a', request, body))

  test('a typed refusal of a lower role draws it, as a 403 does', () => {
    assert.equal(round(audit, log, send('viewer_a', audit, typed)), 'same_object_served')
    assert.equal(
      round(audit, log, send('viewer_a', audit, {}, { status: 403 })),
      'same_object_served',
    )
    const list: Request = { method: 'GET', path: '/api/trpc/audit.list' }
    const served = { result: { data: [{ actor: 'Ines Okafor' }] } }
    const refused = send('viewer_a', list, trpcError('FORBIDDEN', 403))
    assert.equal(round(list, served, refused), 'same_object_served')
  })

  test('any other answer, operation or selection draws none', () => {
    const near: Record<string, KisFact> = {
      served: send('viewer_a', audit, log),
      validation: send('viewer_a', audit, gqlRefusal('BAD_USER_INPUT')),
      deadSession: send('viewer_a', audit, gqlRefusal('UNAUTHENTICATED')),
      multiStatus: send('viewer_a', audit, typed, { status: 207 }),
      otherTenant: send('member_x', audit, typed),
      otherOperation: send('viewer_a', gql('query { billing { id } }'), typed),
      otherOperation403: send('viewer_a', gql('query { billing { id } }'), {}, { status: 403 }),
      widerSelection: send('viewer_a', gql('query { auditLogs { id actor ip } }'), typed),
    }
    for (const [name, refusal] of Object.entries(near))
      assert.equal(round(audit, log, refusal), null, name)
  })

  test('an inline literal names an object, and a refusal shared by every role serves nobody', () => {
    const one = gql('query { payroll(id: 9) { id owner } }')
    assert.equal(round(one, GQL_SERVED, send('viewer_a', one, typed)), null)
    assert.equal(round(audit, typed, send('viewer_a', audit, typed)), null)
  })
})
