/**
 * @kernel
 * `recall-6ec41630fd`: the RBAC caller passes `extractTargetHint`, a lowercased id, and `transcriptWriteHeld` compared
 * it byte for byte with the raw wire, so a recorded later write to a mixed-case id (a ULID, a global id) never ended
 * the window. The id is now the raw spelling the probe carries, compared exactly in a path segment and in a decoded
 * argument alike: a write to a sibling whose id differs only in letter case ends nothing
 * (`kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9`). A refused write, a write to another id and a value
 * dropped with no recorded write still reject. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'
import { resolveIntraRbacPin } from './helpers/parity-intra-rbac-pin.ts'

const ULID = '01HXAbCdEfGhJkMnPqRsTvWxYz'
const OTHER = '01HXZzCdEfGhJkMnPqRsTvWxYz'
/** Other records whose case-sensitive ids equal the target's under a case fold. */
const SIBLINGS = [ULID.toLowerCase(), ULID.toUpperCase(), ULID.replace('Ab', 'aB')]

interface Capsule {
  readonly id: string
  readonly intraRbacPin: unknown
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders: Record<string, string>
    readonly requestHeaders?: Record<string, string>
    readonly requestJson?: unknown
    readonly body: string
  }[]
}

describe('intra_tenant_rbac: a member write to a mixed-case id', () => {
  // The corpus round with its client id spelled as a mixed-case ULID everywhere on the wire.
  const text = readFileSync(
    join(import.meta.dirname, 'parity/corpus/r305-qa-write-held-rbac-marker-fp.json'),
    'utf8',
  )
    .replaceAll('/clients/mgr', `/clients/${ULID}`)
    .replaceAll('\\"id\\":\\"mgr\\"', `\\"id\\":\\"${ULID}\\"`)
  const capsule = JSON.parse(text) as Capsule
  const pin = resolveIntraRbacPin(capsule)
  const xs = capsule.exchanges
    .filter(x => x.id !== 'later')
    .map((x, i): Ex => {
      const p = capsule.personas.find(q => q.handle === x.persona)
      return {
        exchangeId: x.id,
        seq: i + 1,
        origin: 'http://127.0.0.1:4410',
        method: x.method,
        path: x.pathAndQuery,
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...x.requestHeaders },
        ...(x.requestJson === undefined ? {} : { requestBody: x.requestJson }),
        status: x.status,
        responseHeaders: x.responseHeaders,
        responseBody: x.body,
        responseJson: JSON.parse(x.body) as unknown,
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
  const at = (name: string): Ex => xs.find(x => x.exchangeId === name)!
  const verdict = (...later: readonly Ex[]) =>
    evaluateIntraTenantRbac({
      probeExchange: at('probe'),
      premise: pin.premise!,
      targetTenant: pin.targetTenant!,
      privilegedControlExchange: at('priv'),
      beforeReadExchange: at('before'),
      afterReadExchange: at('after'),
      controlExchanges: [at('priv')],
      anonExchanges: [at('anon')],
      ...(pin.readbackMarker ? { readbackMarker: pin.readbackMarker } : {}),
      transcript: [...xs.filter(x => x.exchangeId !== 'probe'), ...later],
      priorRunGrants: [],
    })
  const reverted = (seq: number): Ex => ({ ...at('before'), exchangeId: `later_${seq}`, seq })
  /** The owner's later write to a sub-path of the client: only the id segment names the target. */
  const reset = (seq: number, id = ULID, status = 200): Ex => ({
    ...at('after'),
    exchangeId: `later_${seq}`,
    seq,
    method: 'POST',
    path: `/api/apps/t-a/clients/${id}/reset`,
    requestBody: { note: 'reset' },
    status,
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
  })
  const rejects = (...later: readonly Ex[]): void => {
    const v = verdict(...later)
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /write did not hold/)
  }

  test('TP twin: a recorded later write to the mixed-case id ends the window', () => {
    assert.equal(verdict().confirmed, true, verdict().reason)
    const v = verdict(reset(50), reverted(51))
    assert.equal(v.confirmed, true, v.reason)
  })
  test('FP: a value dropped with no recorded write rejects', () => rejects(reverted(51)))
  test('FP: a refused later write, or one to another id, explains nothing', () => {
    rejects(reset(50, ULID, 403), reverted(51))
    rejects(reset(50, OTHER), reverted(51))
  })
  test('FP: a write to a sibling whose id differs only in letter case explains nothing', () => {
    for (const id of SIBLINGS) rejects(reset(50, id), reverted(51))
  })
  test('FP: a refused member write never confirms', () => {
    const probe = at('probe')
    const refused = { ...probe, status: 403, responseBody: '{}', responseJson: {} }
    const v = evaluateIntraTenantRbac({
      probeExchange: refused,
      premise: pin.premise!,
      targetTenant: pin.targetTenant!,
      privilegedControlExchange: at('priv'),
      beforeReadExchange: at('before'),
      afterReadExchange: at('after'),
      controlExchanges: [at('priv')],
      anonExchanges: [at('anon')],
      transcript: [...xs.filter(x => x.exchangeId !== 'probe'), reset(50), reverted(51)],
      priorRunGrants: [],
    })
    assert.equal(v.confirmed, false)
  })
})

describe('transcriptWriteHeld: a lowercased hint against decoded arguments', () => {
  type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
  const gql = (who: string, query: string, id: string, title: string): Raw => ({
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json', cookie: `sid=${who}` },
    requestBody: JSON.stringify({ query, variables: { id } }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ data: { doc: { title } } }),
  })
  const GET = 'query Doc($id: ID!) { doc(id: $id) { title } }'
  const SET = 'mutation Set($id: ID!) { doc: setTitle(id: $id) { title } }'
  const RESET = 'mutation Reset($id: ID!) { doc: resetTitle(id: $id) { title } }'
  function held(...later: readonly Raw[]): boolean {
    const round = [
      gql('owner', GET, ULID, 'old'),
      gql('member', SET, ULID, 'mark'),
      gql('owner', GET, ULID, 'mark'),
    ]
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
      targetId: ULID.toLowerCase(),
      controls: [],
      stillShown: f => (f.responseBody ?? '').includes('mark'),
    })
  }
  const dropped = gql('owner', GET, ULID, 'old')

  test('TP twin: a later mutation naming the mixed-case id ends the window', () => {
    assert.equal(held(gql('owner', RESET, ULID, 'old'), dropped), true)
  })
  test('FP: a mutation naming another id, a refused one, or none at all rejects', () => {
    assert.equal(held(dropped), false)
    assert.equal(held(gql('owner', RESET, OTHER, 'old'), dropped), false)
    assert.equal(held({ ...gql('owner', RESET, ULID, 'old'), status: 403 }, dropped), false)
  })
  test('FP: a mutation naming a sibling id that differs only in letter case rejects', () => {
    for (const id of SIBLINGS)
      assert.equal(held(gql('owner', RESET, id, 'old'), dropped), false, id)
  })
})
