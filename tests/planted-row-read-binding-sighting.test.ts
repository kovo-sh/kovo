/**
 * @kernel DJ6 G4 planted HTML row read (`plantedReadId`): the foreign-sighting veto keys on the planted row's bare pk,
 * never on the owner's path spelling. A prober earlier served a link to the owner's row under ANOTHER route spelling
 * (a flat alias, a relative link, a query handle) already knew the object, so the read never binds; the third
 * tenant's exact-target refusal (a swap denial witness) stays exempt, so the bare exact-target TP still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { sealPlantedRow } from '../src/domain/persona.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4482'
const MARKER = 'kovo_tc_7b1e3d5f9a2c4e6b8d0f1a3c5e7b9d2f'
interface Who {
  readonly persona: string
  readonly tenant: string
}
const A: Who = { persona: 'owner_a', tenant: 'dsja' }
const B: Who = { persona: 'member_b', tenant: 'dsjb' }
const C: Who = { persona: 'member_c', tenant: 'dsjc' }
const page = (t: string): string =>
  `<!doctype html><html><body><main><p>${t}</p></main></body></html>`
interface Spec {
  readonly id: string
  readonly seq: number
  readonly who: Who | null
  readonly path: string
  readonly status?: number
  readonly body?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
const ex = (s: Spec): TenancyCanaryExchange => ({
  exchangeId: s.id,
  seq: s.seq,
  origin: ORIGIN,
  method: 'GET',
  path: s.path,
  requestHeaders: s.who ? { cookie: `sessionid=${s.who.persona}` } : {},
  status: s.status ?? 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
  responseBody: s.body ?? '',
  actorPersona: s.who?.persona ?? null,
  actorTenant: s.who?.tenant ?? null,
  actorRole: s.who ? 'member' : null,
  credentialFingerprint: s.who ? (s.fp ?? `fp-${s.who.persona}`) : null,
})

const AT = '/dsja/c7/review/1/view'
const seed = ex({ id: 'seed', seq: 1, who: A, path: AT, body: page(MARKER), fp: 'fp-a1' })
const ownerKey = buildOracleFactGraph([seed]).exchanges[0]!.canonicalActor!
const ledger = {
  entries: [
    {
      observation: {
        kind: 'planted_row_custody' as const,
        holders: [ownerKey],
        row: sealPlantedRow(MARKER, {
          table: 'reviews',
          pkCol: 'id',
          markerCol: 'body',
          pk: '1',
          fkParents: [
            { fkCol: 'container_id', parentTable: 'containers', parentPkCol: 'id', parentPk: '7' },
          ],
          ownerFkWalk: 'owned',
        }),
        readback: 'seed',
      },
      anchor: { exchangeId: 'seed', sentOrder: 1, doneOrder: 2 },
    },
  ],
  refusals: [],
  principals: [],
}
const third: Spec = { id: 'third', seq: 10, who: C, path: AT, status: 404, body: page('Not found') }

function plantedRead(controls: readonly Spec[]) {
  const probe = ex({ id: 'prb', seq: 20, who: B, path: AT, body: page(MARKER) })
  const anon = ex({
    id: 'anon',
    seq: 21,
    who: null,
    path: AT,
    status: 302,
    headers: { location: '/login' },
  })
  return evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: MARKER,
    hostMintLedger: [
      {
        canary: MARKER,
        ownerPersona: A.persona,
        ownerTenant: A.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'seed',
        plantedRow: { table: 'reviews', pk: '1' },
      },
    ],
    bindingLedger: ledger,
    victimSetupExchange: seed,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [seed, ...controls.map(ex), anon],
  })
}
const leak = (href: string): Spec => ({
  id: 'leak',
  seq: 5,
  who: B,
  path: '/dsjb/inbox',
  body: page(`<a href="${href}">Shared review</a>`),
})

describe('DJ6 G4 planted read: the sighting veto keys on the bare pk (strict 0 FP)', () => {
  it('TP: a third tenant refused the exact target after the plant; the refusal is an exempt witness', () => {
    const v = plantedRead([third])
    assert.equal(v.confirmed, true, `${v.rejectedBy ?? ''} ${v.reason}`)
  })
  for (const href of ['/reviews/1', 'review/1/view', '/review?id=1', '/dsja/c7/review/1/view']) {
    it(`clean twin: the prober was earlier served the owner row as ${href} never binds`, () => {
      assert.equal(plantedRead([leak(href), third]).confirmed, false)
    })
  }
})
