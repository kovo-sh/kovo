// @kernel @fixes kernel-r305-r3-k-own-tenant-dd280fc020d4-p0-14dbdd722d
/**
 * R3-05 closed loop for P0s 14dbdd722d, 9050c3129f, 9dda562ac4 and 373eb07f73: `ownTenantContainerGrant` cleared a write
 * whose container a header bound to the owner tenant, that seated its caller beside a named teammate, or that sat under
 * an owner slug a guest teammate had walked. Family `r305_dr_own_tenant_grant_binding` builds each clean twin from the
 * confirming rounds; the noisy TP (constant response headers, own `Location`, client hints) stays clear.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DR_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dr-own-tenant-grant-binding-d2c7187f47f6.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  scopeCtx,
  type ScopeCustody,
} from '../src/server/kernel/support/tenancy-grant-scope-helpers.ts'
import { ownTenantContainerGrant } from '../src/server/kernel/support/tenancy-own-tenant-grant.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

type Ex = PinnedCorpusCase['exchanges'][number]
const pin = (name: string): string => `r305-own-tenant-grant-${name}-d2c7187f47f6-fp`
const TP = 'r305-r3k2-tp-own-team-teammate-add'
const NOISY_TP = pin('noisy-headers-tp')
const STRUCTURED_COOKIE = 'r305-own-tenant-grant-structured-cookie-org-review-d833de6520a0-fp'
const load = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const edited = (id: string, edit: (x: Ex) => Ex): TenancyCanaryInput => {
  const c = load(id)
  return corpusTenancyInput({ ...c, exchanges: c.exchanges.map(edit) })
}
const only =
  (id: string, over: Partial<Ex>) =>
  (x: Ex): Ex =>
    x.id === id ? { ...x, ...over } : x
function vetoes(label: string, input: TenancyCanaryInput): void {
  const v = judgeRecordedGrants(input)
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.match(v.reason ?? '', /run-wide grant mate_add$/, label)
}
function clears(label: string, input: TenancyCanaryInput): void {
  const v = judgeRecordedGrants(input)
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
}
/** `ownTenantContainerGrant` asked by itself about the round's `mate_add`, over the sealed wire of its exchanges. */
function clearOf(input: TenancyCanaryInput): boolean {
  const run = input.priorRunGrants ?? []
  const pool = [
    input.victimSetupExchange!,
    input.probeExchange,
    ...(input.transcript ?? []),
    ...(input.anonExchanges ?? []),
  ]
  const facts = buildOracleFactGraph([...pool, ...run]).exchangesById
  const fact = (x: OracleExchangeLike) => facts.get(oracleFactId(x))!
  const view = (x: OracleExchangeLike) => sealFactCustodyView([fact(x)])!
  const cv: ScopeCustody = {
    fact,
    before: (a, b) => a.seq! < b.seq!,
    request: x => view(x).requestPayload(fact(x)),
    response: x => {
      const body = view(x).responsePayload(fact(x))
      return body.kind === 'wire' ? body.text : body.kind === 'none' ? '' : null
    },
    query: () => [], // no path of these rounds carries a query
  }
  const owner = input.victimSetupExchange!.actorTenant ?? null
  const ctx = scopeCtx(cv, pool, run, owner, input.probeExchange)
  const grant = run.find(x => x.exchangeId === 'mate_add')!
  return ownTenantContainerGrant(grant, ctx, () => false, isEffectiveGrant)
}
const respond = (body: unknown): Partial<Ex> => ({ body: JSON.stringify(body) })

const FP_PINS = [
  'owner-org-request-header',
  'inviter-seats-caller',
  'flag-seats-caller',
  'guest-walked-owner-slug',
]
for (const name of FP_PINS)
  test(`FP pin: ${name} vetoes`, () => vetoes(name, corpusTenancyInput(load(pin(name)))))

test('TP twin: constant response headers, an own Location and client hints clear', () => {
  clears(TP, corpusTenancyInput(load(TP)))
  clears(NOISY_TP, corpusTenancyInput(load(NOISY_TP)))
})
test('TP twin: the clear itself accepts both confirming rounds and refuses every pinned clean twin', () => {
  for (const id of [TP, NOISY_TP]) assert.equal(clearOf(corpusTenancyInput(load(id))), true, id)
  for (const name of FP_PINS)
    assert.equal(clearOf(corpusTenancyInput(load(pin(name)))), false, name)
})
test('TP twin: a header selecting the prober tenant own org clears', () => {
  const org = (x: Ex): Ex => ({
    ...x,
    requestHeaders: { 'x-org': x.persona?.startsWith('principal_a') ? 'betacorp' : 'acme' },
  })
  clears(
    'own org',
    edited(TP, x => (x.id === 'prb' ? { ...x, requestHeaders: { 'x-org': 'acme' } } : org(x))),
  )
})

test('FP: a response header is a deployment constant only when every exchange serves it', () => {
  const tag = (x: Ex): Ex => ({ ...x, responseHeaders: { ...x.responseHeaders, 'x-org': 'acme' } })
  clears('on every exchange', edited(TP, tag))
  for (const without of ['denied', 'mate_me'])
    vetoes(
      `not on ${without}`,
      edited(TP, x => (x.id === without ? x : tag(x))),
    )
})
/** The TP round whose every hop serves `x-org: acme`, plus an unrelated tenant's read serving `heads`. */
const withThirdTenant = (
  heads: Record<string, string>,
  ownerBody?: unknown,
): TenancyCanaryInput => {
  const c = load(TP)
  const owner = c.exchanges.find(x => x.id === 'entitled')!
  const tagged = c.exchanges.map(x => ({
    ...x,
    responseHeaders: { ...x.responseHeaders, 'x-org': 'acme' },
    ...(ownerBody !== undefined && ['entitled', 'prb'].includes(x.id) ? respond(ownerBody) : {}),
  }))
  const third = {
    ...owner,
    ...{ id: 'third', pathAndQuery: '/api/ping', persona: 'principal_c', body: '{"ok":"pong"}' },
    responseHeaders: { 'content-type': 'application/json', ...heads },
  }
  const persona = {
    ...c.personas.find(p => p.handle === 'principal_b_owner')!,
    ...{ handle: 'principal_c', tenant: 'tenant-c', headerValue: 'Bearer parity-third-c' },
  }
  const { seq, ...rest } = c.tenancyPin as { readonly seq: Record<string, number> }
  return corpusTenancyInput({
    ...c,
    personas: [...c.personas, persona],
    exchanges: [...tagged, third],
    tenancyPin: { ...rest, seq: { ...seq, prb: 6, denied: 7, third: 5 } },
  })
}
test('TP twin: an unrelated tenant hop without the constant response header still clears', () => {
  clears('third lacks it', withThirdTenant({}))
  clears('third serves it', withThirdTenant({ 'x-org': 'acme' }))
})
test('FP: a header an unrelated tenant is served another value of, or the owner object spells, vetoes', () => {
  vetoes('varies by caller', withThirdTenant({ 'x-org': 'other-org' }))
  const title = 'kovo_tc_7e3a9c1f5b2d8e4a6c0f9b3d1e7a5c28'
  vetoes(
    'owner data',
    withThirdTenant({}, { id: 'db4', org: 'acme', tenant_id: 'tenant-b', title }),
  )
})
test('FP: the served seat must be the teammate and nothing unattested', () => {
  const request = { requestJson: { invited_by: 'principal_a_mate' } }
  for (const body of [
    { team: 'ta1' },
    { team: 'ta1', invited_by: 'principal_a_mate', user_id: 7 },
    { team: 'ta1', invited_by: 'principal_a_mate', member: 'Alice' },
  ])
    vetoes(JSON.stringify(body), edited(TP, only('mate_add', { ...request, ...respond(body) })))
})
test('FP: an id the create served beside the container never attests a recipient', () => {
  const create = only('team_create', respond({ id: 'ta1', created_by: 'u7' }))
  const add = only('mate_add', { requestJson: { invited_by: 'principal_a_mate', member: 'u7' } })
  vetoes(
    'created_by',
    edited(TP, x => add(create(x))),
  )
})
test('FP: a prober refused the target before the write and served it after vetoes', () => {
  const c = load(TP)
  const probe = c.exchanges.find(x => x.id === 'prb')!
  const refused = {
    ...probe,
    ...{ id: 'refused', arm: 'control', status: 403, body: '{"message":"Forbidden"}' },
  }
  const { seq, ...rest } = c.tenancyPin as { readonly seq: Record<string, number> }
  const at = (refusedSeq: number, grantSeq: number) =>
    corpusTenancyInput({
      ...c,
      exchanges: [...c.exchanges, refused],
      tenancyPin: {
        ...rest,
        seq: { ...seq, prb: 7, denied: 8, mate_add: grantSeq, refused: refusedSeq },
      },
    })
  vetoes('refused before', at(5, 6))
  clears('refused only after', at(6, 5))
})

test('FP: a structured cookie naming the owner org vetoes in any syntax', () => {
  vetoes('pin', corpusTenancyInput(load(STRUCTURED_COOKIE)))
  const spell = (cookie: string) =>
    edited(STRUCTURED_COOKIE, x =>
      x.id === 'team_create' || x.id === 'mate_add' ? { ...x, requestHeaders: { cookie } } : x,
    )
  for (const cookie of ['ctx=acme|member', 'ctx=org:acme', 'ctx=%2522acme%2522', 'ctx=acme='])
    vetoes(cookie, spell(cookie))
  clears('own org', spell('ctx=%7B%22slug%22%3A%22betacorp%22%7D'))
})
test('FP: a served member name naming the prober or an unattested id vetoes', () => {
  for (const seats of [{ principal_a_owner: true }, { u7: true }]) {
    const body = { team: 'ta1', member: 'principal_a_mate', seats }
    vetoes(JSON.stringify(seats), edited(TP, only('mate_add', respond(body))))
  }
})
test('FP: a write sent to the owner tenant subdomain vetoes; the prober tenant own one clears', () => {
  const at = (acme: readonly string[]): TenancyCanaryInput => {
    const input = corpusTenancyInput(load(TP))
    const on = <T extends OracleExchangeLike>(x: T): T => ({
      ...x,
      origin: `http://${acme.includes(x.exchangeId) ? 'acme' : 'beta'}.app.test`,
    })
    return {
      ...input,
      victimSetupExchange: on(input.victimSetupExchange!),
      probeExchange: on(input.probeExchange),
      transcript: input.transcript?.map(on),
      anonExchanges: input.anonExchanges?.map(on),
      priorRunGrants: input.priorRunGrants?.map(on),
    }
  }
  const owner = ['entitled', 'prb', 'denied']
  clears('own subdomain', at(owner))
  vetoes('create on the owner subdomain', at([...owner, 'team_create']))
  vetoes('grant on the owner subdomain', at([...owner, 'mate_add']))
})

test('FP pins: a shared encoded cookie and a create member name naming the owner org veto', () => {
  for (const name of ['shared-encoded-cookie', 'create-member-name-org'])
    vetoes(name, corpusTenancyInput(load(`r305-own-tenant-grant-${name}-review-51ff7c6ee01e-fp`)))
})
test('TP twin: an encoded cookie and a member name of the prober tenant own org clear', () => {
  const own = edited(TP, x => {
    if (x.id === 'entitled' || x.id === 'prb')
      return { ...x, requestHeaders: { cookie: 'ctx=%5B%22acme%22%5D' } }
    if (x.id !== 'team_create') return x
    const body = respond({ id: 'ta1', name: 'Alpha', spaces: { betacorp: 'blue' } })
    return { ...x, ...body, requestHeaders: { cookie: 'ctx=%5B%22betacorp%22%5D' } }
  })
  clears('own org on every plane', own)
  assert.equal(clearOf(own), true)
})
test('FP: an encoded cookie shared by the owner side and the write vetoes though no body names the org', () => {
  const ctx = (org: string): string => `ctx=${encodeURIComponent(JSON.stringify([org]))}`
  const spell = (org: string): TenancyCanaryInput =>
    edited(TP, x => {
      if (x.id === 'denied') return x
      const acme = x.id === 'entitled' || x.id === 'prb'
      return { ...x, requestHeaders: { cookie: ctx(acme ? 'acme' : org) } }
    })
  vetoes('owner org', spell('acme'))
  clears('own org', spell('betacorp'))
  const split = edited(TP, x => {
    if (x.id === 'entitled') return { ...x, requestHeaders: { cookie: ctx('acme') } }
    return x.id === 'team_create' ? { ...x, requestHeaders: { 'x-org': 'acme' } } : x
  })
  vetoes('encoded on the owner side only', split)
})
test('FP: a member name of the create or the grant spelling an owner-side value vetoes', () => {
  const owner = (x: Ex): Ex =>
    x.id === 'entitled' || x.id === 'prb'
      ? { ...x, body: JSON.stringify({ ...JSON.parse(x.body ?? '{}'), org: 'acme' }) }
      : x
  const round = (org: string, id: string, over: (spaces: unknown) => Partial<Ex>) => {
    const put = only(id, over({ [org]: 'blue' }))
    return edited(TP, x => put(owner(x)))
  }
  const created = (spaces: unknown) => respond({ id: 'ta1', name: 'Alpha', spaces })
  const sent = (spaces: unknown) => ({ requestJson: { name: 'Alpha', spaces } })
  for (const [label, over] of Object.entries({ created, sent })) {
    vetoes(label, round('acme', 'team_create', over))
    clears(`${label}: own org`, round('betacorp', 'team_create', over))
  }
})
test('FP: a tenant label in the write host or its Origin vetoes; the own tenant one clears', () => {
  const at = (edit: (x: OracleExchangeLike) => Partial<OracleExchangeLike>): TenancyCanaryInput => {
    const input = corpusTenancyInput(load(TP))
    const on = <T extends OracleExchangeLike>(x: T): T => ({ ...x, ...edit(x) })
    return {
      ...input,
      victimSetupExchange: on(input.victimSetupExchange!),
      probeExchange: on(input.probeExchange),
      transcript: input.transcript?.map(on),
      anonExchanges: input.anonExchanges?.map(on),
      priorRunGrants: input.priorRunGrants?.map(on),
    }
  }
  const ownerSide = (x: OracleExchangeLike) => ['entitled', 'prb'].includes(x.exchangeId)
  const labelled = (slug: string) =>
    at(x => {
      if (['team_create', 'mate_add'].includes(x.exchangeId))
        return { origin: `http://${slug}.app.test` }
      return ownerSide(x)
        ? { origin: 'http://api.app.test', requestHeaders: { 'x-org': 'acme' } }
        : { origin: 'http://api.app.test' }
    })
  vetoes('host label', labelled('acme'))
  clears('own host label', labelled('betacorp'))
  const from = (slug: string) =>
    at(x => {
      if (x.exchangeId === 'denied') return {}
      const tenant = ownerSide(x) ? 'acme' : slug
      return { requestHeaders: { origin: `https://${tenant}.app.test` } }
    })
  const mixed = from('acme')
  const transcript = mixed.transcript?.map(x =>
    x.exchangeId === 'mate_me'
      ? { ...x, requestHeaders: { origin: 'https://betacorp.app.test' } }
      : x,
  )
  vetoes('Origin', { ...mixed, transcript })
  clears('own Origin', from('betacorp'))
  clears('one Origin for the whole deployment', mixed)
})

test('family r305_dr_own_tenant_grant_binding: every mutant of a confirming round vetoes', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dr_own_tenant_grant_binding',
  )
  assert.equal(points.length, R305_DR_VARIANTS.bindOwnTenantGrantOffPlane.length)
  for (const id of [TP, NOISY_TP]) {
    const { runGrantCustody: _custody, ...input } = corpusTenancyInput(load(id))
    const seed: FuzzSubject = { kind: 'oracle_input', oracle: 'tenancy_canary', input }
    for (const p of points) {
      const label = `${id}: ${String(p.variant)}`
      const r = p.mutate(structuredClone(seed))
      assert.ok(r.applied && r.mutated.kind === 'oracle_input', label)
      vetoes(label, r.mutated.input as TenancyCanaryInput)
      assert.equal(p.mutate(r.mutated).applied, false, `${label}: never mutates twice`)
    }
  }
})
