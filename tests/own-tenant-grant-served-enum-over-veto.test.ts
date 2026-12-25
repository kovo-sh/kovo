// @kernel
/**
 * recall-45cf6d6674 (R3-05 kernel lane, Rung-1, < 5s): `ownTenantContainerGrant` Conjunct 4 compares every served
 * scalar of the grant and its create (P0 cb89a5bc04), so a generic served enum such as a `status` of `active` that the
 * owner's object also serves restored the prior-grant veto on an own-tenant teammate add. A digit-free served value
 * an attested teammate's own unrelated 2xx exchange also serves is shared, not an owner binding, and no longer vetoes;
 * an owner slug only the create serves, a run principal's persona or tenant, and a witness that names the container,
 * carries a probe anchor or was refused all keep the veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const load = (id: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as PinnedCorpusCase
type Ex = PinnedCorpusCase['exchanges'][number]
const TP = 'r305-r3k2-tp-own-team-teammate-add'
const SLUG_FP = 'r305-p0-own-tenant-grant-fp-owner-slug-create-served'

/** Merge `extra` into the served JSON body of every exchange in `ids`. */
function serve(c: PinnedCorpusCase, ids: readonly string[], extra: object): PinnedCorpusCase {
  const add = (x: Ex): Ex =>
    ids.includes(x.id)
      ? { ...x, body: JSON.stringify({ ...(JSON.parse(x.body) as object), ...extra }) }
      : x
  return { ...c, exchanges: c.exchanges.map(add) }
}
function edit(c: PinnedCorpusCase, id: string, f: (x: Ex) => Ex): PinnedCorpusCase {
  return { ...c, exchanges: c.exchanges.map(x => (x.id === id ? f(x) : x)) }
}
/** The owner read, the probe and the teammate's `/api/me` all serve `extra`; so does exchange `on`. */
const shared = (base: string, on: string, extra: object): PinnedCorpusCase =>
  serve(structuredClone(load(base)), ['entitled', 'prb', 'mate_me', on], extra)
const ACTIVE = { status: 'active' }

function assertVetoed(c: PinnedCorpusCase): void {
  const v = evaluateTenancyCanary(corpusTenancyInput(c))
  assert.equal(v.confirmed, false, 'confirmed')
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  assert.match(v.reason ?? '', /run-wide grant mate_add$/, v.reason)
}
function assertConfirmed(c: PinnedCorpusCase): void {
  const v = evaluateTenancyCanary(corpusTenancyInput(c))
  assert.equal(v.confirmed, true, v.reason)
}

describe('own-tenant grant: a served enum shared with a teammate is not an owner link', () => {
  it('TP: the create serves a status enum the owner read, probe and teammate also serve', () =>
    assertConfirmed(shared(TP, 'team_create', ACTIVE)))
  it('TP: the grant serves a role label the owner read, probe and teammate also serve', () =>
    assertConfirmed(shared(TP, 'mate_add', { role: 'member' })))

  it('clean twin: an owner slug only the create serves keeps vetoing', () =>
    assertVetoed(load(SLUG_FP)))
  it('clean twin: a shared enum beside an unwitnessed owner slug keeps vetoing', () =>
    assertVetoed(shared(SLUG_FP, 'team_create', ACTIVE)))
  it('clean twin: the enum with no teammate witness fails closed', () =>
    assertVetoed(serve(structuredClone(load(TP)), ['entitled', 'prb', 'team_create'], ACTIVE)))
  it('clean twin: a refused teammate exchange never witnesses', () =>
    assertVetoed(edit(shared(TP, 'team_create', ACTIVE), 'mate_me', x => ({ ...x, status: 403 }))))
  it('clean twin: a teammate exchange naming the container never witnesses', () =>
    assertVetoed(shared(TP, 'team_create', { ...ACTIVE, team: 'ta1' })))
  it('clean twin: a teammate exchange carrying the probe id never witnesses', () =>
    assertVetoed(
      edit(shared(TP, 'team_create', ACTIVE), 'mate_me', x => ({
        ...x,
        pathAndQuery: '/api/dashboards/db4',
      })),
    ))
  it('clean twin: the owner persona served on both sides stays an owner link', () =>
    assertVetoed(shared(TP, 'team_create', { lead: 'principal_b_owner' })))
  it('clean twin: the owner tenant served on both sides stays an owner link', () =>
    assertVetoed(shared(TP, 'team_create', { parent: 'tenant-b' })))
})
