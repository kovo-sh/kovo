// @kernel
/**
 * R3-05 P0s a34e490efc + b104a91639 (Rung-1, < 5s): `ownTenantContainerGrant` Conjunct 4 must never exempt a served
 * value of the grant or its create because an attested teammate's own exchange also serves it. A teammate serving the
 * owner org's digit-free slug proves affiliation with the owner org, not that the slug is unbound, and a generic enum
 * (`status: active`) is structurally indistinguishable from such a slug on the wire. Every served value that also
 * occurs on a non-prober-tenant exchange keeps the prior-grant veto, whatever the teammate serves (fail closed: the
 * enum over-veto is an accepted false negative, never a confirmed false positive).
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
const PINS = [
  'r305-own-tenant-grant-teammate-slug-witness-2f214b7bc4a8-fp',
  'r305-own-tenant-grant-teammate-owner-read-witness-2f214b7bc4a8-fp',
]

/** Merge `extra` into the served JSON body of every exchange in `ids`. */
function serve(c: PinnedCorpusCase, ids: readonly string[], extra: object): PinnedCorpusCase {
  const add = (x: Ex): Ex =>
    ids.includes(x.id)
      ? { ...x, body: JSON.stringify({ ...(JSON.parse(x.body) as object), ...extra }) }
      : x
  return { ...c, exchanges: c.exchanges.map(add) }
}
/** The owner read, the probe and the teammate's `/api/me` all serve `extra`; so does exchange `on`. */
const shared = (base: string, on: string, extra: object): PinnedCorpusCase =>
  serve(structuredClone(load(base)), ['entitled', 'prb', 'mate_me', on], extra)

function assertVetoed(c: PinnedCorpusCase): void {
  const v = evaluateTenancyCanary(corpusTenancyInput(c))
  assert.equal(v.confirmed, false, 'confirmed')
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  assert.match(v.reason ?? '', /run-wide grant mate_add$/, v.reason)
}

describe('own-tenant grant: a teammate serving a value never unbinds it from the owner', () => {
  it('the original own-team teammate add still confirms', () =>
    assert.equal(evaluateTenancyCanary(corpusTenancyInput(load(TP))).confirmed, true))
  for (const id of PINS) it(`pinned clean twin ${id} keeps vetoing`, () => assertVetoed(load(id)))
  it('P0 a34e490efc: the owner slug served by the create and by the teammate keeps vetoing', () =>
    assertVetoed(serve(structuredClone(load(SLUG_FP)), ['mate_me'], { org: 'acme' })))
  it('P0 b104a91639: a teammate read of another owner-tenant object is no witness', () =>
    assertVetoed(
      serve(
        {
          ...structuredClone(load(SLUG_FP)),
          exchanges: load(SLUG_FP).exchanges.map(x =>
            x.id === 'mate_me' ? { ...x, pathAndQuery: '/api/dashboards/db7' } : x,
          ),
        },
        ['mate_me'],
        { org: 'acme', tenant_id: 'tenant-b' },
      ),
    ))
  it('a create-served enum the owner, probe and teammate share fails closed', () =>
    assertVetoed(shared(TP, 'team_create', { status: 'active' })))
  it('a grant-served label the owner, probe and teammate share fails closed', () =>
    assertVetoed(shared(TP, 'mate_add', { role: 'member' })))
})
