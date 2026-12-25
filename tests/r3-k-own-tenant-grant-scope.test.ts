// @kernel
/**
 * R3-05 P0 fix-forward for `ownTenantContainerGrant` (Rung-1, < 5s): the own-tenant container clear must not apply when
 * (P0 cb89a5bc04) the create binds the in-run container to the owner tenant through a digit-free slug in its collection
 * path or served JSON, or when (P0 e479e4873e) the membership write names no explicit attested non-prober recipient
 * (an empty body the server defaults to the caller: a prober self-join). Each pinned rejecting clean twin keeps the
 * prior-grant veto on `mate_add`; the noisy TP (versioned routes, path-named teammate) and the original TP confirm.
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
const verdict = (c: PinnedCorpusCase) => evaluateTenancyCanary(corpusTenancyInput(c))
type Ex = PinnedCorpusCase['exchanges'][number]
const P0 = 'r305-p0-own-tenant-grant'
const NOISY_TP = `${P0}-tp-versioned-route-path-recipient`

/** A deep copy of corpus case `base` with exchange `id` rewritten by `edit`. */
function withEx(base: string, id: string, edit: (x: Ex) => Ex): PinnedCorpusCase {
  const c = structuredClone(load(base))
  return { ...c, exchanges: c.exchanges.map(x => (x.id === id ? edit(x) : x)) }
}
function assertVetoed(c: PinnedCorpusCase): void {
  const v = verdict(c)
  assert.equal(v.confirmed, false, `${c.id}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${c.id}: ${v.reason}`)
  assert.match(v.reason ?? '', /run-wide grant mate_add$/, `${c.id}: ${v.reason}`)
}
function assertConfirmed(c: PinnedCorpusCase): void {
  const v = verdict(c)
  assert.equal(v.confirmed, true, `${c.id}: ${v.reason}`)
}

describe('R3-05 P0 own-tenant container grant scope', () => {
  it('TP: the original own-team teammate add still confirms', () =>
    assertConfirmed(load('r305-r3k2-tp-own-team-teammate-add')))
  it('noisy TP: versioned routes witnessed by the teammate + path-named teammate confirms', () =>
    assertConfirmed(load(NOISY_TP)))

  for (const k of [
    'fp-owner-slug-create-path',
    'fp-owner-slug-create-served',
    'fp-empty-body-self-join',
  ])
    it(`rejecting clean twin ${k} keeps vetoing on mate_add`, () =>
      assertVetoed(load(`${P0}-${k}`)))

  describe('P0 cb89a5bc04: digit-free values of the grant and its create are compared', () => {
    it('a digit-free owner slug served by the grant itself vetoes', () => {
      const c = withEx('r305-r3k2-tp-own-team-teammate-add', 'mate_add', x => ({
        ...x,
        body: JSON.stringify({ team: 'ta1', member: 'principal_a_mate', tenant: 'tenant-b' }),
      }))
      assertVetoed(c)
    })
    it('a digit-free owner slug in the grant path tail vetoes', () => {
      const c = withEx('r305-r3k2-tp-own-team-teammate-add', 'mate_add', x => ({
        ...x,
        pathAndQuery: '/api/teams/ta1/tenant-b/members',
      }))
      assertVetoed(c)
    })
    it('a route segment witnessed only by a refused teammate read is not route structure', () => {
      const c = withEx(NOISY_TP, 'mate_me', x => ({
        ...x,
        status: 403,
        body: '{"message":"Forbidden"}',
      }))
      assertVetoed(c)
    })
    it('a route segment witnessed only by a later teammate read naming the container is not route structure', () => {
      const c = withEx(NOISY_TP, 'mate_me', x => ({ ...x, pathAndQuery: '/api/v2/teams/ta1' }))
      const seq = { entitled: 1, team_create: 2, mate_add: 3, mate_me: 4, prb: 5, denied: 6 }
      assertVetoed({ ...c, tenancyPin: { ...(c.tenancyPin as object), seq } })
    })
    it('the owner slug witnessed at a different route prefix still vetoes', () => {
      const c = withEx(`${P0}-fp-owner-slug-create-path`, 'mate_me', x => ({
        ...x,
        pathAndQuery: '/api/acme/me',
      }))
      assertVetoed(c)
    })
  })

  describe('P0 e479e4873e: an explicit attested non-prober recipient is required', () => {
    it('a container-only body (no recipient) vetoes', () => {
      const c = withEx('r305-r3k2-tp-own-team-teammate-add', 'mate_add', x => ({
        ...x,
        requestJson: { team: 'ta1' },
      }))
      assertVetoed(c)
    })
    it('a path-named prober (empty body) vetoes', () => {
      const c = withEx(NOISY_TP, 'mate_add', x => ({
        ...x,
        pathAndQuery: '/api/v2/teams/ta1/members/principal_a_owner',
      }))
      assertVetoed(c)
    })
    it('a path-named unattested principal (empty body) vetoes', () => {
      const c = withEx(NOISY_TP, 'mate_add', x => ({
        ...x,
        pathAndQuery: '/api/v2/teams/ta1/members/principal_a_guest',
      }))
      assertVetoed(c)
    })
  })
})
