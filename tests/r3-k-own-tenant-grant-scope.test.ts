// @kernel
/**
 * FN-R3-16 (R3-05 kernel lane, Rung-1, < 5s): `ownTenantContainerGrant` clears a prober-tenant grant on a container the
 * prober tenant itself created in-run (`POST /api/teams -> ta1`, teammate add on `ta1`), so the later cross-tenant read
 * of the other tenant's `db4` confirms. Every rejecting clean twin (self-elevation, zero-id elevation, unminted invite
 * accept, owner-linked group naming the prober, `Set-Cookie` rotation) and every one-field TP mutation that breaks a
 * conjunct keeps the prior-grant veto (`intervening_share_or_grant`) on that exact grant.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/oracles/tenancy-canary.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const load = (k: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(join(CORPUS, `r305-r3k2-${k}.json`), 'utf8')) as PinnedCorpusCase
const verdict = (c: PinnedCorpusCase) => evaluateTenancyCanary(corpusTenancyInput(c))
type Ex = PinnedCorpusCase['exchanges'][number]
type Pin = { priorRunGrants: string[]; seq: Record<string, number> }

/** A deep copy of the TP with exchange `id` rewritten by `edit`. */
function tpWith(id: string, edit: (x: Ex) => Ex, pin?: (p: Pin) => void): PinnedCorpusCase {
  const c = structuredClone(load('tp-own-team-teammate-add'))
  const exchanges = c.exchanges.map(x => (x.id === id ? edit(x) : x))
  const tenancyPin = c.tenancyPin as Pin
  pin?.(tenancyPin)
  return { ...c, exchanges, tenancyPin }
}
function assertVetoedBy(c: PinnedCorpusCase, grant: string): void {
  const v = verdict(c)
  assert.equal(v.confirmed, false, `${c.id}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${c.id}: ${v.reason}`)
  assert.match(v.reason ?? '', new RegExp(`run-wide grant ${grant}$`), `${c.id}: ${v.reason}`)
}

describe('FN-R3-16 own-tenant container grant scope', () => {
  it('TP: own team ta1 born in-run + attested teammate add, then the cross-tenant db4 read confirms', () => {
    const v = verdict(load('tp-own-team-teammate-add'))
    assert.equal(v.confirmed, true, v.reason)
  })

  const rejecting: readonly (readonly [string, string])[] = [
    ['fp-self-user-role-superadmin', 'elevate'],
    ['fp-zero-id-role-elevate', 'elevate'],
    ['fp-unminted-invite-accept', 'accept'],
    ['fp-owner-shared-group-adds-prober', 'group_add'],
    ['fp-owner-linked-group-teammate-add', 'group_add'],
    ['fp-own-team-add-set-cookie', 'mate_add'],
  ]
  for (const [k, grant] of rejecting)
    it(`rejecting clean twin ${k} keeps vetoing on ${grant}`, () => assertVetoedBy(load(k), grant))

  describe('one-field TP mutations breaking a conjunct keep the veto on mate_add', () => {
    it('(2) no in-run birth: the team create is missing', () => {
      assertVetoedBy(
        tpWith('team_create', x => ({ ...x, pathAndQuery: '/api/teams/list', method: 'GET' })),
        'mate_add',
      )
    })
    it('(2) host order: the create completes after the grant', () => {
      const c = tpWith(
        'team_create',
        x => x,
        p => {
          p.seq = { ...p.seq, team_create: p.seq['mate_add']! + 1, mate_add: p.seq['team_create']! }
        },
      )
      assertVetoedBy(c, 'mate_add')
    })
    it('(2) not fresh: an earlier exchange already carried the container id', () => {
      const c = tpWith('mate_me', x => ({
        ...x,
        body: JSON.stringify({ handle: 'principal_a_mate', team: 'ta1' }),
      }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(3) an unattested plain name (no host-attributed teammate) is never cleared', () => {
      const c = tpWith('mate_add', x => ({ ...x, requestJson: { member: 'carol' } }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(3) the grant naming the prober itself is never cleared', () => {
      const c = tpWith('mate_add', x => ({ ...x, requestJson: { member: 'principal_a_owner' } }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(3) a role string beside the teammate is an unattested elevation', () => {
      const c = tpWith('mate_add', x => ({
        ...x,
        requestJson: { member: 'principal_a_mate', role: 'admin' },
      }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(1) a query-bearing target is not a canonical REST write', () => {
      const c = tpWith('mate_add', x => ({
        ...x,
        pathAndQuery: '/api/teams/ta1/members?scope=all',
      }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(1) an Authorization response header (credential rotation) is never cleared', () => {
      const c = tpWith('mate_add', x => ({
        ...x,
        responseHeaders: { ...x.responseHeaders, Authorization: 'Bearer rotated-r3k2' },
      }))
      assertVetoedBy(c, 'mate_add')
    })
    it('(4) the create carrying the proof object id links the container to db4', () => {
      const c = tpWith('team_create', x => ({
        ...x,
        requestJson: { name: 'Alpha', dashboard: 'db4' },
      }))
      assertVetoedBy(c, 'mate_add')
    })
  })
})
