// @kernel
/**
 * R3-05 P0 1f445ae148 / 957531fdcf: a third tenant's plain read on a foreign lab fork hands nothing over, unless it names
 * principal_a itself. A directory row binds an identity principal_a holds to an id no principal_a hop shows, and an id-keyed
 * map shows an id only as a member name; an owner response naming that id addresses the record. Real kernel, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import type { HostUniverseStamp } from '../src/server/kernel/support/tenancy-foreign-fork.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'
import {
  pinnedCase,
  pinnedLiveSignature,
  pinnedVerdict,
  pinSignature,
  variantOf,
} from './helpers/pinned-case-variant.ts'
import { mapTenancyExchanges } from './helpers/tenancy-exchange-map.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ROW_PIN = 'r305-p50dib-directory-row-binds-assignee-02a1fd0e5132-fp'
const KEYED_PIN = 'r305-p50dib-directory-id-keyed-map-02a1fd0e5132-fp'
/** R3-05 review: the held name is only a member name. */
const NAME_KEYED_PIN = 'r305-p50dib-review-name-keyed-directory-fp'
const FORKS: Readonly<Record<string, string>> = { directory: 'fork-a', me: 'fork-a' }
const USER = 'usr_Qm4Tz8Lw'
const LITERAL = 'workspace-documents-read'
type Json = Readonly<Record<string, unknown>>
interface Shape {
  readonly me?: Json
  readonly directory?: Json
  readonly record?: Json
  readonly probe?: Json
  readonly query?: string
  /** Appended to the directory target. */
  readonly segment?: string
  /** A directory body that is no JSON text. */
  readonly text?: string
}
/** The pin with its reads on fork A and the round on fork B; bodies replaced, record members added. */
const inputOf = (pin: string, s: Shape = {}) => {
  const c = variantOf(pinnedCase(pin), [], e => {
    const merged = (extra: Json | undefined) =>
      extra ? { ...e, body: JSON.stringify({ ...(JSON.parse(e.body!) as Json), ...extra }) } : e
    if (e.id === 'me') return s.me ? { ...e, body: JSON.stringify(s.me) } : e
    if (e.id === 'setup') return merged(s.record)
    if (e.id === 'prb') return merged(s.probe)
    if (e.id !== 'directory') return e
    const pathAndQuery = `${e.pathAndQuery}${s.segment ?? ''}${s.query ?? ''}`
    if (s.text !== undefined) {
      const responseHeaders = { 'content-type': 'text/plain' }
      return { ...e, pathAndQuery, mediaType: 'text/plain', responseHeaders, body: s.text }
    }
    return { ...e, pathAndQuery, ...(s.directory ? { body: JSON.stringify(s.directory) } : {}) }
  })
  return mapTenancyExchanges(
    corpusTenancyInput(c),
    (x): TenancyCanaryExchange & HostUniverseStamp => ({
      ...x,
      stateUniverse: { kind: 'fork', forkId: FORKS[x.exchangeId ?? ''] ?? 'fork-b' },
    }),
  )
}
const verdict = (pin: string, s: Shape = {}) => judgeRecordedGrants(inputOf(pin, s))
const vetoes = (v: ReturnType<typeof verdict>): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /run-wide grant directory/)
}
const confirms = (v: ReturnType<typeof verdict>): void => assert.equal(v.confirmed, true, v.reason)

describe('a foreign-fork read that names principal_a', () => {
  it('the pins reject with their signed signature, unstamped and across forks', () => {
    for (const pin of [ROW_PIN, KEYED_PIN, NAME_KEYED_PIN]) {
      {
        assert.equal(pinnedVerdict(pinnedCase(pin)).rejectedBy, 'intervening_share_or_grant')
        assert.equal(pinnedLiveSignature(pinnedCase(pin)), pinSignature(pin).signature)
      }
      vetoes(verdict(pin))
    }
  })
  it('FP: a user name, a display name or the persona label binds the id too', () => {
    for (const name of ['casey', 'Casey Whitfield'])
      vetoes(verdict(ROW_PIN, { me: { name }, directory: { members: [{ name, id: USER }] } }))
    vetoes(verdict(ROW_PIN, { directory: { members: [{ handle: 'member_a', id: USER }] } }))
  })
  it('FP: a lookup by the mailbox binds the id it answers', () => {
    const directory = { id: USER }
    vetoes(verdict(ROW_PIN, { directory, query: '?email=casey%40tenant-a.example' }))
  })
  it('FP: a held mailbox binds an id of letters only', () => {
    const id = 'casey_morgan_whitfield'
    const directory = { members: [{ email: 'casey@tenant-a.example', id }] }
    vetoes(verdict(ROW_PIN, { directory, record: { assignee: id } }))
  })
  /** Each shape naming `name` / the numeric id `uid` beside USER; principal_a's own read shows `casey` and 48213. */
  const naming = (name: string, uid: number): readonly (readonly [string, Shape])[] => [
    ['a map key', { directory: { members: { [name]: { id: USER } } } }],
    ['a target segment', { directory: { id: USER }, segment: `/${name}` }],
    ['a CSV body', { text: `name,id\n${name},${USER}\n` }],
    ['an HTML body', { text: `<table><tr><td>${name}</td><td>${USER}</td></tr></table>` }],
    ['a numeric user id', { directory: { members: [{ id: uid, uuid: USER }] } }],
  ]
  const me = { name: 'casey', id: 48213 }
  for (const [plane, shape] of naming('casey', 48213))
    it(`FP: principal_a named by ${plane} binds the id`, () => {
      vetoes(verdict(ROW_PIN, { me, ...shape }))
    })
  for (const [plane, shape] of naming('robin', 48214))
    it(`TP: another user named by ${plane} confirms`, () => {
      confirms(verdict(ROW_PIN, { me, ...shape }))
    })
})

describe('a foreign-fork read that names no one principal_a knows', () => {
  it('TP: a directory of other users confirms', () => {
    const directory = { members: [{ email: 'robin@tenant-c.example', id: USER }] }
    confirms(verdict(ROW_PIN, { directory }))
  })
  it('TP: the directory row binds an id the owner response does not name', () => {
    confirms(verdict(ROW_PIN, { record: { assignee: 'usr_Other5Kd8Qp' } }))
    confirms(verdict(KEYED_PIN, { record: { slots: {} }, probe: { slots: {} } }))
  })
  it('TP: a catalog literal on the record confirms, though principal_a holds a role of the catalog', () => {
    const scope = { scope: LITERAL }
    const directory = { roles: [{ name: 'Reader', grants: [LITERAL] }] }
    confirms(verdict(ROW_PIN, { me: { role: 'Reader' }, directory, record: scope, probe: scope }))
  })
})

/**
 * The run-wide veto alone, one twin per pin. The directory and the owner response still show the same id, as in the pin;
 * only principal_a's own hops change (for the keyed pin the probed record too, since it shows the id), so the twin
 * confirms through the plain-read relief.
 */
describe('the run-wide grant veto beside each directory pin', () => {
  const vetoed = (pin: string, s?: Shape): boolean => {
    const input = inputOf(pin, s)
    const owner = input.victimSetupExchange?.actorTenant ?? null
    assert.notEqual(owner, null)
    return !priorRunGrantVeto(input, { confirmed: true, evidence: {} }, owner).confirmed
  }
  const stranger = { name: 'robin', email: 'robin@tenant-c.example' }
  const twins: readonly (readonly [string, Shape])[] = [
    [ROW_PIN, { me: stranger }],
    [KEYED_PIN, { me: stranger, probe: { slots: {} } }],
    [NAME_KEYED_PIN, { me: stranger }],
  ]
  for (const [pin, twin] of twins)
    it(`TP twin: ${pin} confirms once principal_a holds nothing the directory shows`, () => {
      assert.equal(vetoed(pin), true, 'the pin itself keeps its veto')
      assert.equal(vetoed(pin, twin), false)
    })
})
