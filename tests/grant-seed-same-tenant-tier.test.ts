/**
 * Rung-1 (<5s, `$0`) pins for the grant-seed binding of operator-seeded records: a same-tenant distinct principal at a
 * kernel-judged tier binds; the owner's own credential, or no owner readback, fail closed; an outranking prober
 * (an admin reading a member's row) or an unequal-role credential of the owner tenant (a viewer API token beside a
 * member) is `tier_refused`, never a missing canary.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  grantSeedOwnerMint,
  type GrantSeedBinding,
} from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

const MARKER = 'kovo_tc_PeErSmTn0Rw7q2wE9rT5yU1aZ4'
const RECORD_ID = '5100'

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: `/api/records/${RECORD_ID}`,
    pathAndQuery: `/api/records/${RECORD_ID}`,
    query: {},
    rawRequestUrl: `/api/records/${RECORD_ID}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: RECORD_ID, note: MARKER }),
    responseJson: undefined,
    actorPersona: 'member_a',
    actorTenant: 'team-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member-a',
    usedHandles: [],
    ...over,
  }
}

const mintOf = (b: GrantSeedBinding) => (b.kind === 'bound' ? b.mint : null)

const personaInfo = (id: string, role: string, seedMarkers: string[]): CodingProvePersonaInfo => ({
  id,
  tenant: 'team-a',
  role,
  authenticated: true,
  ...custodySeedsOf(seedMarkers),
  routingHeaders: {},
})

describe('grant seed binds a same-tenant distinct principal only at a kernel-judged tier', () => {
  const ownerRead = exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup' })
  const probeAs = (persona: string, role: string, fingerprint: string | null) =>
    exchange({
      exchangeId: `probe-${persona}`,
      seq: 3,
      roleTag: 'probe',
      actorPersona: persona,
      actorRole: role,
      credentialFingerprint: fingerprint,
    })
  const personas = [
    personaInfo('member_a', 'member', [MARKER]),
    personaInfo('member_b', 'member', []),
  ]

  it('an equal-tier member peer with its own credential binds on the owner readback', () => {
    const probe = probeAs('member_b', 'member', 'fp-member-b')
    const mint = mintOf(grantSeedOwnerMint(personas, [ownerRead, probe], []))
    assert.equal(mint?.mintedInExchangeId, 'owner-read')
    assert.equal(mint?.ownerPersona, 'member_a')
  })

  it('a ranked prober below a named off-ladder holder binds (holder-custody tier)', () => {
    const adminRead = exchange({ exchangeId: 'owner-read', seq: 1, actorRole: 'admin' })
    const owners = [
      personaInfo('member_a', 'admin', [MARKER]),
      personaInfo('member_b', 'member', []),
    ]
    const probe = probeAs('member_b', 'member', 'fp-member-b')
    assert.equal(
      mintOf(grantSeedOwnerMint(owners, [adminRead, probe], []))?.mintedInExchangeId,
      'owner-read',
    )
  })

  it('fails closed on the owner credential or no owner readback', () => {
    const sameCredential = probeAs('member_b', 'member', 'fp-member-a')
    const noCredential = probeAs('member_b', 'member', null)
    const self = probeAs('member_a', 'member', 'fp-member-a2')
    for (const p of [sameCredential, noCredential, self])
      assert.deepEqual(
        grantSeedOwnerMint(personas, [ownerRead, p], []),
        { kind: 'none' },
        p.exchangeId,
      )
    assert.deepEqual(
      grantSeedOwnerMint(personas, [probeAs('member_b', 'member', 'fp-member-b')], []),
      { kind: 'none' },
    )
  })

  it('an outranking prober or an unequal-role same-tenant token is tier_refused (never a missing canary)', () => {
    // kitapp: a superadmin of the owner's tenant reads a member's row; servapp: the owner tenant's viewer API token.
    for (const [persona, role] of [
      ['member_b', 'superadmin'],
      ['member_b', 'admin'],
      ['member_a_token', 'viewer'],
    ] as const) {
      const ps = [personaInfo('member_a', 'member', [MARKER]), personaInfo(persona, role, [])]
      const p = probeAs(persona, role, `fp-${persona}`)
      assert.deepEqual(grantSeedOwnerMint(ps, [ownerRead, p], []), {
        kind: 'tier_refused',
        ownerPersona: 'member_a',
        ownerRole: 'member',
        probePersona: persona,
        probeRole: role,
      })
    }
  })
})
