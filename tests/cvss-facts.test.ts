/**
 * The CVSS actor and tenancy of a stored script are read off the sealed write that planted it, never off the viewer whose
 * page load is the probe. Rounds are settled by the real prove host and sealed by the live KIS taps (<5s, no Chromium).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { tier2CvssOf } from '../src/server/verify/tier2-cvss-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { sealed, settledRound, type RoundShape } from './helpers/stored-execution-round.ts'

type Capsule = KernelInputSnapshotV1
type Writer = 'low' | 'anon' | 'privileged' | 'undeclared'

const MEMBER = { privilege: 'member' } as const
const ADMIN = { privilege: 'admin' } as const

async function roundOf(shape: RoundShape): Promise<Capsule> {
  const { request } = await settledRound({ ...shape, servedUnder: '/files' })
  assert.ok(request.family === 'browser_exec')
  return sealed(request, shape)
}
function storedWriteOf({ causal }: Capsule) {
  assert.ok(causal?.family === 'browser_exec' && causal.delivery === 'authorized_stored_write')
  assert.ok(causal.sinkCustody.execution.kind === 'stored')
  return causal
}
const gradeOf = (snapshot: Capsule | null) => {
  const graded = tier2CvssOf({
    ...{ vulnClass: 'browser_exec', method: 'GET', effectDataClass: 'metadata', snapshot },
    effect: { kind: 'stored_sink_execution', probeExchangeId: snapshot?.claims.probe ?? 'lost' },
  })
  assert.ok(graded)
  return graded.components
}
const withFact = (s: Capsule, id: string, over: Partial<KisFact>): Capsule => ({
  ...s,
  facts: s.facts.map(f => (f.exchangeId === id ? { ...f, ...over } : f)),
})
const declaredAs = (s: Capsule, writer: Writer): Capsule => {
  const causal = storedWriteOf(s)
  const sinkCustody = { ...causal.sinkCustody, execution: { kind: 'stored', writer } }
  return { ...s, causal: { ...causal, sinkCustody } } as Capsule
}

describe('the actor of a stored script is its writer', () => {
  test('a member scores PR:L and an admin PR:H, whoever viewed the page', async () => {
    assert.equal(gradeOf(await roundOf({ writer: MEMBER, viewer: ADMIN })).PR, 'L')
    assert.equal(gradeOf(await roundOf({ writer: ADMIN, viewer: ADMIN })).PR, 'H')
  })

  test('a writer of no declared privilege stays unattested, whatever role its persona row names', async () => {
    const admin = await roundOf({ writer: ADMIN, viewer: ADMIN })
    assert.equal(gradeOf(declaredAs(admin, 'undeclared')).PR, 'L')
  })

  test('PR:N needs the anonymity the broker attested on the write itself', async () => {
    const round = declaredAs(await roundOf({ writer: MEMBER, viewer: MEMBER }), 'anon')
    const { write, probe } = storedWriteOf(round)
    const nobody = { actorPersona: 'anonymous', actorTenant: null, actorRole: null }
    const armIdentity = {
      ...{ kind: 'attested', principal: { kind: 'anonymous' }, atoms: [], negotiation: [] },
      domain: 'a'.repeat(64),
    } as unknown as NonNullable<KisFact['armIdentity']>
    assert.equal(gradeOf(withFact(round, write, { ...nobody, armIdentity })).PR, 'N')
    assert.equal(gradeOf(withFact(round, write, nobody)).PR, 'L', 'not attested')
    assert.equal(gradeOf(withFact(round, probe, { ...nobody, armIdentity })).PR, 'L', 'the viewer')
  })

  test('a viewer of another tenant is a crossing, so the role at home counts for nothing; a visitor is none', async () => {
    const abroad = await roundOf({ writer: ADMIN, viewer: { ...ADMIN, tenant: 't-b' } })
    assert.equal(gradeOf(abroad).PR, 'L')
    assert.equal(gradeOf(abroad).S, 'C')
    const { probe } = storedWriteOf(abroad)
    for (const actorPersona of ['anonymous', null])
      assert.equal(gradeOf(withFact(abroad, probe, { actorPersona, actorTenant: null })).PR, 'H')
  })

  test('a lost capsule, or one without its write, keeps the lower arm', async () => {
    const round = await roundOf({ writer: ADMIN, viewer: { ...ADMIN, tenant: 't-b' } })
    const { write } = storedWriteOf(round)
    const partial = { ...round, facts: round.facts.filter(f => f.exchangeId !== write) }
    assert.equal(gradeOf(null).PR, 'L')
    assert.equal(gradeOf(partial).PR, 'L')
  })
})
