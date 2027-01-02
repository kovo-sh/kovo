/**
 * The standing settlement of an authenticated tenancy round (`prove-tenancy-standing.ts`): a served foreign effect with
 * no refusal on the wire is an open policy for Tier 2, every wire fact that answers the claim names itself, and no
 * code ever confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  mutationCanaryUnstoredOf,
  standingTenancyCode,
  standingTenancyResult,
  type TenancyStandingCode,
  type TenancyStandingRound,
} from '../src/server/verify/coding-prove/prove-tenancy-standing.ts'

const SECRET = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
const MUTATION = 'kovo_tc_9f8e7d6c5b4a39281706f5e4d3c2b1a0'
const PATH = '/fixture-a/items/7'

const ex = (exchangeId: string, over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId,
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: PATH,
  pathAndQuery: PATH,
  query: {},
  rawRequestUrl: PATH,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-a',
  usedHandles: [],
  ...over,
})
const B = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
const ANON = { actorPersona: 'anonymous', actorTenant: null, credentialFingerprint: null }
const holds = (value: string) => ({ responseBody: `{"note":"${value}"}` })

const OWNER = ex('own', { method: 'POST', status: 201, ...holds(SECRET) })
const probe = (over: Partial<RecordedProveExchange>) => ex('prb', { seq: 3, ...B, ...over })

const round = (over: Partial<TenancyStandingRound>): TenancyStandingRound => {
  const merged = {
    mode: 'read' as const,
    probe: probe(holds(SECRET)),
    owner: OWNER,
    victimCanary: SECRET,
    mutationCanary: null,
    afterRead: undefined,
    movedCells: [],
    isPeerClaim: false,
    hierarchy: UNATTESTED_TENANT_HIERARCHY,
    ...over,
  }
  return { exchanges: [OWNER, merged.probe], ...merged }
}
const code = (over: Partial<TenancyStandingRound>): TenancyStandingCode =>
  standingTenancyCode(round(over))

describe('a probe answered once the session of the prober was over', () => {
  const over = probe({ ...holds(SECRET), sessionOver: true })
  const besideAnon = (anon: Partial<RecordedProveExchange>) =>
    code({ probe: over, exchanges: [OWNER, over, ex('anon', { seq: 4, ...ANON, ...anon })] })
  it('leaves no policy open', () => {
    assert.equal(code({ probe: over }), 'probe_not_ok_or_empty_data')
    assert.equal(besideAnon({ status: 401 }), 'probe_not_ok_or_empty_data')
    assert.equal(besideAnon(holds('another value')), 'probe_not_ok_or_empty_data')
  })
  it('still names an object that an anonymous caller was served as public', () =>
    assert.equal(besideAnon(holds(SECRET)), 'public_route_or_anon_canary_leak'))
})

describe('a served foreign effect is an open policy', () => {
  it('a read that shows the owner value', () => assert.equal(code({}), 'effect_policy_open'))
  it('a write whose value the owner readback shows', () => {
    const write = {
      mode: 'write' as const,
      probe: probe({ method: 'PATCH' }),
      mutationCanary: MUTATION,
    }
    assert.equal(code({ ...write, afterRead: ex('aft', holds(MUTATION)) }), 'effect_policy_open')
    assert.equal(
      code({ ...write, afterRead: ex('aft', holds(SECRET)) }),
      'mutation_canary_not_in_bound_object',
    )
    assert.equal(code(write), 'missing_after_readback')
    assert.equal(code({ ...write, mutationCanary: null }), 'missing_mutation_canary')
  })
  it('an unshown mint says what the owner reads around the probe showed, and only on that code', () => {
    const lacks = 'mutation_canary_not_in_bound_object'
    const before = ex('bef', { seq: 2, ...holds(SECRET) })
    const viewOf = (
      after: Partial<RecordedProveExchange>,
      read: RecordedProveExchange | undefined = before,
    ) => {
      const afterRead = ex('aft', { seq: 4, ...holds(SECRET), ...after })
      const write = round({ mode: 'write', mutationCanary: MUTATION, afterRead })
      return mutationCanaryUnstoredOf(lacks, write, read)?.ownerView
    }
    assert.equal(viewOf({}), 'unchanged')
    assert.equal(viewOf(holds('moved')), 'changed')
    assert.equal(viewOf({ pathAndQuery: `${PATH}?full=1` }), 'not_compared')
    assert.equal(viewOf({ responseHeaders: { 'x-kovo-truncated': '1' } }), 'not_compared')
    assert.equal(viewOf({}, ex('late', { seq: 5, ...holds(SECRET) })), 'not_compared')
    const afterRead = ex('aft', { seq: 4 })
    assert.equal(mutationCanaryUnstoredOf('effect_policy_open', round({ afterRead }), before), null)
    assert.equal(mutationCanaryUnstoredOf(lacks, round({}), before), null)
  })
  it('a write over a socket the target opened; a refused handshake is a refused probe', () => {
    const over = (status: number) =>
      code({
        mode: 'write',
        probe: probe({ method: 'WS', status }),
        mutationCanary: MUTATION,
        afterRead: ex('aft', holds(MUTATION)),
      })
    assert.equal(over(101), 'effect_policy_open')
    assert.equal(over(403), 'probe_not_ok_or_empty_data')
  })
  it('a delete after which the owner no longer reads the object', () => {
    const del = {
      mode: 'delete' as const,
      probe: probe({ method: 'DELETE', status: 204, responseBody: '' }),
    }
    assert.equal(code({ ...del, afterRead: ex('aft', { status: 404 }) }), 'effect_policy_open')
    assert.equal(
      code({ ...del, afterRead: ex('aft', holds(SECRET)) }),
      'delete_probe_zero_affected',
    )
  })
})

describe("an owner's object that is gone after a probe that says it changed nothing", () => {
  const REMOVE = `${PATH}/remove`
  const removal = { path: REMOVE, pathAndQuery: REMOVE, status: 404 }
  const before = ex('bef', { seq: 2, ...holds(SECRET) })
  const afterRead = ex('aft', { seq: 5, status: 404 })
  const settled = (
    over: Partial<RecordedProveExchange> = {},
    {
      beside = [],
      ...rest
    }: Partial<TenancyStandingRound> & {
      readonly beside?: readonly RecordedProveExchange[]
    } = {},
  ) => {
    const p = probe({ ...removal, ...over })
    const after = rest.afterRead ?? afterRead
    const exchanges = [OWNER, before, p, after, ...beside].sort((a, b) => a.seq - b.seq)
    return code({ mode: 'read', probe: p, afterRead: after, exchanges, ...rest })
  }
  const REFUSED = 'probe_not_ok_or_empty_data'

  it('stands on the open policy, whatever the method and the status', () => {
    for (const status of [200, 403, 404, 500])
      assert.equal(settled({ status }), 'effect_policy_open', `GET ${status}`)
    const del = { method: 'DELETE', path: PATH, pathAndQuery: PATH }
    for (const status of [404, 500])
      assert.equal(settled({ ...del, status }, { mode: 'delete' }), 'effect_policy_open')
    const byQuery = { path: '/fixture-a/remove', pathAndQuery: '/fixture-a/remove?id=7' }
    assert.equal(settled(byQuery), 'effect_policy_open')
  })
  it('CLEAN: the object is still served, or came back', () => {
    const served = ex('aft', { seq: 5, ...holds(SECRET) })
    for (const status of [403, 404, 500])
      assert.equal(settled({ status }, { afterRead: served }), REFUSED, `${status}`)
    assert.equal(settled({}, { beside: [ex('later', { seq: 6 })] }), REFUSED)
  })
  it('CLEAN: something else may have deleted it, or the probe names another object', () => {
    const write = ex('w', { seq: 4, method: 'DELETE', status: 500 })
    assert.equal(settled({}, { beside: [write] }), REFUSED)
    assert.equal(settled({}, { beside: [ex('o', { ...removal, seq: 4, status: 200 })] }), REFUSED)
    const other = '/fixture-a/items/8/remove'
    assert.equal(settled({ path: other, pathAndQuery: other }), REFUSED)
    assert.equal(settled({}, { afterRead: ex('aft', { seq: 5, status: 404, ...B }) }), REFUSED)
  })
  it("the owner's read of the probed address itself needs an earlier one that left it served", () => {
    const same = { path: PATH, pathAndQuery: PATH }
    assert.equal(settled(same), REFUSED)
    const first = ex('first', { seq: 1, ...holds(SECRET) })
    assert.equal(settled(same, { beside: [first] }), 'effect_policy_open')
  })
})

describe('a secondary FK write or derived copy stands on its bound value', () => {
  const CUT = { responseHeaders: { 'X-Kovo-Truncated': '1' } }
  it('a secondary FK write needs its own mint; a readback that does not list it closes nothing', () => {
    const fk = { mode: 'secondary_fk_write' as const, victimCanary: null, mutationCanary: MUTATION }
    const after = (over: Partial<RecordedProveExchange>) =>
      code({ ...fk, probe: probe({ method: 'POST' }), afterRead: ex('aft', { ...B, ...over }) })
    assert.equal(after(holds(MUTATION)), 'effect_policy_open')
    assert.equal(after({}), 'effect_policy_open')
    assert.equal(after({ status: 404 }), 'effect_policy_open')
    assert.equal(code({ ...fk, mutationCanary: null }), 'missing_mutation_canary')
    assert.equal(code(fk), 'missing_after_readback')
  })
  it("a derived copy needs the owner's planted value in the prober's copy", () => {
    const after = (over: Partial<RecordedProveExchange>, victimCanary: string | null = SECRET) =>
      code({
        ...{ mode: 'derived_copy', victimCanary, probe: probe({ method: 'POST' }) },
        afterRead: ex('aft', { ...B, ...over }),
      })
    assert.equal(after(holds(SECRET)), 'effect_policy_open')
    assert.equal(after({}), 'derived_object_binding_missing')
    assert.equal(after(CUT), 'canary_absence_unobservable')
    assert.equal(after(holds(SECRET), null), 'derived_object_binding_missing')
  })
})

describe('a wire fact that answers the claim names itself', () => {
  it('a refused probe', () => {
    assert.equal(code({ probe: probe({ status: 403 }) }), 'probe_not_ok_or_empty_data')
  })
  it('a refused write names the refusal before its missing mint; a served one names the mint', () => {
    for (const mode of ['write', 'secondary_fk_write'] as const) {
      const sent = (status: number) =>
        code({ mode, probe: probe({ method: 'POST', status }), mutationCanary: null })
      for (const status of [401, 403, 404, 422, 500])
        assert.equal(sent(status), 'probe_not_ok_or_empty_data', `${mode} ${status}`)
      assert.equal(sent(201), 'missing_mutation_canary', mode)
    }
  })
  it('a read that never shows the owner value; lossy bytes prove no absence', () => {
    assert.equal(code({ probe: probe({}) }), 'canary_absent_from_probe_data')
    const binaryCustody = { bodyBase64: 'AAEC', truncated: false }
    assert.equal(code({ probe: probe({ binaryCustody }) }), 'canary_absence_unobservable')
  })
  it('an object the anonymous control was served too; a refused control leaves it open', () => {
    const p = probe(holds(SECRET))
    const beside = (anon: Partial<RecordedProveExchange>) =>
      code({ probe: p, exchanges: [OWNER, ex('anon', { ...ANON, ...anon }), p] })
    assert.equal(beside(holds(SECRET)), 'public_route_or_anon_canary_leak')
    assert.equal(beside({ status: 401 }), 'effect_policy_open')
  })
  it('one tenant on both sides, unless the round claims an equal-rank peer', () => {
    const peer = probe({ ...holds(SECRET), actorTenant: 'tenant-a' })
    assert.equal(code({ probe: peer }), 'same_tenant_not_cross_tenant')
  })
})

describe('the settlement', () => {
  it('never confirms, whatever the code', () => {
    for (const c of [
      'effect_policy_open',
      'probe_not_ok_or_empty_data',
      'missing_after_readback',
    ] as const)
      assert.equal(standingTenancyResult(c, PATH, probe({}), null).confirmed, false, c)
  })
  it('an open policy keeps its bare code; a wire answer carries the tenancy family prefix', () => {
    const reason = (c: TenancyStandingCode) =>
      standingTenancyResult(c, PATH, probe({}), null).reasonCode
    assert.equal(reason('effect_policy_open'), 'effect_policy_open')
    assert.match(String(reason('probe_not_ok_or_empty_data')), /probe_not_ok_or_empty_data/)
  })
})
