// @kernel
/**
 * The credential-ablation rule of `temporal_revocation`: a replay that sent several credentials confirms only once the
 * wire shows which of them it needed. Else the logout may have ended one of them (a session id) while another, a signed
 * token that simply lives for 60 seconds, served the replay.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  createKernel,
  type TemporalCredentialAblation,
  type TemporalRevocationCausalRequest,
} from '../src/server/kernel/index.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  ablationRequest,
  type AblationHop,
  JAR,
  loo,
  ME,
  NOTE,
  read,
  readRound,
  subset,
  subsetHops,
  write,
  writeRound,
} from './helpers/temporal-ablation-round.ts'

const kernel = createKernel()
const UNABLATED = 'multi_atom_credential_unablated'

function judge(req: TemporalRevocationCausalRequest): string {
  const r = kernel.evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly code?: unknown; readonly reason?: unknown }
  return String('cause' in u ? u.code : u.reason)
}
const reads = (hops: readonly AblationHop[], c: TemporalCredentialAblation<string> | null) =>
  judge(ablationRequest(hops, c))
const writes = (hops: readonly AblationHop[], c: TemporalCredentialAblation<string> | null) =>
  judge(ablationRequest(hops, c, 'write'))

const noSid = read('x-sid', NOTE, 401, ['csrftoken'], { withheld: 'sid' })
const noCsrf = read('x-csrf', NOTE, 401, ['sid'], { withheld: 'csrftoken' })
const wNoSid = write('x-sid', 401, ['csrftoken'], { withheld: 'sid' })
const wNoCsrf = write('x-csrf', 403, ['sid'], { withheld: 'csrftoken' })
const both = loo('x-sid', 'x-csrf')

describe('one credential', () => {
  test('confirms as before, with the arm absent or single_atom', () => {
    assert.equal(reads(readRound(['sid']), null), 'confirmed')
    assert.equal(reads(readRound(['sid']), { kind: 'single_atom' }), 'confirmed')
    assert.equal(writes(writeRound(['sid']), null), 'confirmed')
  })
  test('refuses any extra arm', () => {
    const extra = [read('x-sid', NOTE, 401, [], { withheld: 'sid' })]
    assert.equal(reads(readRound(['sid'], extra), loo('x-sid')), UNABLATED)
    const [pre, post] = subsetHops(['sid'])
    assert.equal(reads(readRound(['sid'], post, pre), subset()), UNABLATED)
  })
})

describe('several credentials, none left out', () => {
  test('reject for reads and writes, and name the next move', () => {
    assert.equal(reads(readRound(JAR), null), UNABLATED)
    assert.equal(reads(readRound(['sid', 'token']), { kind: 'single_atom' }), UNABLATED)
    assert.equal(writes(writeRound(JAR), null), UNABLATED)
    const r = kernel.evaluateCausalProof(ablationRequest(readRound(JAR), null))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal((r.unsat as { nextMove?: unknown }).nextMove, 'isolate_credential_atom')
  })
})

describe('leave_one_out', () => {
  test('confirms a read and an anti-forgery protected write that need both', () => {
    assert.equal(reads(readRound(JAR, [noSid, noCsrf]), both), 'confirmed')
    assert.equal(reads(readRound(JAR, [noCsrf, noSid]), both), 'confirmed')
    assert.equal(writes(writeRound(JAR, [wNoSid, wNoCsrf]), both), 'confirmed')
  })

  test('a custody that withheld several names none, and still binds by the credentials sent', () => {
    const bare = read('x-sid', NOTE, 401, ['csrftoken'])
    assert.equal(reads(readRound(JAR, [bare, noCsrf]), both), 'confirmed')
  })

  const rejected: Readonly<Record<string, readonly AblationHop[]>> = {
    'served without one of them': [noSid, { ...noCsrf, ...read('x-csrf', NOTE, 200, ['sid']) }],
    'another target': [noSid, { ...noCsrf, path: ME }],
    'another query': [noSid, { ...noCsrf, path: `${NOTE}?v=2` }],
    'a refusal that sets a cookie': [noSid, { ...noCsrf, setCookie: 'sid=; Max-Age=0' }],
    'the same credential left out twice': [noSid, { ...noSid, id: 'x-csrf' }],
    'the custody names another credential': [noSid, { ...noCsrf, withheld: 'sid' }],
    'both left out at once': [noSid, { ...noCsrf, sends: [] }],
    'another account': [noSid, { ...noCsrf, who: 'bob' }],
    'a missing page': [noSid, { ...noCsrf, status: 404 }],
    'a server error': [noSid, { ...noCsrf, status: 500 }],
  }
  for (const [label, between] of Object.entries(rejected))
    test(`rejects a read: ${label}`, () =>
      assert.equal(reads(readRound(JAR, between), both), UNABLATED))

  test('rejects an arm missing, cited twice, or already another arm', () => {
    const round = readRound(JAR, [noSid, noCsrf])
    assert.equal(reads(round, loo('x-sid')), UNABLATED)
    assert.equal(reads(round, loo()), UNABLATED)
    assert.equal(reads(round, loo('x-sid', 'x-sid')), UNABLATED)
    assert.equal(reads(round, loo('x-sid', 'denied')), UNABLATED)
  })

  test('rejects an arm outside the window from the refused effect to the replay', () => {
    // A 60-second token ran out between the replay and the ablation: its refusal says nothing of the replay.
    assert.equal(reads(readRound(JAR, [noSid], [], [noCsrf]), both), UNABLATED)
    assert.equal(reads(readRound(JAR, [noSid], [noCsrf]), both), UNABLATED)
  })

  test('rejects a write: served, changed, out of order, or a refusal that is not clean', () => {
    const w = (x: AblationHop) => writes(writeRound(JAR, [wNoSid, x]), both)
    assert.equal(w(write('x-csrf', 200, ['sid'], { withheld: 'csrftoken' })), UNABLATED)
    assert.equal(w({ ...wNoCsrf, body: '{"code":"other"}' }), UNABLATED)
    assert.equal(w({ ...wNoCsrf, method: 'PUT' }), UNABLATED)
    assert.equal(w({ ...wNoCsrf, setCookie: 'csrftoken=fresh' }), UNABLATED)
    assert.equal(w({ ...wNoCsrf, status: 422 }), UNABLATED)
    const late = [...writeRound(JAR, [wNoSid]), wNoCsrf]
    assert.equal(writes(late, both), UNABLATED)
  })
})

describe('isolated_subset', () => {
  const [pre, post] = subsetHops(['sid'])
  const round = readRound(JAR, post, pre)

  test('confirms a read that needs the session cookie alone', () => {
    assert.equal(reads(round, subset()), 'confirmed')
  })

  test('confirms a pair both needed beside an idle third, once each of the pair is left out', () => {
    const g0 = ['sid', 'sig', 'csrftoken']
    const drops = [
      read('x-sid', NOTE, 401, ['sig'], { withheld: 'sid' }),
      read('x-sig', NOTE, 401, ['sid'], { withheld: 'sig' }),
    ]
    const [before, after] = subsetHops(['sid', 'sig'], drops)
    const pair = readRound(g0, after, before)
    assert.equal(reads(pair, subset('x-sid', 'x-sig')), 'confirmed')
    assert.equal(reads(pair, subset()), UNABLATED)
    assert.equal(reads(pair, subset('x-sid')), UNABLATED)
  })

  test('confirms when the custody names the one credential the subset left out', () => {
    const stamped = round.map(h => (h.id.endsWith('-a') ? { ...h, withheld: 'csrftoken' } : h))
    assert.equal(reads(stamped, subset()), 'confirmed')
  })

  test('never stands for a write', () => {
    assert.equal(
      writes(
        [
          read('served-a', ME, 200, ['sid']),
          ...writeRound(JAR, [read('denied-a', ME, 401, ['sid']), write('replay-a', 200, ['sid'])]),
        ],
        subset(),
      ),
      UNABLATED,
    )
  })

  test('a token the logout never ended: the effect read refuses it before the logout too', () => {
    const hybrid = ['sid', 'token']
    const [, after] = subsetHops(['token'])
    const before = [read('served-a', ME, 401, ['token'])]
    assert.equal(reads(readRound(hybrid, after, before), subset()), UNABLATED)
  })

  const swap = (id: string, over: Partial<AblationHop>): readonly AblationHop[] =>
    round.map(h => (h.id === id ? { ...h, ...over } : h))
  const rejected: Readonly<Record<string, readonly AblationHop[]>> = {
    'the effect read still serves it': swap('denied-a', { status: 200 }),
    'the effect read refuses it as unauthorized for the page': swap('denied-a', { status: 403 }),
    'the replay is refused': swap('replay-a', { status: 401 }),
    'the replay serves another document': swap('replay-a', { res: { id: 'n-1', body: 'public' } }),
    'the replay sets a cookie': swap('replay-a', { setCookie: 'sid=new' }),
    'the baseline sets a cookie': swap('served-a', { setCookie: 'sid=new' }),
    'another request': swap('replay-a', { path: `${NOTE}?v=2` }),
    'another subset on one arm': swap('denied-a', { sends: ['csrftoken'] }),
    'the whole session on one arm': swap('replay-a', { sends: JAR }),
    'a credential outside the session': round.map(h =>
      h.id.endsWith('-a') ? { ...h, sends: ['token'] } : h,
    ),
    'the baseline after the logout': readRound(JAR, [...pre, ...post]),
    'the replay before its refusal': readRound(JAR, [...post].reverse(), pre),
  }
  for (const [label, hops] of Object.entries(rejected))
    test(`rejects: ${label}`, () => assert.equal(reads(hops, subset()), UNABLATED))

  test('rejects when the subset is refused the same read later', () => {
    const late = read('late', NOTE, 401, ['sid'])
    assert.equal(
      reads(readRound(JAR, post, pre, [late]), subset()),
      'revocation_denied_after_replay',
    )
  })

  test('one credential alone takes no further ablation', () => {
    const extra = read('x-sid', NOTE, 401, [], { withheld: 'sid' })
    const [before, after] = subsetHops(['sid'], [extra])
    assert.equal(reads(readRound(JAR, after, before), subset('x-sid')), UNABLATED)
  })
})

test('the replay capsule admits exactly the closed ablation shapes', () => {
  const base = ablationRequest(readRound(JAR, [noSid, noCsrf]), null)
  const admits = (credentialAblation: unknown) =>
    isKisCausalCapsule({ ...base, credentialAblation })
  for (const c of [{ kind: 'single_atom' }, both, subset('x-sid')]) assert.equal(admits(c), true)
  assert.equal(isKisCausalCapsule(base), true)
  for (const c of [
    null,
    'single_atom',
    { kind: 'other' },
    { kind: 'leave_one_out' },
    { kind: 'leave_one_out', ablations: [1] },
    { kind: 'isolated_subset', ablations: [] },
  ])
    assert.equal(admits(c), false, JSON.stringify(c))
})
