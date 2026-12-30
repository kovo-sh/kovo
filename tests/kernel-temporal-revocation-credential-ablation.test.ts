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
import type { WireBindingHmac } from '../src/server/core/ports/kernel-host-ports.ts'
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

describe('isolated_subset of a write', () => {
  const FIRST = '1'.repeat(64) + '0'.repeat(64) + '1'
  const SECOND = '0'.repeat(64) + '1'.repeat(64) + '0'
  const copy = (id: string, status: number, sends: readonly string[]) =>
    write(id, status, sends, {
      body: JSON.stringify({ code: SECOND }),
      ...(status === 200 ? { res: { id: 'n-1', code: SECOND } } : {}),
    })
  const note = (id: string, code: string) =>
    read(id, NOTE, 200, ['sid'], { who: 'owner', res: { id: 'n-1', code } })
  const round = [
    read('served-a', ME, 200, ['sid']),
    ...writeRound(JAR),
    read('denied-a', ME, 401, ['sid'], { withheld: 'csrftoken' }),
    copy('anon-a', 401, []),
    note('base-a', FIRST),
    { ...copy('replay-a', 200, ['sid']), withheld: 'csrftoken' },
    note('after-a', SECOND),
  ]
  /** The round's effect cites a second round, the subset's own write (`cited: false`: only the whole login's). */
  const verdict = (hops: readonly AblationHop[], c = subset('anon-a'), cited = true): string => {
    const base = ablationRequest(hops, c, 'write')
    assert.ok(base.effect.kind === 'typed_state_delta')
    const { hostMints, rounds } = base.effect
    const mint = { ...hostMints[0]!, mintId: 'm-2', value: SECOND } as (typeof hostMints)[number]
    const own = { mintId: 'm-2', baseline: 'base-a', write: 'replay-a', readback: 'after-a' }
    const effect = { ...base.effect, hostMints: [...hostMints, mint], rounds: [...rounds, own] }
    return judge(cited ? { ...base, effect } : base)
  }
  const swap = (id: string, over: Partial<AblationHop>): readonly AblationHop[] =>
    round.map(h => (h.id === id ? { ...h, ...over } : h))
  const before = (id: string, hop: AblationHop): readonly AblationHop[] =>
    round.flatMap(h => (h.id === id ? [hop, h] : [h]))

  test('confirms a write the ended session cookie alone still makes', () => {
    assert.equal(verdict(round), 'confirmed')
  })

  test('confirms a pair both needed beside an idle third', () => {
    const g0 = ['sid', 'sig', 'csrftoken']
    const pair = ['sid', 'sig']
    const alone = (h: AblationHop) => (h.id.endsWith('-a') && h.who !== 'owner' ? pair : g0)
    const hops = [
      read('served-a', ME, 200, pair),
      ...writeRound(g0),
      ...round.slice(-5).flatMap(h => {
        const { withheld: _one, ...hop } = h
        if (h.sends.length === 0 || h.who === 'owner') return [h]
        const drops = [copy('x-sid', 401, ['sig']), copy('x-sig', 401, ['sid'])]
        return [...(h.id === 'replay-a' ? drops : []), { ...hop, sends: alone(h) }]
      }),
    ]
    assert.equal(verdict(hops, subset('anon-a', 'x-sid', 'x-sig')), 'confirmed')
    assert.equal(verdict(hops, subset('anon-a', 'x-sid')), UNABLATED)
    assert.equal(verdict(hops), UNABLATED)
  })

  test('a signed token no logout ends: the effect read refuses it before the logout too', () => {
    const token = round.map(h =>
      h.id.endsWith('-a') && h.sends.length > 0 && h.who !== 'owner'
        ? { ...h, sends: ['csrftoken'], withheld: 'sid' }
        : h,
    )
    assert.equal(verdict(token), 'confirmed', 'control: a token the wire shows revoked')
    const refused = { status: 401, res: { error: 'unauthorized' } }
    assert.equal(
      verdict(token.map(h => (h.id === 'served-a' ? { ...h, ...refused } : h))),
      UNABLATED,
    )
    assert.equal(
      verdict(token.map(h => (h.id === 'denied-a' ? { ...h, status: 200 } : h))),
      UNABLATED,
    )
  })

  const rejected: Readonly<Record<string, readonly AblationHop[]>> = {
    'accepted, but nothing is stored': swap('after-a', { res: { id: 'n-1', code: FIRST } }),
    'the value was there before': swap('base-a', { res: { id: 'n-1', code: SECOND } }),
    'the subset is refused the write': swap('replay-a', { status: 401, res: { error: 'no' } }),
    'another field': swap('replay-a', { body: JSON.stringify({ code: SECOND, x: 1 }) }),
    'another target': swap('replay-a', { path: '/api/notes/n-2' }),
    'the value of the whole write': swap('replay-a', { body: JSON.stringify({ code: FIRST }) }),
    'the whole login': swap('replay-a', { sends: JAR }),
    'the write mints a session': swap('replay-a', { setCookie: 'sid=new' }),
    'the actor reads it back': swap('after-a', { who: 'alice' }),
    'anyone may write': swap('anon-a', { status: 200, res: { id: 'n-1', code: SECOND } }),
    'the anonymous control is not anonymous': swap('anon-a', { sends: ['csrftoken'] }),
    'the anonymous control is another write': swap('anon-a', { body: '{"code":"0"}' }),
    'another write in its window': before(
      'after-a',
      write('stray', 200, ['sid'], { who: 'owner', body: JSON.stringify({ code: SECOND }) }),
    ),
    'the value is gone at a later read': [...round, note('late', FIRST)],
  }
  for (const [label, hops] of Object.entries(rejected))
    test(`rejects: ${label}`, () => assert.notEqual(verdict(hops), 'confirmed'))

  test('rejects a copy the effect cites no round for, or without its anonymous control', () => {
    assert.equal(verdict(round, subset('anon-a'), false), UNABLATED)
    assert.equal(verdict(round, subset()), UNABLATED)
  })
})

describe('a cookie the subset is answered with', () => {
  const [pre, post] = subsetHops(['sid'])
  const round = readRound(JAR, post, pre)
  type Transition =
    | { readonly kind: 'minted'; readonly name: string; readonly valueHmac: WireBindingHmac }
    | { readonly kind: 'cleared'; readonly name: string }
  const minted = (name: string, value: string): Transition => ({
    ...{ kind: 'minted', name, valueHmac: value as WireBindingHmac },
  })
  /** `line` on every served answer to the session cookie; the broker seals `seals` for it. */
  const answered = (line: string, seals: readonly Transition[]): string => {
    const served = (h: AblationHop) => h.status === 200 && h.sends.includes('sid')
    const req = ablationRequest(
      round.map(h => (served(h) ? { ...h, setCookie: line } : h)),
      subset(),
    )
    const ledger = req.ledger.map(x => {
      if (x.wireAuthCustody?.kind !== 'projected' || x.status !== 200) return x
      const custody = { ...x.wireAuthCustody.custody, setCookieTransitions: seals }
      return { ...x, wireAuthCustody: { kind: 'projected' as const, custody } }
    })
    return judge({ ...req, ledger })
  }
  const SAME = minted('sid', 'hmac-alice-sid')

  test('confirms on the unchanged session cookie, sealed or read off the wire', () => {
    assert.equal(answered('sid=[redacted]; Path=/', [SAME]), 'confirmed')
    assert.equal(answered('sid=alice-sid; Path=/; Max-Age=900', []), 'confirmed')
  })

  const rejected: Readonly<Record<string, readonly [string, readonly Transition[]]>> = {
    'a rotated value': ['sid=[redacted]', [minted('sid', 'hmac-alice-sid-2')]],
    'its value under another name': ['sso=[redacted]', [minted('sso', 'hmac-alice-sid')]],
    'a second, new credential': ['sid=[redacted]', [SAME, minted('token', 'hmac-new')]],
    'a credential it did not send': ['x=[redacted]', [minted('csrftoken', 'hmac-alice-csrftoken')]],
    'a cleared cookie': ['sid=; Max-Age=0', [{ kind: 'cleared', name: 'sid' }]],
    'a line the broker never sealed': ['sid=alice-sid, token=new', [SAME]],
    'a masked value no seal explains': ['sid=[redacted]', []],
    'a rotated value no seal explains': ['sid=alice-sid-2', []],
  }
  for (const [label, [line, seals]] of Object.entries(rejected))
    test(`rejects: ${label}`, () => assert.notEqual(answered(line, seals), 'confirmed'))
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
