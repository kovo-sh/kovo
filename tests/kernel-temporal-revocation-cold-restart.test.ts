// @kernel
/**
 * The cold-restart boundary of `temporal_revocation`: an app that keeps its ended sessions only in memory refuses a
 * signed-out session until its process restarts, then serves it again. A cited host restart only ever vetoes: each safe
 * twin below names the one fact that makes the same trace prove nothing.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type ColdRestartAttestation,
  type TemporalCredentialAblation,
  type TemporalRestartBoundary,
  type TemporalRevocationCausalRequest,
} from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { TEMPORAL_REVOCATION_REJECT_CODES } from '../src/server/verify/leads/reject-codes/temporal-revocation.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  causalCapsuleClaimsOf,
  causalKisVerdictOf,
  isKisCausalCapsule,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  ablationRequest,
  type AblationHop,
  JAR,
  logout,
  loo,
  ME,
  NOTE,
  read,
  write,
} from './helpers/temporal-ablation-round.ts'

const kernel = createKernel()

function judge(req: CausalProofRequest): string {
  const r = kernel.evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return String('cause' in r.unsat ? r.unsat.code : r.unsat.reason)
}

const RESTART = 'restart'
type Step = AblationHop | typeof RESTART
/** A member whose session nobody ended, reading the same shared note. */
const BOB = { who: 'bob' }

/** The vulnerable round: the signed-out session is refused the note, then served it once the process restarted. */
const steps = (g0: readonly string[] = ['sid'], after: readonly AblationHop[] = []): Step[] => [
  read('own', NOTE, 200, g0),
  read('served', ME, 200, g0),
  read('bob-before', NOTE, 200, ['sid'], BOB),
  logout(g0),
  read('denied', ME, 401, g0),
  read('refused', NOTE, 401, g0),
  RESTART,
  read('anon', NOTE, 401, []),
  read('bob-after', NOTE, 200, ['sid'], BOB),
  ...after,
  read('replay', NOTE, 200, g0),
]
const swap = (id: string, over: Partial<AblationHop>, from = steps()): Step[] =>
  from.map(h => (h !== RESTART && h.id === id ? { ...h, ...over } : h))
/** The same steps with `id` moved right before the step `to`. */
function move(id: string, to: string): Step[] {
  const idOf = (h: Step) => (h === RESTART ? RESTART : h.id)
  const all = steps()
  const hop = all.find(h => idOf(h) === id)!
  const rest = all.filter(h => h !== hop)
  return rest.flatMap(h => (idOf(h) === to ? [hop, h] : [h]))
}

const BOUND = {
  postRevokeRefusal: 'refused',
  unrevokedBefore: 'bob-before',
  unrevokedAfter: 'bob-after',
}
interface Over {
  readonly restart?: Partial<ColdRestartAttestation>
  readonly bound?: Partial<TemporalRestartBoundary<string>>
  readonly ablation?: TemporalCredentialAblation<string>
}
/** The request over `order`, every hop and the restart stamped on one host counter. */
function round(order: readonly Step[], over: Over = {}): TemporalRevocationCausalRequest {
  const hops = order.filter(h => h !== RESTART)
  const req = ablationRequest(hops, over.ablation ?? null)
  const stamp = (i: number) => ({ sentOrder: 10 * i + 1, doneOrder: 10 * i + 5 })
  const ledger = req.ledger.map((f, i) => ({ ...f, ...stamp(order.indexOf(hops[i]!)) }))
  const restart: ColdRestartAttestation = {
    ...{ kind: 'host_cold_restart', preBootEpoch: 'boot-1', postBootEpoch: 'boot-2' },
    ...stamp(order.indexOf(RESTART)),
    ...over.restart,
  }
  return { ...req, ledger, restartBoundary: { restart, ...BOUND, ...over.bound } }
}
const restamp = (
  req: TemporalRevocationCausalRequest,
  id: string | null,
  over: Partial<RawFactExchangeInput>,
): TemporalRevocationCausalRequest => ({
  ...req,
  ledger: req.ledger.map(f => (id === null || f.exchangeId === id ? { ...f, ...over } : f)),
})
const unrestarted = (req: TemporalRevocationCausalRequest): TemporalRevocationCausalRequest => {
  const { restartBoundary: _none, ...rest } = req
  return rest
}
const UNSTAMPED = { sentOrder: null, doneOrder: null }
const noSid = read('x-sid', NOTE, 401, ['csrftoken'], { withheld: 'sid' })
const noCsrf = read('x-csrf', NOTE, 401, ['sid'], { withheld: 'csrftoken' })

describe('a revocation lost on restart', () => {
  test('confirms', () => assert.equal(judge(round(steps())), 'confirmed'))
  test('confirms a session of several credentials, each left out after the restart', () => {
    const ablation = loo('x-sid', 'x-csrf')
    const hops = steps(JAR, [noSid, noCsrf])
    assert.equal(judge(round(hops, { ablation })), 'confirmed')
  })
  test('confirms with the plain 403 of an app that words an ended session so', () => {
    assert.equal(judge(round(swap('refused', { status: 403 }))), 'confirmed')
  })
})

describe('a round with no restart is judged as before', () => {
  test('confirms, refused before its replay or not', () => {
    assert.equal(judge(unrestarted(round(steps()))), 'confirmed')
    assert.equal(judge(unrestarted(round(swap('refused', { status: 200 })))), 'confirmed')
  })
})

const revokedShare = (): TemporalRevocationCausalRequest => ({
  ...round(steps()),
  revocationScope: {
    ...{ kind: 'grant_or_share_revoke', revocation: 'share_revoke' },
    ...{ preGrantControl: 'refused', grantEvent: 'revoke' },
  },
})
const PUBLIC = '/health'
const publicControl = (): Step[] =>
  swap('bob-before', { path: PUBLIC }, swap('bob-after', { path: PUBLIC }))

/** Every safe twin of the vulnerable round, by the code that refuses it. */
const SAFE: Readonly<Record<string, Readonly<Record<string, TemporalRevocationCausalRequest>>>> = {
  cold_restart_control_surface_unbound: {
    'the unrevoked control reads a public page': round(publicControl()),
    'the unrevoked control reads another query': round(
      swap('bob-before', { path: `${NOTE}?v=2` }, swap('bob-after', { path: `${NOTE}?v=2` })),
    ),
  },
  cold_restart_anon_not_refused: {
    'anyone is served after the restart': round(swap('anon', { status: 200 })),
    'the anonymous control finds no page': round(swap('anon', { status: 404 })),
  },
  cold_restart_control_unserved: {
    'the restart wiped every session': round(swap('bob-after', { status: 401, res: {} })),
    'the unrevoked control signed in again': round(swap('bob-after', { sends: ['token'] })),
    'the unrevoked control was never served': round(swap('bob-before', { status: 401, res: {} })),
    'the unrevoked control is a write': round(
      swap(
        'bob-before',
        { method: 'PATCH', body: '{}' },
        swap('bob-after', { method: 'PATCH', body: '{}' }),
      ),
    ),
  },
  cold_restart_control_shares_credential: {
    'the unrevoked control is the revoked session': round(
      swap('bob-before', { who: 'alice' }, swap('bob-after', { who: 'alice' })),
    ),
    'the unrevoked control sends one of its cookies': round(
      swap(
        'bob-before',
        { who: 'alice', sends: ['csrftoken'] },
        swap('bob-after', { who: 'alice', sends: ['csrftoken'] }, steps(JAR)),
      ),
    ),
    'the unrevoked control is anonymous': round(
      swap('bob-before', { sends: [] }, swap('bob-after', { sends: [] })),
    ),
  },
  cold_restart_order_unproven: {
    'no arm is stamped': restamp(round(steps()), null, UNSTAMPED),
    'the refusal came after the restart': round(move('refused', 'anon')),
    'the refusal came before the revoke': round(move('refused', 'revoke')),
    'the revoke came after the restart': round(move(RESTART, 'revoke')),
    'the anonymous control came before the restart': round(move('anon', RESTART)),
    'the replay came before the restart': round(move('replay', RESTART)),
    'the unrevoked control was first read after the restart': round(
      move('bob-before', 'bob-after'),
    ),
    'the unrevoked control was last read before the restart': round(move('bob-after', RESTART)),
    'the refusal was in flight at the restart': round(steps(), { restart: { sentOrder: 55 } }),
    'the replay was in flight at the restart': round(steps(), { restart: { doneOrder: 91 } }),
    'a credential was left out before the restart': round(
      steps(JAR).flatMap(h => (h === RESTART ? [noSid, noCsrf, h] : [h])),
      { ablation: loo('x-sid', 'x-csrf') },
    ),
  },
  host_order_partially_stamped: {
    'the unrevoked control is half stamped': restamp(round(steps()), 'bob-after', {
      doneOrder: null,
    }),
  },
  cold_restart_not_credential_revoke: { 'a share was revoked': revokedShare() },
  cold_restart_refusal_unwitnessed: {
    'the session was never refused the note': round(swap('refused', { status: 200 })),
    'the refusal is a missing page': round(swap('refused', { status: 404 })),
    'the refusal is of another page': round(swap('refused', { path: ME })),
    'the refusal is of another session': round(swap('refused', BOB)),
    'the refusal was sent no credential': round(swap('refused', { sends: [] })),
  },
  cold_restart_unattested: {
    'the process never changed': round(steps(), { restart: { postBootEpoch: 'boot-1' } }),
    'an epoch is empty': round(steps(), { restart: { preBootEpoch: '' } }),
    'the restart ended before it began': round(steps(), { restart: { doneOrder: 0 } }),
    'the restart is unstamped': round(steps(), { restart: { sentOrder: Number.NaN } }),
  },
}

describe('safe twins', () => {
  for (const [code, twins] of Object.entries(SAFE))
    for (const [label, req] of Object.entries(twins))
      test(`${code}: ${label}`, () => assert.equal(judge(req), code))

  test('a boundary arm that may have changed a session refuses the round, cited or not', () => {
    const minted = { setCookie: 'sid=reissued; Path=/; HttpOnly' }
    const cleared = { setCookie: 'sid=; Path=/; Max-Age=0' }
    const early = move('bob-after', 'anon')
    const cases: Readonly<Record<string, readonly Step[]>> = {
      'the refusal mints a cookie': swap('refused', minted),
      'the refusal sends its own cookie back': swap('refused', { setCookie: 'sid=alice-sid' }),
      'the refusal clears a cookie': swap('refused', cleared),
      'a 403 refusal mints a cookie': swap('refused', { status: 403, ...minted }),
      'the control before the restart mints a cookie': swap('bob-before', minted),
      'the control before the restart extends its cookie': swap('bob-before', {
        setCookie: 'sid=bob-sid; Max-Age=60',
      }),
      'the control after the restart mints a cookie': swap('bob-after', minted),
      'it mints one before the anonymous control': swap('bob-after', minted, early),
      'the refusal is a write': swap('refused', { method: 'PATCH', body: '{}', ...minted }),
      'the refusal is a redirect': swap('refused', { status: 302 }),
    }
    for (const [label, hops] of Object.entries(cases)) {
      const req = round(hops)
      assert.notEqual(judge(unrestarted(req)), 'confirmed', `${label}, uncited`)
      assert.notEqual(judge(req), 'confirmed', label)
    }
  })
  test('one unstamped arm is never placed by its seq', () => {
    for (const f of round(steps()).ledger) {
      const req = restamp(round(steps()), f.exchangeId, UNSTAMPED)
      assert.notEqual(judge(req), 'confirmed', f.exchangeId)
    }
  })
  test('an anonymous control of another page never stands in for the replayed one', () => {
    const other = swap(
      'anon',
      { path: ME },
      swap('bob-before', { path: ME }, swap('bob-after', { path: ME })),
    )
    assert.notEqual(judge(round(other)), 'confirmed')
  })
  test('an arm the ledger never recorded is refused', () => {
    for (const role of ['postRevokeRefusal', 'unrevokedBefore', 'unrevokedAfter']) {
      const forged = round(steps(), { bound: { [role]: 'forged' } })
      assert.equal(judge(forged), 'arm_uncited', role)
    }
  })
  test('a write replay never confirms on a restart', () => {
    const hops = [write('anon', 401, []), write('replay', 200, ['sid'])]
    const swapped = steps().map(h => (h === RESTART ? h : (hops.find(x => x.id === h.id) ?? h)))
    assert.notEqual(judge(round(swapped)), 'confirmed')
  })
  test('no restart code reads as a refutation of the target', () => {
    const { kernel: codes, refuted } = TEMPORAL_REVOCATION_REJECT_CODES
    for (const code of Object.keys(SAFE)) {
      assert.ok(Object.hasOwn(codes, code), code)
      assert.ok(!Object.hasOwn(refuted, code), code)
    }
  })
})

describe('recorded capsules', () => {
  const replayed = (req: TemporalRevocationCausalRequest) => {
    const live = kernel.evaluateCausalProof(req)
    const snapshot = sanitizeKernelInputSnapshot(
      captureCausalProofSnapshot(req, live, { opId: 'op-1' }),
    )
    const back = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
    assert.ok(back.ok, JSON.stringify(back))
    const v = evaluateSnapshot(back.snapshot)
    assert.ok(v)
    const { confirmed, reasonCode, reason } = v
    assert.deepEqual({ confirmed, reasonCode, reason }, causalKisVerdictOf(live))
    return confirmed
  }
  test('replay the live verdict, confirmed or refused by each code', () => {
    assert.equal(replayed(round(steps())), true)
    for (const twins of Object.values(SAFE)) assert.equal(replayed(Object.values(twins)[0]!), false)
  })
  test('cite the boundary arms as controls', () => {
    const { controls } = causalCapsuleClaimsOf(round(steps()))
    assert.deepEqual(controls, ['refused', 'bob-before', 'bob-after'])
  })
  test('are refused whole on any other boundary shape', () => {
    const req = round(steps())
    const b = req.restartBoundary!
    assert.equal(isKisCausalCapsule(req), true)
    assert.equal(isKisCausalCapsule(unrestarted(req)), true)
    const { postRevokeRefusal: _one, ...missing } = b
    for (const restartBoundary of [
      null,
      'restart',
      missing,
      { ...b, unrevokedAfter: 3 },
      { ...b, restart: { ...b.restart, kind: 'model_claimed' } },
      { ...b, restart: { ...b.restart, sentOrder: '61' } },
      { ...b, restart: { ...b.restart, postBootEpoch: null } },
    ])
      assert.equal(isKisCausalCapsule({ ...req, restartBoundary }), false)
  })
})

describe('parity corpus', () => {
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: TemporalRevocationCausalRequest
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }
  const file = new URL('./parity/corpus/temporal-revocation-cold-restart.json', import.meta.url)
  const { causalSealerPins: pins } = JSON.parse(readFileSync(file, 'utf8')) as {
    readonly causalSealerPins: readonly Pin[]
  }
  test('holds a confirming round and at least eight safe twins', () => {
    assert.ok(pins.some(p => p.side === 'tp'))
    assert.ok(pins.filter(p => p.side === 'fp').length >= 8)
  })
  for (const { id, side, request, expected } of pins)
    test(`${side} ${id}`, () => {
      assert.equal(expected.confirmed, side === 'tp')
      assert.equal(judge(request), expected.confirmed ? 'confirmed' : expected.reason)
    })
})
