// @kernel
/**
 * Kernel audit W2-B: credential custody and temporal revocation soundness. Each rejecting round is a safe app's trace that
 * used to confirm, beside the same round with the one missing fact restored (a real finding, which still confirms):
 *  - FP-20a: an acknowledged revoke needs the effect request served before it, and that request is a read;
 *  - FP-20b: a session the server renewed for a host persona is a credential the host was issued;
 *  - FP-22: no cited or uncited write hides inside a quiet window.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import {
  judgeCredentialCustody,
  type CredentialStanding,
} from '../src/server/kernel/causal/credential-custody.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type TemporalRevocationCausalRequest,
} from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import {
  ablationRequest,
  type AblationHop,
  JAR,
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
const CLEARED = 'sid=; Path=/; HttpOnly; Max-Age=0'

function verdict(req: CausalProofRequest): string {
  const r = kernel.evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return String('cause' in r.unsat ? r.unsat.code : r.unsat.reason)
}
const edit = (
  req: TemporalRevocationCausalRequest,
  id: string,
  over: Partial<RawFactExchangeInput>,
): TemporalRevocationCausalRequest => ({
  ...req,
  ledger: req.ledger.map(x => (x.exchangeId === id ? { ...x, ...over } : x)),
})
/** The hops with the revoke answering `setCookie`. */
const revokeSets = (hops: readonly AblationHop[], setCookie: string): readonly AblationHop[] =>
  hops.map(h => (h.id === 'revoke' ? { ...h, setCookie } : h))

// ---- the custody judge itself ----

function judge(
  ledger: readonly RawFactExchangeInput[],
  probeId: string,
  standing: CredentialStanding<string>,
): string | null {
  const facts = buildEvidenceFactGraph({ exchanges: ledger }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string): CustodyArm => {
    const f = facts.find(x => x.exchangeId === id)
    const a = f && p.arm(f)
    assert.ok(a, id)
    return a
  }
  const cited =
    standing.kind === 'never_issued'
      ? standing
      : { ...standing, revoke: arm(standing.revoke), deniedAfter: arm(standing.deniedAfter) }
  const miss = judgeCredentialCustody(p, arm(probeId), cited)
  if (miss === null) return null
  return miss.kind === 'reason' ? miss.reason : String(miss.unsat.code)
}
const REVOKED = { kind: 'revoked_grant', revoke: 'revoke', deniedAfter: 'denied' } as const

describe('FP-20a: an acknowledged revoke proves no effect by itself', () => {
  const USERINFO = '/oauth/userinfo'
  const profileWrite: AblationHop = {
    ...{ id: 'revoke', method: 'POST', path: '/profile', status: 200, sends: ['sid'] },
    ...{ body: '{"name":"a"}', res: { id: 'u-1', name: 'a' } },
  }
  const hops = (baseline: readonly AblationHop[], effect: Partial<AblationHop> = {}) =>
    ablationRequest(
      [
        ...baseline,
        profileWrite,
        read('denied', USERINFO, 401, ['sid'], effect),
        read('replay', NOTE, 200, ['sid']),
      ],
      null,
    ).ledger

  test('FP: a profile edit beside a Bearer-only endpoint that never served the cookie', () => {
    assert.equal(judge(hops([]), 'replay', REVOKED), 'revocation_effect_baseline_unwitnessed')
    const refused = [read('before', USERINFO, 401, ['sid'])]
    assert.equal(judge(hops(refused), 'replay', REVOKED), 'revocation_effect_baseline_unwitnessed')
  })
  test('TP: the same endpoint served the cookie before the revoke', () => {
    assert.equal(judge(hops([read('before', USERINFO, 200, ['sid'])]), 'replay', REVOKED), null)
  })
  test('FP: a write refused after the revoke is refused for its own reasons', () => {
    const post = { method: 'POST', body: '{"code":"once"}' }
    const before = [read('before', USERINFO, 200, ['sid'], post)]
    assert.equal(judge(hops(before, post), 'replay', REVOKED), 'revocation_effect_undenied')
  })
})

describe('FP-20b: a renewed session of a host persona is host-issued', () => {
  const renewed = (x: RawFactExchangeInput): RawFactExchangeInput => {
    const sid = 'hmac-alice-sid' as WireBindingHmac
    const custody: HostWireAuthCustody = {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac: sid }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: {
        ...{ kind: 'renewed_persona', personaHandle: 'alice', atomHmacs: [sid] },
        rootHmacs: ['hmac-alice-root' as WireBindingHmac],
        jarId: 'hmac-jar' as WireBindingHmac,
        cookieScopes: ['["sid","/","app-a.example.test"]'],
      },
    }
    return { ...x, wireAuthCustody: { kind: 'projected', custody } }
  }
  const { ledger } = ablationRequest(readRound(['sid']), null)
  const sentBySid = ledger.map(x => (x.requestHeaders?.cookie === undefined ? x : renewed(x)))

  test('FP: a renewed session never passes as a credential nobody issued', () => {
    const never = { kind: 'never_issued' } as const
    assert.equal(judge(sentBySid, 'replay', never), 'probe_credential_host_issued')
  })
  test('TP: a revoked renewed session is a revoked host grant', () => {
    assert.equal(judge(sentBySid, 'replay', REVOKED), null)
  })
})

describe('FP-22: a re-login cited as loginRepeat only observes', () => {
  const settle = (login: AblationHop): string => {
    const hops = revokeSets(readRound(['sid'], [login]), CLEARED)
    return verdict({
      ...ablationRequest(hops, null),
      revocationScope: { kind: 'credential_revoke', revocation: 'logout', loginRepeat: 'login' },
    })
  }
  const g1 = (over: Partial<AblationHop> = {}) =>
    read('login', ME, 200, ['sid'], { who: 'alice-again', ...over })

  test('TP: the new session is served a plain read', () => {
    assert.equal(settle(g1()), 'confirmed')
  })
  test('FP: an admin restores the revoked session under the name of a re-login', () => {
    const restore = { method: 'POST', path: '/admin/sessions/restore', who: 'admin', body: '{}' }
    assert.equal(settle(g1(restore)), 'sibling_grant_unserved')
  })
  test('TP: that read rotates the new session, or sets an anti-forgery cookie', () => {
    assert.equal(settle(g1({ setCookie: 'sid=alice-again-sid2; Path=/; HttpOnly' })), 'confirmed')
    assert.equal(settle(g1({ setCookie: 'XSRF-TOKEN=f0e1d2c3; Path=/' })), 'confirmed')
  })
  test('FP: that read answers with a cookie nobody can read', () => {
    assert.equal(settle(g1({ setCookie: 'sid=[REDACTED]; Path=/' })), 'sibling_grant_unserved')
  })
  test('FP: a read that hands the revoked session out again is no observer', () => {
    assert.equal(settle(g1({ setCookie: 'sid=alice-sid; Path=/' })), 'sibling_grant_unserved')
  })
  test('TP: a rolling session re-sends its own unchanged cookie on that read', () => {
    const rolling = g1({ setCookie: 'sid=alice-again-sid; Path=/; HttpOnly; Max-Age=3600' })
    assert.equal(settle(rolling), 'confirmed')
  })
})

describe('FP-22: a new login read beside a session cookie replayed alone', () => {
  const settle = (setCookie: string): string => {
    const [before, after] = subsetHops(['sid'])
    const login = read('login', ME, 200, ['sid'], { who: 'alice-again', setCookie })
    const hops = revokeSets(readRound(JAR, [...after, login], before), CLEARED)
    return verdict({
      ...ablationRequest(hops, subset()),
      revocationScope: { kind: 'credential_revoke', revocation: 'logout', loginRepeat: 'login' },
    })
  }
  test('TP: it sends a cookie of the old jar the replay never needed', () => {
    assert.equal(settle('csrftoken=alice-csrftoken; Path=/'), 'confirmed')
  })
  test('FP: it hands out the session cookie that was replayed', () => {
    assert.equal(settle('sid=alice-sid; Path=/'), 'sibling_grant_unserved')
  })
})

describe('FP-22: the write a part of the session made', () => {
  const FIRST = '1'.repeat(64) + '0'.repeat(64) + '1'
  const SECOND = '0'.repeat(64) + '1'.repeat(64) + '0'
  const copy = (id: string, status: number, sends: readonly string[], who = 'alice') =>
    write(id, status, sends, {
      ...{ who, body: JSON.stringify({ code: SECOND }) },
      ...(status === 200 ? { res: { id: 'n-1', code: SECOND } } : {}),
    })
  const note = (id: string, code: string) =>
    read(id, NOTE, 200, ['sid'], { who: 'owner', res: { id: 'n-1', code } })
  const denied = read('denied-a', ME, 401, ['sid'], { withheld: 'csrftoken' })
  const base = note('base-a', FIRST)
  const ownerWrite = copy('owner-write', 200, ['sid'], 'owner')
  const settle = (between: readonly AblationHop[]): string => {
    const hops = revokeSets(
      [
        read('served-a', ME, 200, ['sid'], { withheld: 'csrftoken' }),
        ...writeRound(JAR),
        ...between,
        { ...copy('replay-a', 200, ['sid']), withheld: 'csrftoken' },
        note('after-a', SECOND),
      ],
      CLEARED,
    )
    const req = ablationRequest(hops, subset('anon-a'), 'write')
    assert.ok(req.effect.kind === 'typed_state_delta')
    const { hostMints, rounds } = req.effect
    const mint = { ...hostMints[0]!, mintId: 'm-2', value: SECOND } as (typeof hostMints)[number]
    const own = { mintId: 'm-2', baseline: 'base-a', write: 'replay-a', readback: 'after-a' }
    const effect = { ...req.effect, hostMints: [...hostMints, mint], rounds: [...rounds, own] }
    return verdict({ ...req, effect })
  }
  const anon = copy('anon-a', 401, [])

  test('TP: refused, read, written, read again', () => {
    assert.equal(settle([denied, anon, base]), 'confirmed')
  })
  test('FP: the owner wrote the value between the baseline and the refusal', () => {
    assert.equal(settle([base, ownerWrite, denied, anon]), UNABLATED)
  })
  test('TP: the baseline read before the refusal, with no other write of the value', () => {
    assert.equal(settle([base, denied, anon]), 'confirmed')
  })
  test('FP: an uncited write of the value between the whole login round and the baseline', () => {
    assert.equal(settle([ownerWrite, denied, anon, base]), UNABLATED)
  })
  const job = write('job', 200, ['sid'], {
    ...{ who: 'owner', method: 'POST', path: '/api/jobs', body: '{}', res: { ok: true } },
  })
  test('TP: a write that never sent the value, before the refusal', () => {
    assert.equal(settle([job, denied, anon, base]), 'confirmed')
  })
  test('TP: a write with no body, before the refusal', () => {
    const { body: _, ...bodyless } = { ...job, method: 'DELETE', path: '/api/jobs/j-1' }
    assert.equal(settle([bodyless, denied, anon, base]), 'confirmed')
  })
  test('FP: any other write between the refusal and the readback', () => {
    assert.equal(settle([denied, anon, job, base]), UNABLATED)
  })
})

// ---- missing_authentication ----

type MissingAuthn = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
type Mutation = MissingAuthn['mutation']

describe('FP-22: an uncited write beside an anonymous update or delete', () => {
  const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
  const TWIN = '/api/notes/n-0'
  const ENTITY = [{ kind: 'key', key: 'id' }] as const
  const exchange = (
    exchangeId: string,
    method: string,
    pathAndQuery: string,
    who: string | null,
    [status, res]: readonly [number, unknown],
    body?: unknown,
  ): Omit<RawFactExchangeInput, 'seq'> => ({
    ...{ exchangeId, origin: 'https://app.example.test', method, pathAndQuery, status },
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who}` }),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(res),
  })
  type Hop = ReturnType<typeof exchange>
  const DENIED = { error: 'denied' }
  const create = (exchangeId: string, id: string) =>
    exchange(exchangeId, 'POST', '/api/notes', 'owner', [201, { id, code: '0' }], { code: '0' })
  const view = (exchangeId: string, code: string, path = NOTE) =>
    exchange(exchangeId, 'GET', path, 'owner', [200, { id: path.slice(-3), code }])
  const anon = exchange('anon', 'GET', NOTE, null, [401, DENIED])
  const outsider = exchange('outsider', 'GET', NOTE, 'outsider', [403, DENIED])
  const settle = (hops: readonly Hop[], mutation: Mutation): string =>
    verdict({
      family: 'missing_authentication',
      ledger: hops.map((h, i) => ({ ...h, seq: i + 1 })),
      premises: [],
      probe: 'probe',
      control: { kind: 'anon_read_denied', anonRead: 'anon', outsiderRead: 'outsider' },
      mutation,
    })
  const INTRUDED = new Set(['control_state_stale', 'effect_window_intruded'])

  const update = (between: readonly Hop[]): string => {
    const saved = { id: 'n-1', code: MINT }
    return settle(
      [
        ...[create('create', 'n-1'), anon, outsider, view('base', '0'), ...between],
        exchange('probe', 'PATCH', NOTE, null, [200, saved], { code: MINT }),
        view('after', MINT),
      ],
      {
        kind: 'update',
        delta: {
          ...{ kind: 'typed_state_delta', create: 'create', entityPath: ENTITY, otherWrites: [] },
          fieldPath: [{ kind: 'key', key: 'code' }],
          hostMints: [
            { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
          ],
          rounds: [{ mintId: 'm-1', baseline: 'base', write: 'probe', readback: 'after' }],
        },
      },
    )
  }
  const remove = (between: readonly Hop[]): string =>
    settle(
      [
        ...[create('twin', 'n-0'), create('create', 'n-1')],
        ...[view('v-1', '0', TWIN), anon, view('v-2', '0', TWIN), outsider],
        ...[view('v-3', '0', TWIN), view('base', '0'), ...between],
        exchange('probe', 'DELETE', NOTE, null, [200, { ok: true }]),
        exchange('after', 'GET', NOTE, 'owner', [404, { error: 'not found' }]),
        view('twin-after', '0', TWIN),
      ],
      {
        ...{ kind: 'delete', create: 'create', entityPath: ENTITY, otherWrites: [] },
        ...{
          ownerBefore: 'base',
          ownerAfter: 'after',
          twinCreate: 'twin',
          twinAfter: 'twin-after',
        },
      },
    )

  test('TP update: a cleanly refused write changed nothing', () => {
    const refused = exchange('other', 'POST', '/api/jobs', 'owner', [403, DENIED], {})
    assert.equal(update([refused]), 'confirmed')
  })
  const rolling = (setCookie: string): Hop => ({
    ...exchange('me', 'GET', '/api/me', 'owner', [200, { id: 'u-1' }]),
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': setCookie },
  })
  test('TP update: an uncited read re-sends the session cookie it was sent', () => {
    assert.equal(update([rolling('sid=owner; Path=/; HttpOnly; Max-Age=3600')]), 'confirmed')
  })
  test('FP update: an uncited read that sets a new cookie is no mere observer', () => {
    assert.equal(update([rolling('sid=other; Path=/')]), 'control_state_stale')
  })
  for (const [name, settled] of Object.entries({ update, delete: remove })) {
    test(`TP ${name}: no other write rode the window`, () => {
      assert.equal(settled([]), 'confirmed')
    })
    test(`FP ${name}: the owner's own write is vetoed though the request cites none`, () => {
      const other = exchange('other', 'POST', '/api/jobs', 'owner', [200, { ok: true }], {})
      const code = settled([other])
      assert.ok(INTRUDED.has(code), code)
    })
  }
})
