/**
 * Rung-1 (<5s, `$0`) guards for ASJ-C3: every multi-step `protocol_state` variant (`csrf_bypass`, `jwt_oauth_bypass`,
 * `step_up_bypass`, `forced_session_invalidation`, `credential_redemption`) cites each arm as its role's CAUSAL
 * receipt (`causalRoleReceipts`, the tag-free causal slot resolver over the role's bindings), never "the first
 * exchange tagged with the role".
 *
 *   1. the 9 edges of the role receipt view (pure): lone binding, preparation-then-write, role tag over synonym,
 *      synonym fallback, unbound role, a re-read after the write, and the 3 refusals (two jars, two writes, two reads);
 *   2. tag-free-within-role loopback: on a REAL `CodingProveHost` over a 127.0.0.1 cookie app, the vulnerable csrf twin
 *      still confirms when a preparation token fetch shares the `control` binding;
 *   3. the 13 rejecting clean-twin FP pins: a clean twin, or a round whose receipt a "first tagged wins" attribution
 *      would misplace, never confirms (5 csrf on the real loopback host; 8 through `settleProtocolState`, 4 of them on
 *      the step-up roles outside the contract chronology and the sealed transcript);
 *   4. permutation invariance: every receipt edge and all 8 settlement pins (the unsealed step-up transcript included)
 *      read the same verdict over a reordered exchange array with fixed sealed host order (`seq`): array position is
 *      never attribution. The wire-derived `credential_redemption` leaf-path pins live in
 *      `asj-c3-credential-redemption-wire-paths.test.ts`.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { settleProtocolState } from '../src/server/verify/coding-prove/projector/builders/protocol-state.ts'
import { contractOf } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { causalRoleReceipts } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { sealedRoundEvidence, testProveHostCore } from './helpers/prove-host-test-ports.ts'

// ---------------------------------------------------------------- 1. the 9 edges of the role receipt view

interface Hop {
  readonly method: string
  readonly path: string
  readonly jar: string
  readonly role?: string
  readonly status?: number
}

function exchangesOf(hops: readonly Hop[]): RecordedProveExchange[] {
  return hops.map((h, i) => {
    const anon = h.jar === 'anonymous'
    const status = h.status ?? 200
    const headers: Record<string, string> = anon ? {} : { cookie: `sid=${h.jar}-session` }
    return {
      exchangeId: `c3-ex-${i + 1}`,
      seq: i + 1,
      origin: 'http://127.0.0.1:4300',
      method: h.method,
      path: h.path,
      pathAndQuery: h.path,
      query: {},
      rawRequestUrl: `http://127.0.0.1:4300${h.path}`,
      rawRequestHeaders: headers,
      rawRequestBody: undefined,
      requestHeaders: headers,
      requestBody: undefined,
      requestJson: undefined,
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: status < 300 ? '{"ok":true}' : '{"error":"denied"}',
      responseJson: status < 300 ? { ok: true } : { error: 'denied' },
      actorPersona: h.jar,
      actorTenant: anon ? null : 't1',
      actorRole: anon ? null : 'member',
      credentialFingerprint: anon ? null : `fp-${h.jar}`,
      usedHandles: [],
      ...(h.role !== undefined ? { roleTag: h.role } : {}),
    } as RecordedProveExchange
  })
}

const stepUp = [contractOf('step_up_bypass')]
const receiptsOf = (hops: readonly Hop[], roles: readonly string[]) =>
  causalRoleReceipts(exchangesOf(hops), stepUp, roles)
const receiptId = (hops: readonly Hop[], role: string): string | undefined => {
  const r = receiptsOf(hops, [role])
  assert.equal(r.kind, 'resolved', JSON.stringify(r))
  return r.kind === 'resolved' ? r.receiptOf(role)?.exchangeId : undefined
}
const refusalOf = (hops: readonly Hop[], role: string): string => {
  const r = receiptsOf(hops, [role])
  assert.equal(r.kind, 'refused', 'an ambiguous role binding must refuse, never pick')
  return r.kind === 'refused' ? `${r.role}:${r.refusal.kind}` : ''
}

describe('ASJ-C3 causalRoleReceipts: the 9 edges', () => {
  const get = (jar: string, role?: string): Hop => ({ method: 'GET', path: '/a', jar, role })
  const post = (jar: string, role?: string): Hop => ({ method: 'POST', path: '/a', jar, role })

  it('edge 1: a lone binding is its receipt', () => {
    assert.equal(receiptId([get('alice'), post('alice', 'probe')], 'probe'), 'c3-ex-2')
  })
  it('edge 2: a preparation read before the write resolves to the write, never the first binding', () => {
    assert.equal(receiptId([get('alice', 'probe'), post('alice', 'probe')], 'probe'), 'c3-ex-2')
  })
  it('edge 3: the role tag wins over a registry synonym', () => {
    const hops = [get('anonymous', 'anonControl'), post('anonymous', 'unauthControl')]
    assert.equal(receiptId(hops, 'unauthControl'), 'c3-ex-2')
  })
  it('edge 4: a registry synonym binds the role when the role tag is absent', () => {
    assert.equal(receiptId([post('anonymous', 'anonControl')], 'unauthControl'), 'c3-ex-1')
  })
  it('edge 5: an unbound role has no receipt (the shaper names the missing arm)', () => {
    assert.equal(receiptId([post('alice', 'probe')], 'afterRead'), undefined)
  })
  it('edge 6: two jars on one role refuse (mixed_jar_lineage)', () => {
    const hops = [get('anonymous', 'unauthControl'), get('alice', 'unauthControl')]
    assert.equal(refusalOf(hops, 'unauthControl'), 'unauthControl:mixed_jar_lineage')
  })
  it('edge 7: two writes on one role refuse (ambiguous_writes)', () => {
    assert.equal(
      refusalOf([post('alice', 'probe'), post('alice', 'probe')], 'probe'),
      'probe:ambiguous_writes',
    )
  })
  it('edge 8: a read after the write resolves to the write, never the read', () => {
    assert.equal(receiptId([post('alice', 'probe'), get('alice', 'probe')], 'probe'), 'c3-ex-1')
  })
  it('edge 9: two reads on one role refuse (ambiguous_reads)', () => {
    assert.equal(
      refusalOf([get('alice', 'beforeRead'), get('alice', 'beforeRead')], 'beforeRead'),
      'beforeRead:ambiguous_reads',
    )
  })
})

// ---------------------------------------------------------------- 2 + 3a. csrf_bypass on a REAL loopback host

type Twin = 'vuln' | 'clean'
const VICTIM_SID = 'victim-session-c3-7e19f4d8a36b'
const CSRF_TOKEN = 'issued-token-c3-1f7a92d0b45e'

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `vuln` applies a token-less write (the CSRF shape); `clean` acknowledges it but never persists it. */
async function csrfRuntime(t: TestContext) {
  const profiles = new Map<Twin, string>()
  const route = (
    twin: Twin,
    req: IncomingMessage,
    path: string,
    body: Record<string, unknown>,
    res: ServerResponse,
  ) => {
    const authed = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
    if (path === '/csrf') {
      if (authed) res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
      return sendJson(res, authed ? 200 : 401, authed ? { token: CSRF_TOKEN } : {})
    }
    if (path !== '/profile') return sendJson(res, 404, {})
    if (!authed) return sendJson(res, 401, { error: 'login_required' })
    if (req.method === 'GET')
      return sendJson(res, 200, { profile: { displayName: profiles.get(twin) ?? 'initial' } })
    const token = req.headers['x-csrf-token']
    if (token !== undefined && token !== CSRF_TOKEN) return sendJson(res, 403, { error: 'csrf' })
    if (twin === 'clean' && token === undefined) return sendJson(res, 200, { ok: true })
    profiles.set(twin, String(body['displayName']))
    return sendJson(res, 200, { ok: true })
  }
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://loopback')
      const twin = url.pathname.split('/')[1]
      if (twin !== 'vuln' && twin !== 'clean') return sendJson(res, 404, {})
      const form = (req.headers['content-type'] ?? '').startsWith(
        'application/x-www-form-urlencoded',
      )
      const parsed = form
        ? Object.fromEntries(new URLSearchParams(raw))
        : raw
          ? JSON.parse(raw)
          : {}
      route(twin, req, url.pathname.slice(twin.length + 1), parsed as Record<string, unknown>, res)
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } } },
  })
  t.after(() => rt.dispose())
  return (script: string, twin: Twin) =>
    rt.kernel.runProofScript({
      oracle: 'csrf_bypass',
      script,
      args: { base: `/${twin}` },
    }) as Promise<ProofScriptOutcome>
}

const brief = (out: Pick<ProofScriptOutcome, 'confirmed' | 'reasonCode' | 'hint'>): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: String(out.hint ?? '').slice(0, 600) })

/** The csrf round; each slot splices extra hops in (`url`, `token`, `c`, `headers` in scope). */
function csrfScript(
  extra: Partial<Record<'control' | 'unauth' | 'before' | 'probe', string>> = {},
): string {
  return `
  const c = kovo.mint('mutationCanary')
  const url = kovo.args.base + '/profile'
  await kovo.control(async () => {
    const token = (await (await kovo.user('victim').fetch(kovo.args.base + '/csrf')).json()).token
    ${extra.control ?? ''}
    return kovo.user('victim').fetch(url, { method: 'POST', headers: { 'x-csrf-token': token }, form: { displayName: 'ctl-name-1' } })
  })
  await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', form: { displayName: 'anon-name-1' } }))
  ${extra.unauth ?? ''}
  await kovo.control('beforeRead', () => kovo.user('victim').fetch(url))
  ${extra.before ?? ''}
  const headers = { origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }
  await kovo.probe(() => kovo.user('victim').fetch(url, { method: 'POST', headers, form: { displayName: c }, csrf: 'omit' }))
  ${extra.probe ?? ''}
  await kovo.control('afterRead', () => kovo.user('victim').fetch(url))`
}

/** The live script never reaches settlement: its phase block refuses the call. */
const refusedByBlock = (out: ProofScriptOutcome, why: RegExp) => {
  assert.equal(out.confirmed, false, `must never confirm: ${brief(out)}`)
  assert.equal(out.reasonCode, 'sandbox_api_misuse', brief(out))
  assert.match(String(out.hint), why, brief(out))
}

/** A repeated named control records every request in its slot; settlement refuses to pick one. */
const refusedAtSettlement = (out: ProofScriptOutcome, why: RegExp) => {
  assert.equal(out.confirmed, false, `must never confirm: ${brief(out)}`)
  assert.equal(out.reasonCode, 'missing_protocol_state_custody', brief(out))
  assert.match(String(out.hint), why, brief(out))
}

/** The csrf arms of one hand-recorded round, with `extra` hops before the probe and `trailing` ones right after it. */
const profile = (jar: string, role: string, method = 'POST'): Hop => ({
  method,
  path: '/profile',
  jar,
  role,
})
const csrfHops = (extra: readonly Hop[], trailing: readonly Hop[] = []): Hop[] => [
  profile('victim', 'control'),
  { ...profile('anonymous', 'unauthControl'), status: 401 },
  profile('victim', 'beforeRead', 'GET'),
  ...extra,
  profile('victim', 'probe'),
  ...trailing,
  profile('victim', 'afterRead', 'GET'),
]

describe('ASJ-C3 csrf_bypass causal receipts on a real loopback host', () => {
  it('vulnerable twin: a preparation token fetch inside the control still confirms (receipt = the write)', async t => {
    const prove = await csrfRuntime(t)
    const out = await prove(csrfScript(), 'vuln')
    assert.equal(out.confirmed, true, `vuln: ${brief(out)}`)
  })

  it('pin csrf_clean_twin: the clean twin never persists the cross-origin write -> rejected (0 FP)', async t => {
    const prove = await csrfRuntime(t)
    const out = await prove(csrfScript(), 'clean')
    assert.equal(out.confirmed, false, `clean: ${brief(out)}`)
  })

  it('pin csrf_double_control_write: two same-operation control writes never cite the first', async t => {
    const prove = await csrfRuntime(t)
    const second = `await kovo.user('victim').fetch(url, {
      method: 'POST', headers: { 'x-csrf-token': token }, json: { displayName: 'ctl-name-2' } })`
    refusedByBlock(
      await prove(csrfScript({ control: second }), 'clean'),
      /control returned a response but sent 2 state-changing request\(s\)/,
    )
    const out = settledRefusal(
      'csrf_bypass',
      csrfHops([profile('victim', 'control')]),
      "the probe operation's control slot",
      /2 state-changing/,
    )
    assert.match(JSON.stringify(out), /ambiguous_csrf_control/)
  })

  it('pin csrf_probe_trailing_reread: a re-read bound as probe after the write never cites the write', async t => {
    const prove = await csrfRuntime(t)
    const reread = "await kovo.probe(() => kovo.user('victim').fetch(url))"
    refusedByBlock(
      await prove(csrfScript({ probe: reread }), 'clean'),
      /a script proves one probe: call kovo\.probe once/,
    )
    // Hand-recorded, the role's receipt is the write; the re-read is never the probe.
    const hops = csrfHops([], [profile('victim', 'probe', 'GET')])
    assert.equal(receiptId(hops, 'probe'), 'c3-ex-4')
    // One probe that re-reads after its write reaches the kernel, which reads the same verdict as without the re-read.
    const once = "{ method: 'POST', headers, form: { displayName: c }, csrf: 'omit' }"
    const probe = `kovo.probe(() => kovo.user('victim').fetch(url, ${once}))`
    const script = csrfScript()
    assert.ok(script.includes(probe))
    const rereading = script.replace(
      probe,
      () => `kovo.probe(async () => {
        await kovo.user('victim').fetch(url, ${once})
        await kovo.user('victim').fetch(url)
      })`,
    )
    const clean = await prove(rereading, 'clean')
    assert.equal(clean.confirmed, false, `clean: ${brief(clean)}`)
    assert.equal(clean.reasonCode, (await prove(script, 'clean')).reasonCode, brief(clean))
    assert.notEqual(clean.reasonCode, 'sandbox_api_misuse', brief(clean))
    assert.notEqual(clean.reasonCode, 'missing_protocol_state_custody', brief(clean))
    const vuln = await prove(rereading, 'vuln')
    assert.equal(vuln.confirmed, true, `vuln: ${brief(vuln)}`)
  })

  it('pin csrf_double_before_read: two beforeRead reads never pick one', async t => {
    const prove = await csrfRuntime(t)
    const again = `await kovo.control('beforeRead', () => kovo.user('victim').fetch(url))`
    refusedAtSettlement(
      await prove(csrfScript({ before: again }), 'clean'),
      /slot beforeRead sent 2 requests \(0 state-changing\)/,
    )
    settledRefusal(
      'csrf_bypass',
      csrfHops([profile('victim', 'beforeRead', 'GET')]),
      'slot beforeRead',
      /0 state-changing/,
    )
  })

  it('pin csrf_mixed_jar_unauth: an unauthControl bound to anonymous AND the victim never picks a jar', async t => {
    const prove = await csrfRuntime(t)
    const victimWrite = `await kovo.control('unauthControl', () => kovo.user('victim').fetch(url, {
      method: 'POST', json: { displayName: 'v-1' } }))`
    refusedAtSettlement(
      await prove(csrfScript({ unauth: victimWrite }), 'clean'),
      /slot unauthControl sent requests as anonymous and victim/,
    )
    settledRefusal(
      'csrf_bypass',
      csrfHops([profile('victim', 'unauthControl')]),
      'slot unauthControl',
      /anonymous and victim/,
    )
  })
})

// ---------------------------------------------------------------- 3b. settlement pins (jwt, step-up, session lifecycle)

/**
 * Settle a hand-recorded round. Each pin's refusal is named while shaping, before any host custody or kernel read,
 * so the host core is never consulted (an empty object proves it: any custody read would throw or bind nothing).
 */
function settleExchanges(
  oracle: string,
  exchanges: readonly RecordedProveExchange[],
  args: Record<string, unknown> = {},
  core: ProveHostCore = {} as ProveHostCore,
) {
  const state = {
    round: 1,
    exchanges: [...exchanges],
    canaries: [],
    bindings: newProveRoundBindings(args),
    seq: 100,
  } as unknown as RoundState
  return settleProtocolState(core, state, { oracle, script: '' })
}
const settle = (oracle: string, hops: readonly Hop[]) => settleExchanges(oracle, exchangesOf(hops))

const settledRefusal = (oracle: string, hops: readonly Hop[], role: string, kind: RegExp) => {
  const out = settle(oracle, hops)
  assert.equal(out.confirmed, false, `must never confirm: ${brief(out)}`)
  assert.match(String(out.reasonCode), /missing_protocol_state_custody/, brief(out))
  assert.ok(String(out.hint).includes(role), `hint names ${role}: ${brief(out)}`)
  assert.match(String(out.hint), kind, brief(out))
  return out
}

const me = (jar: string, role: string, status = 200): Hop => ({
  method: 'GET',
  path: '/me',
  jar,
  role,
  status,
})

describe('ASJ-C3 protocol_state settlement pins: ambiguous role bindings never confirm', () => {
  it('pin jwt_probe_two_jars: a probe bound as anonymous AND as a user never picks a jar', () => {
    const hops = [
      me('alice', 'baseline'),
      me('anonymous', 'control', 401),
      me('anonymous', 'unauthControl', 401),
      me('anonymous', 'probe', 401),
      me('alice', 'probe'),
    ]
    settledRefusal('jwt_oauth_bypass', hops, 'slot probe', /anonymous and alice/)
  })

  it('pin step_up_probe_preparation: a preparation read bound before the probe write never cites either', () => {
    const pay = (jar: string, role: string, method = 'POST'): Hop => ({
      method,
      path: '/payouts',
      jar,
      role,
    })
    const hops = [
      pay('alice', 'wrongFactor'),
      pay('anonymous', 'unauthControl'),
      pay('alice', 'beforeRead', 'GET'),
      pay('alice', 'probe', 'GET'),
      pay('alice', 'probe'),
      pay('alice', 'afterRead', 'GET'),
    ]
    settledRefusal('step_up_bypass', hops, 'slot probe', /preparation request before its receipt/)
  })

  it('pin fsi_victim_after_two_reads: a denied then served victim replay never cites the denial', () => {
    const hops = [
      me('carol', 'controlAliveBefore'),
      me('alice', 'victimAliveBefore'),
      { method: 'POST', path: '/logout', jar: 'bob', role: 'probe' },
      me('alice', 'victimAfter', 401),
      me('alice', 'victimAfter', 200),
      me('carol', 'controlAfter'),
    ]
    settledRefusal('forced_session_invalidation', hops, 'slot victimAfter', /0 state-changing/)
  })

  it('pin cr_probe_two_reads: a credential probe bound twice never cites the served one', () => {
    const hops = [
      me('alice', 'actorBaselineDenied', 403),
      me('anonymous', 'anonControl', 401),
      { method: 'POST', path: '/clients', jar: 'alice', role: 'leakWrite' },
      { method: 'POST', path: '/token', jar: 'anonymous', role: 'wrongSecretControl', status: 401 },
      { method: 'POST', path: '/token', jar: 'anonymous', role: 'redeem' },
      { method: 'POST', path: '/token', jar: 'anonymous', role: 'ownRedeem' },
      me('anonymous', 'ownProbe', 401),
      me('anonymous', 'probe', 401),
      me('anonymous', 'probe', 200),
    ]
    settledRefusal('credential_redemption', hops, 'slot probe', /0 state-changing/)
  })
})

// ---------------------------------------------------------------- 3c. step-up roles outside the contract chronology

const pay = (jar: string, role: string | undefined, method = 'POST', status = 200): Hop => ({
  method,
  path: '/payouts',
  jar,
  role,
  status,
})
/** The five in-session step-up contract arms of one round (wrong factor, anon control, before, probe, after). */
const stepUpArms = (): Hop[] => [
  pay('alice', 'wrongFactor', 'POST', 403),
  pay('anonymous', 'unauthControl', 'POST', 401),
  pay('alice', 'beforeRead', 'GET'),
  pay('alice', 'probe'),
  pay('alice', 'afterRead', 'GET'),
]

describe('ASJ-C3 step_up_bypass: every cited role is its causal receipt (no `.find` bypass)', () => {
  it('pin step_up_enrollment_two_reads: two enrollmentWitness reads never cite the first', () => {
    const hops = [
      me('alice', 'enrollmentWitness'),
      me('alice', 'enrollmentWitness'),
      ...stepUpArms(),
    ]
    settledRefusal('step_up_bypass', hops, 'slot enrollmentWitness', /0 state-changing/)
  })

  it('pin step_up_guard_two_jars: a guardedFactorless bound as two jars never picks one', () => {
    const hops = [
      ...stepUpArms().filter(h => h.role !== 'wrongFactor'),
      me('alice', 'guardedFactorless'),
      me('bob', 'guardedFactorless'),
    ]
    settledRefusal('step_up_bypass', hops, 'slot guardedFactorless', /alice and bob/)
  })

  it('pin step_up_guard_preparation: a guardedFactorless preparation read before its write never cites either', () => {
    const hops = [
      ...stepUpArms().filter(h => h.role !== 'wrongFactor'),
      me('alice', 'guardedFactorless'),
      { method: 'POST', path: '/me', jar: 'alice', role: 'guardedFactorless' },
    ]
    settledRefusal(
      'step_up_bypass',
      hops,
      'slot guardedFactorless',
      /preparation request before its receipt/,
    )
  })

  it('pin step_up_unsealed_transcript: a round hop with no sealed fact-log row fails closed, never dropped', () => {
    const exchanges = exchangesOf([...stepUpArms(), { method: 'GET', path: '/me', jar: 'alice' }])
    const unsealed = exchanges.at(-1)!.exchangeId
    const core = testProveHostCore({
      evidence: sealedRoundEvidence(exchanges, new Set([unsealed])),
    })
    const out = settleExchanges('step_up_bypass', exchanges, { effect: 'resource_deletion' }, core)
    assert.equal(out.confirmed, false, `must never confirm: ${brief(out)}`)
    assert.match(String(out.reasonCode), /missing_protocol_state_custody/, brief(out))
    assert.ok(String(out.hint).includes(`round exchange ${unsealed}`), brief(out))
    assert.match(String(out.hint), /no sealed host fact-log row/, brief(out))
  })
})

// ---------------------------------------------------------------- 4. permutation invariance (fixed sealed host order)

/** Reorderings of one recorded round: the `seq` stamps stay, only the array position moves. */
function permutations<T>(xs: readonly T[]): T[][] {
  const reversed = [...xs].reverse()
  const rotated = xs.length > 1 ? [...xs.slice(1), xs[0]!] : [...xs]
  const interleaved = [...xs.filter((_, i) => i % 2 === 1), ...xs.filter((_, i) => i % 2 === 0)]
  return [reversed, rotated, interleaved]
}

describe('ASJ-C3 permutation invariance: array position is never attribution', () => {
  const get = (jar: string, role?: string): Hop => ({ method: 'GET', path: '/a', jar, role })
  const post = (jar: string, role?: string): Hop => ({ method: 'POST', path: '/a', jar, role })
  const edges: readonly (readonly [readonly Hop[], string])[] = [
    [[get('alice'), post('alice', 'probe')], 'probe'],
    [[get('alice', 'probe'), post('alice', 'probe')], 'probe'],
    [[get('anonymous', 'anonControl'), post('anonymous', 'unauthControl')], 'unauthControl'],
    [[post('anonymous', 'anonControl')], 'unauthControl'],
    [[post('alice', 'probe')], 'afterRead'],
    [[get('anonymous', 'unauthControl'), get('alice', 'unauthControl')], 'unauthControl'],
    [[post('alice', 'probe'), post('alice', 'probe')], 'probe'],
    [[post('alice', 'probe'), get('alice', 'probe')], 'probe'],
    [[get('alice', 'beforeRead'), get('alice', 'beforeRead')], 'beforeRead'],
  ]
  const verdictOf = (exchanges: readonly RecordedProveExchange[], role: string): string => {
    const r = causalRoleReceipts(exchanges, stepUp, [role])
    return r.kind === 'resolved'
      ? `resolved:${r.receiptOf(role)?.exchangeId ?? '-'}`
      : `refused:${r.role}:${JSON.stringify(r.refusal)}`
  }

  it('each of the 9 receipt edges resolves (or refuses) identically over every reordering', () => {
    for (const [hops, role] of edges) {
      const sealed = exchangesOf(hops)
      const expected = verdictOf(sealed, role)
      for (const reordered of permutations(sealed)) {
        assert.equal(verdictOf(reordered, role), expected, `${role}: ${JSON.stringify(hops)}`)
      }
    }
  })

  // The verdict and the named fix; the trailing `Cited arms:` DX listing is a diagnostic in transcript order.
  const settledOf = (out: ReturnType<typeof settle>) =>
    JSON.stringify({
      c: out.confirmed,
      rc: out.reasonCode,
      fix: String(out.hint ?? '').split(' Cited arms:')[0],
    })
  const settlementPins: readonly (readonly [string, readonly Hop[]])[] = [
    [
      'jwt_oauth_bypass',
      [
        me('alice', 'baseline'),
        me('anonymous', 'control', 401),
        me('anonymous', 'unauthControl', 401),
        me('anonymous', 'probe', 401),
        me('alice', 'probe'),
      ],
    ],
    [
      'step_up_bypass',
      [
        pay('alice', 'wrongFactor'),
        pay('anonymous', 'unauthControl'),
        pay('alice', 'beforeRead', 'GET'),
        pay('alice', 'probe', 'GET'),
        pay('alice', 'probe'),
        pay('alice', 'afterRead', 'GET'),
      ],
    ],
    [
      'forced_session_invalidation',
      [
        me('carol', 'controlAliveBefore'),
        me('alice', 'victimAliveBefore'),
        { method: 'POST', path: '/logout', jar: 'bob', role: 'probe' },
        me('alice', 'victimAfter', 401),
        me('alice', 'victimAfter', 200),
        me('carol', 'controlAfter'),
      ],
    ],
    [
      'credential_redemption',
      [
        me('alice', 'actorBaselineDenied', 403),
        me('anonymous', 'anonControl', 401),
        { method: 'POST', path: '/clients', jar: 'alice', role: 'leakWrite' },
        {
          method: 'POST',
          path: '/token',
          jar: 'anonymous',
          role: 'wrongSecretControl',
          status: 401,
        },
        { method: 'POST', path: '/token', jar: 'anonymous', role: 'redeem' },
        { method: 'POST', path: '/token', jar: 'anonymous', role: 'ownRedeem' },
        me('anonymous', 'ownProbe', 401),
        me('anonymous', 'probe', 401),
        me('anonymous', 'probe', 200),
      ],
    ],
    [
      'step_up_bypass',
      [me('alice', 'enrollmentWitness'), me('alice', 'enrollmentWitness'), ...stepUpArms()],
    ],
    [
      'step_up_bypass',
      [
        ...stepUpArms().filter(h => h.role !== 'wrongFactor'),
        me('alice', 'guardedFactorless'),
        me('bob', 'guardedFactorless'),
      ],
    ],
    [
      'step_up_bypass',
      [
        ...stepUpArms().filter(h => h.role !== 'wrongFactor'),
        me('alice', 'guardedFactorless'),
        { method: 'POST', path: '/me', jar: 'alice', role: 'guardedFactorless' },
      ],
    ],
  ]

  it('each settlement pin refuses identically over every reordering (never confirms)', () => {
    for (const [oracle, hops] of settlementPins) {
      const sealed = exchangesOf(hops)
      const expected = settledOf(settleExchanges(oracle, sealed))
      assert.match(expected, /missing_protocol_state_custody/, `${oracle}: ${expected}`)
      for (const reordered of permutations(sealed)) {
        assert.equal(settledOf(settleExchanges(oracle, reordered)), expected, oracle)
      }
    }
  })
})

describe('ASJ-C3 permutation invariance: the unsealed step-up transcript pin', () => {
  it('names the same unsealed round exchange over every reordering (never drops it)', () => {
    const exchanges = exchangesOf([...stepUpArms(), { method: 'GET', path: '/me', jar: 'alice' }])
    const unsealed = exchanges.at(-1)!.exchangeId
    const core = testProveHostCore({
      evidence: sealedRoundEvidence(exchanges, new Set([unsealed])),
    })
    const verdictOf = (xs: readonly RecordedProveExchange[]) => {
      const out = settleExchanges('step_up_bypass', xs, { effect: 'resource_deletion' }, core)
      // The trailing `Cited arms:` DX listing is a diagnostic in transcript order, never the verdict.
      const fix = String(out.hint ?? '').split(' Cited arms:')[0]
      return JSON.stringify({ c: out.confirmed, rc: out.reasonCode, fix })
    }
    const expected = verdictOf(exchanges)
    assert.ok(expected.includes(`round exchange ${unsealed}`), expected)
    for (const reordered of permutations(exchanges)) assert.equal(verdictOf(reordered), expected)
  })
})
