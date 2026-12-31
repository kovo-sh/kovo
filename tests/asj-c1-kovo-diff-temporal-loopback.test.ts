/**
 * Rung-1 (<5s, `$0`) real-host loopback guards for ASJ sign-off Stream 1 on `temporal_revocation` `same_surface_reuse`:
 * a real `RequestBroker` whose reauth handler logs the persona back in, a stateful in-process session target, the
 * coding-swarm seam prove send (facts recorded like `recordV9Exchange`), a real `CodingProveHost` and the untouched
 * kernel.
 *
 *   1. `kovo.probe(fn, { observe })` is accepted natively: its `probe` is the revocation, its `observe` reads anchor the
 *      replayed surface; the host sends the Hook 2 anonymous control and, when `observe` reads `[reuse, effect]`, the
 *      ordered verbatim replay. Vulnerable twin confirms, clean twin rejects (0 FP).
 *   2. P0 auto-reauth cutoff: a `kovo.probe` round and a tag-free round (zero `role:` tags) both stop broker re-auth
 *      after the revocation write, so an enforced logout reaches the kernel as the real 401.
 *   3. P0 receipt attribution: the decisive probe exchange of a confirmed tag-free / `kovo.probe` round is the
 *      revocation write, never the round's last exchange.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.asj-c1-temporal.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const PERSONA = 'alice'
const PRIVATE_BODY =
  '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'

/** `observe` reads the replayed surface, then the revocation-effect surface (`[reuse, effect]`), returning the first. */
const DIFF_SCRIPT = `
await kovo.probe(() => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }), { observe: async () => {
    const me = await kovo.user('alice').fetch('/api/me')
    await kovo.user('alice').fetch('/api/settings')
    return me
  },
    params: { revocationKind: 'logout' } })
`

/** The probe itself replays the session after its logout and returns nothing (or parsed JSON): the logout is the receipt. */
const TRAILING_REPLAY_SCRIPTS = {
  'no return': "await kovo.user('alice').fetch('/api/me')",
  'a parsed-JSON return': "return (await kovo.user('alice').fetch('/api/me')).json()",
} as const
const trailingReplayScript = (replay: string): string => {
  const probe = "() => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} })"
  assert.ok(DIFF_SCRIPT.includes(probe))
  return DIFF_SCRIPT.replace(
    probe,
    () =>
      `async () => { await kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }); ${replay} }`,
  )
}

/** Zero role tags, zero kovo.probe (the revocation kind rides `--args`): the six core arms come from wire order alone. */
const TAGLESS_SCRIPT = `
await kovo.user('alice').fetch('/api/me')
await kovo.user('alice').fetch('/api/settings')
await kovo.user('alice').fetch('/logout', { method: 'POST', json: {} })
await kovo.user('alice').fetch('/api/settings')
await kovo.users.anon.fetch('/api/me')
await kovo.user('alice').fetch('/api/me')
`

interface WireHop {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly status: number
}

/** Session target: `login()` mints a live token, `POST /logout` revokes it; `/api/me` honours any issued token when
 *  `revokedStillAccepted` (the vulnerable twin), `/api/settings` always enforces the revocation. */
function sessionTarget(revokedStillAccepted: boolean) {
  let minted = 0
  const issued = new Set<string>()
  const live = new Set<string>()
  const wire: WireHop[] = []
  const login = (): string => {
    const token = `sess_tok_${++minted}_${'b'.repeat(16)}`
    issued.add(token)
    live.add(token)
    return token
  }
  const respond = (method: string, path: string, token: string) => {
    if (method === 'POST' && path === '/logout') {
      live.delete(token)
      return { status: 204, body: '' }
    }
    const accepted = path === '/api/me' && revokedStillAccepted ? issued : live
    if (!accepted.has(token)) return { status: 401, body: '{"error":"unauthorized"}' }
    return { status: 200, body: path === '/api/me' ? PRIVATE_BODY : '{"theme":"dark"}' }
  }
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string> },
  ) => {
    const method = (options?.method ?? 'GET').toUpperCase()
    const auth = Object.entries(options?.headers ?? {}).find(
      ([k]) => k.toLowerCase() === 'authorization',
    )?.[1]
    const token = auth?.replace(/^Bearer\s+/i, '') ?? ''
    const res = respond(method, url.pathname, token)
    wire.push({ method, path: url.pathname, token, status: res.status })
    return { status: res.status, headers: { 'content-type': 'application/json' }, body: res.body }
  }
  return { login, transport, wire }
}

type Send = CodingProveHostOptions['send']

/** The coding-swarm prove send over `broker`, recording every fact into `factLog`. */
function seamProveSend(runId: string, broker: RequestBroker, grant: Grant, factLog: HostFactLog) {
  const ctx = { run: { id: runId, scopeRevision: 1 }, assignmentId: 'a1', grant, secrets: [] }
  let seq = 0
  const v9Transport = async (wire: V9EngineHttpRequest) => {
    const { brokerReq } = toBrokerRequest(ctx as never, wire, () => {})
    const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(5_000))
    const exchangeId = `${runId}:x${++seq}`
    const principal = wire.principalId ?? null
    const persona = principal === null ? undefined : grant.personas?.get(principal)
    const usePersona = persona !== undefined
    assert.ok(res.wireAuth, `broker projected no wireAuthCustody for ${exchangeId}`)
    const custody = wire.hostCustody?.({
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      requestBody: wire.body ?? null,
    })
    factLog.recordExchange({
      ...custody,
      exchangeId,
      origin: res.origin,
      method: res.method,
      pathAndQuery: brokerReq.pathAndQuery,
      status: res.status,
      // Live `captureV9ExchangeCustody`: the broker-observed (scrubbed) outbound plane, caller headers overlaid.
      requestHeaders: Object.fromEntries(
        [...Object.entries(res.reqHeaders), ...Object.entries(brokerReq.headers ?? {})].map(
          ([k, v]) => [k.toLowerCase(), v],
        ),
      ),
      rawRequestBody: wire.body ?? null,
      responseHeaders: res.respHeaders,
      rawResponseBody: res.body,
      // Live `recordV9Exchange` custody: the broker-projected sealed `wireAuthCustody` (run-scoped HMAC atoms, persona
      // bound only on a persona hop) and the actor witness ride every recorded fact.
      ...factActorWitnessOf(usePersona ? principal : null, persona, usePersona, res),
      durationMs: res.durationMs,
    })
    const attested = responseCredentialAttestationOf(res)
    return {
      exchangeId,
      status: res.status,
      headers: res.respHeaders,
      bodyText: res.body,
      ...attested,
    }
  }
  const st = {
    runId,
    seam: { hostRuntime: liveHostRuntime, v9Transport },
    counters: new Map<string, number>(),
    refusals: new Map<string, number>(),
    visited: new Set<string>(),
    bump: () => {},
  }
  const { proveSend } = createSeamSend(st as never, new Set([PERSONA]), () => {}, v9Transport)
  return bindRecordedEvidence(factLog, proveSend as Send)
}

async function runTwin(revokedStillAccepted: boolean, script: string, label: string) {
  const target = sessionTarget(revokedStillAccepted)
  let token = target.login()
  const reauthAfterRevocation: string[] = []
  const relogin = (kind: string): string => {
    const last = target.wire.at(-1)
    const revoked = target.wire.some(w => w.path === '/logout')
    if (revoked && last?.status === 401 && last.token !== '') reauthAfterRevocation.push(kind)
    return target.login()
  }
  const persona: ResolvedPersona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member:tenant-a',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    get secret() {
      return token
    },
    canaryMarkers: [],
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[PERSONA, persona]]),
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    reauth: async () => {
      token = relogin('reauth')
      return { kind: 'refreshed' } as const
    },
    mintIsolatedSession: async () =>
      mintedLogin({
        headers: { Authorization: `Bearer ${relogin('mint')}` },
      }),
    transport: target.transport as never,
  })
  const runId = `asj-c1-${label}-${revokedStillAccepted ? 'vuln' : 'clean'}`
  const factLog = new HostFactLog()
  const { send, evidence } = seamProveSend(runId, broker, grant, factLog)
  const counters: string[] = []
  let decisiveProbe: string | null = null
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    runId,
    targetOrigin: ORIGIN,
    personas: [
      { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send,
    onCounter: name => counters.push(name),
    onOutcome: (_outcome, probeExchangeId) => {
      decisiveProbe = probeExchangeId
    },
  })
  try {
    const outcome = await host.runProofScript({
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      args: { revocationKind: 'logout' },
      script,
    })
    const probeFact = decisiveProbe === null ? undefined : factLog.getExchange(decisiveProbe)
    const brief = `${outcome.reasonCode}: ${outcome.hint ?? ''}`.slice(0, 1500)
    return { outcome, brief, reauthAfterRevocation, wire: target.wire, counters, probeFact }
  } finally {
    broker.closeTransport()
  }
}

/** Every credentialed hop after each round's logout, up to the next logout. */
function postRevocationHops(wire: readonly WireHop[]): WireHop[] {
  const logouts = wire.flatMap((w, i) => (w.path === '/logout' ? [i] : []))
  return logouts.flatMap((at, i) => wire.slice(at + 1, logouts[i + 1]).filter(w => w.token !== ''))
}

describe('ASJ-C1 kovo.probe temporal_revocation on a real broker loopback host', () => {
  test('vulnerable twin: kovo.probe = revocation, host anon control + ordered replay -> confirms', async () => {
    const r = await runTwin(true, DIFF_SCRIPT, 'diff')
    assert.equal(r.outcome.confirmed, true, r.brief)
    assert.equal(r.outcome.oracle, 'temporal_revocation')
    assert.deepEqual(r.reauthAfterRevocation, [], 'no re-login masked the revocation')
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.diff.host_anon_control'))
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.diff.ordered_replay'))
    assert.equal(r.probeFact?.method, 'POST', 'the decisive probe is the kovo.probe')
    assert.equal(r.probeFact?.pathAndQuery, '/logout')
    assert.equal(
      r.probeFact?.wireAuthCustody?.hostPersonaBinding.kind,
      'persona',
      'sealed broker custody',
    )
  })

  test('temporal_diff_clean_twin: the enforced logout is the real 401 -> rejected (0 FP)', async () => {
    const r = await runTwin(false, DIFF_SCRIPT, 'diff')
    assert.equal(r.outcome.confirmed, false, r.brief)
    // The causal kernel refuses a denied replay as an unserved probe.
    assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [])
    for (const hop of postRevocationHops(r.wire))
      assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
  })

  for (const [name, replay] of Object.entries(TRAILING_REPLAY_SCRIPTS)) {
    test(`vulnerable twin: a replay after the logout inside the probe (${name}) confirms on the logout`, async () => {
      const r = await runTwin(true, trailingReplayScript(replay), 'diff-trailing')
      assert.equal(r.outcome.confirmed, true, r.brief)
      assert.equal(
        r.probeFact?.method,
        'POST',
        'the decisive probe is the logout, never its replay',
      )
      assert.equal(r.probeFact?.pathAndQuery, '/logout')
      assert.deepEqual(r.reauthAfterRevocation, [])
    })

    test(`temporal_trailing_replay_clean_twin: the same probe (${name}) is rejected by the kernel (0 FP)`, async () => {
      const r = await runTwin(false, trailingReplayScript(replay), 'diff-trailing')
      assert.equal(r.outcome.confirmed, false, r.brief)
      assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
      assert.deepEqual(r.reauthAfterRevocation, [])
      for (const hop of postRevocationHops(r.wire))
        assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
    })
  }

  test('temporal_diff_reuse_only_observe: observe with no effect surface never confirms', async () => {
    // Without a read of another surface there is no witnessed revocation effect: a refusal, never a guess.
    const script = DIFF_SCRIPT.replace("    await kovo.user('alice').fetch('/api/settings')\n", '')
    const r = await runTwin(true, script, 'diff-noeffect')
    assert.equal(r.outcome.confirmed, false, r.brief)
    assert.match(r.brief, /effectBefore/)
  })
})

describe('ASJ-C1 P0: tag-free temporal_revocation auto-reauth cutoff and receipt attribution', () => {
  test('vulnerable twin: zero role tags, no re-login after the logout, decisive probe = logout', async () => {
    const r = await runTwin(true, TAGLESS_SCRIPT, 'tagless')
    assert.equal(r.outcome.confirmed, true, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [], 'no re-login masked the revocation')
    assert.ok(r.counters.includes('coding_prove.temporal_revocation.auto_reauth_disabled'))
    assert.equal(r.probeFact?.method, 'POST', 'never the round tail (the replay)')
    assert.equal(r.probeFact?.pathAndQuery, '/logout')
    assert.equal(
      r.probeFact?.wireAuthCustody?.hostPersonaBinding.kind,
      'persona',
      'sealed broker custody',
    )
  })

  test('temporal_tagless_reauth_clean_twin: post-logout hops see the real 401 -> rejected (0 FP)', async () => {
    const r = await runTwin(false, TAGLESS_SCRIPT, 'tagless')
    assert.equal(r.outcome.confirmed, false, r.brief)
    // The causal kernel refuses a denied replay as an unserved probe.
    assert.match(r.outcome.hint ?? '', /primitive:probe_not_served\)/, r.brief)
    assert.deepEqual(r.reauthAfterRevocation, [], 'zero re-login after the tag-free revocation')
    const after = postRevocationHops(r.wire)
    assert.ok(after.length >= 2, 'effectAfter + postRevokeReplay reached the wire')
    for (const hop of after) assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
  })
})
