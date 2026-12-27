/**
 * `temporal_revocation` post-revocation hops never ride transparent broker re-auth: once a round records its
 * `revocationEvent`, the prove host sends every later hop with `disableAutoReauth`, so an enforced logout reaches the
 * kernel as the target's real 401 instead of a silently re-minted session's 200 (`revocation_effect_unwitnessed`).
 * Real `RequestBroker` whose reauth / isolated re-mint handlers log the persona back in (`POST /login`), a stateful
 * in-process target behind the broker transport, a real `CodingProveHost` and the untouched kernel, over both prove
 * sends: the coding-swarm seam (`createSeamSend` -> `toBrokerRequest`, facts recorded like `recordV9Exchange`) and the
 * Gate-6 retest broker send. Clean twin (logout revokes everywhere) rejects (causal `probe_not_served`);
 * vulnerable twin (the read surface still honours the revoked token) confirms.
 */
import assert from 'node:assert/strict'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { describe, test } from 'node:test'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'

const ORIGIN = 'https://app.temporal-revocation.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const PERSONA = 'alice'
const PRIVATE_BODY =
  '{"email":"alice.private@fixture-a.test","displayName":"Alice Fixture Private"}'
const SCRIPT = `
await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/api/me'))
await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'))
`

interface WireHop {
  readonly method: string
  readonly path: string
  readonly token: string
  readonly status: number
}

/**
 * Stateful session target. `login()` (the persona's re-auth, `POST /login`) mints a fresh valid token, `POST /logout`
 * revokes the presented one. `/api/settings` always enforces revocation; `/api/me` does too unless
 * `revokedStillAccepted` (the vulnerable twin: the read surface accepts any token it ever issued).
 */
function sessionTarget(revokedStillAccepted: boolean) {
  let minted = 0
  const issued = new Set<string>()
  const live = new Set<string>()
  const wire: WireHop[] = []
  const login = (): string => {
    const token = `sess_tok_${++minted}_${'a'.repeat(16)}`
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
type Evidence = CodingProveHostOptions['evidence']

/** The coding-swarm prove send: `createSeamSend` over a v9 transport that records facts like `recordV9Exchange`. */
function seamProveSend(
  runId: string,
  broker: RequestBroker,
  grant: Grant,
): { send: Send; evidence: Evidence } {
  const factLog = new HostFactLog()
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
    // Live egress forwards the broker's persona-credential attestation (the temporal settlement binds to it).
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

/** The Gate-6 retest prove send (`gate6ProveRetestDeps`) over the same broker. */
function gate6ProveSend(runId: string, broker: RequestBroker, grant: Grant) {
  const deps = gate6ProveRetestDeps({
    runId,
    broker,
    grant,
    artifact: { targetOrigin: ORIGIN } as never,
    sanitizedRepoDir: null,
  })
  return { send: deps.send, evidence: deps.evidence }
}

async function runTwin(revokedStillAccepted: boolean, path: 'seam' | 'gate6') {
  const target = sessionTarget(revokedStillAccepted)
  let token = target.login()
  // Re-logins answering a credentialed post-logout 401 (each round's first isolated-session mint answers none).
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
    // The operator approved this round's revocation (logout) write.
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([[PERSONA, persona]]),
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    // Both re-login paths log the persona back in, exactly what masks an enforced revocation.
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
  const runId = `tr-no-reauth-${path}-${revokedStillAccepted ? 'vuln' : 'clean'}`
  const { send, evidence } = (path === 'seam' ? seamProveSend : gate6ProveSend)(
    runId,
    broker,
    grant,
  )
  const counters: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(evidence),
    runId,
    targetOrigin: ORIGIN,
    personas: [
      { id: PERSONA, tenant: 'tenant-a', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send,
    onCounter: name => counters.push(name),
  })
  try {
    const outcome = await host.runProofScript({
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      script: SCRIPT,
      args: { revocationKind: 'logout' },
    })
    return { outcome, reauthAfterRevocation, wire: target.wire, counters }
  } finally {
    broker.closeTransport()
  }
}

/** Every credentialed hop after each round's logout, up to the next logout. */
function postRevocationHops(wire: readonly WireHop[]): WireHop[] {
  const logouts = wire.flatMap((w, i) => (w.path === '/logout' ? [i] : []))
  return logouts.flatMap((at, i) => wire.slice(at + 1, logouts[i + 1]).filter(w => w.token !== ''))
}

describe('temporal_revocation post-revocation hops bypass broker auto re-auth', () => {
  for (const path of ['seam', 'gate6'] as const) {
    test(`${path}: clean twin's post-revocation hops see the real 401 with zero re-login`, async () => {
      const { outcome, reauthAfterRevocation, wire, counters } = await runTwin(false, path)
      assert.deepEqual(reauthAfterRevocation, [], 'no re-login after the revocation event')
      const after = postRevocationHops(wire)
      assert.ok(after.length >= 2, 'effectAfter + postRevokeReplay reached the wire')
      for (const hop of after) assert.equal(hop.status, 401, `${hop.method} ${hop.path}`)
      assert.ok(counters.includes('coding_prove.temporal_revocation.auto_reauth_disabled'))
      assert.doesNotMatch(outcome.reasonCode ?? '', /revocation_effect_unwitnessed/)
      assert.equal(outcome.confirmed, false)
    })
  }

  test('seam: clean twin settles as an enforced revocation (0 FP)', async () => {
    const { outcome } = await runTwin(false, 'seam')
    assert.equal(outcome.confirmed, false)
    assert.match(outcome.hint ?? '', /primitive:probe_not_served\)/)
  })

  test('seam: vulnerable twin (revoked token still reads the private surface) confirms', async () => {
    const { outcome, reauthAfterRevocation } = await runTwin(true, 'seam')
    assert.deepEqual(
      reauthAfterRevocation,
      [],
      'no re-login masked the witnessed revocation effect',
    )
    assert.equal(outcome.confirmed, true, `${outcome.reasonCode}: ${outcome.hint}`)
    assert.equal(outcome.oracle, 'temporal_revocation')
  })

  test('pre-revocation hops keep normal broker re-auth (an expired pre-round session still refreshes)', async () => {
    const target = sessionTarget(false)
    let reauths = 0
    let token = 'sess_tok_expired_aaaaaaaaaaaaaaaa'
    const persona = {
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
    } as ResolvedPersona
    const grant: Grant = {
      origin: ORIGIN,
      tier: 3,
      allowLocalLab: false,
      maxRpsPerOrigin: 100,
      canRead: o => o === ORIGIN,
      audit: () => {},
      personas: new Map([[PERSONA, persona]]),
    }
    const broker = new SealedRunBroker({
      resolve: async () => [PUBLIC_ADDR],
      reauth: async () => {
        reauths += 1
        token = target.login()
        return { kind: 'refreshed' } as const
      },
      transport: target.transport as never,
    })
    try {
      const { send } = seamProveSend('tr-pre-revocation', broker, grant)
      const res = await send(
        PERSONA,
        {
          method: 'GET',
          url: `${ORIGIN}/api/me`,
          hopCustody: 'isolated_prove',
          round: { kind: 'no_round', reason: 'test' },
        },
        AbortSignal.timeout(5_000),
      )
      assert.equal(res.status, 200, 'the stale session re-authenticated and the hop retried')
      assert.equal(reauths, 1)
    } finally {
      broker.closeTransport()
    }
  })
})
