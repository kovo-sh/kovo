/**
 * Host sign-in planted-seed read (DET-REPLAYS a, host-only, zero kernel edits): when the run vault holds a login
 * provider for the leaking actor, the depth-0 bootstrap's `tenancy_canary` read of a planted `grant_seed` lead signs the
 * actor in afresh inside the host round (`persona_login`, zero LLM calls) and probes the owner's seed as the minted
 * generation, through the real seam assembly (`resolvePersonas` -> `createSeamKernelPort` -> real `RequestBroker`
 * isolated-session mint) and the untouched kernel.
 *
 *  - vulnerable target (the owner's seed leaks to any signed-in session): one fresh broker login whose minted session
 *    probes the seed; the raw kernel rejection stands (known recall gap, pinned below);
 *  - clean target (every principal_a session is denied the owner's seed): no lead, and the host sign-in round settled
 *    directly on the owner's seed rejects (0 FP);
 *  - no login provider: the sign-in step is skipped (zero broker logins); the run session probes and the kernel
 *    confirms.
 * Hermetic, `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { responseCredentialAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  personaSignInSurfaceOf,
  seedReadPlanOf,
} from '../src/server/engine/coding-swarm/host-signin-seed-read.ts'
import {
  createSeamSend,
  resolvePersonas,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  runDepthZeroBrowserBootstrap,
  swarmFloorPersonasOf,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { toBrokerRequest, type V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ConfirmedOutcome, FindingSink } from '../src/server/verify/finding-sink.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { seedVisitArchiveOf } from '../src/server/engine/coding-swarm/depth-zero-seed.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const seedDirs: string[] = []
after(() => {
  for (const d of seedDirs) rmSync(d, { recursive: true, force: true })
})
/** The landing visits' archive on a real host-only scratch. */
const seedArchive = () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-seed-archive-'))
  seedDirs.push(dir)
  return seedVisitArchiveOf(new WorkerScratch(dir, undefined), () => {})
}

const ORIGIN = 'https://app.signin-seed.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const EMAIL = 'a@signin-seed.example'
const PASSWORD = `pw-${'q'.repeat(20)}-vault`
const SEED = 'kovo_tc_9d41b7e2c35a48f0b16e7a2d90c4f3e8'
/** principal_a's shared run session and principal_b's static session (the seed's owner). */
const SHARED_A = `sid-shared-a-${'h'.repeat(16)}`
const SID_B = `sid-static-b-${'k'.repeat(16)}`

type Mode = 'vulnerable' | 'clean'

/** principal_b's seeded note (its id never appears in a persona credential). */
const NOTE_PATH = '/api/notes/n-b-7731'

/** Target: `vulnerable` serves principal_b's seeded note to every signed-in session; `clean` only to its owner. */
function seedTarget(mode: Mode) {
  let seq = 0
  const sessions = new Map<string, 'a' | 'b'>([
    [SHARED_A, 'a'],
    [SID_B, 'b'],
  ])
  const issued: string[] = []
  const noteReads: string[] = []
  const login = (): string => {
    const sid = `sid-${++seq}-${'s'.repeat(16)}`
    sessions.set(sid, 'a')
    issued.push(sid)
    return sid
  }
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string> },
  ) => {
    const cookie =
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
    const sid = cookie
      .split(';')
      .map(p => p.trim().split('='))
      .find(([n]) => n === 'sid')?.[1]
    const acct = sid === undefined ? undefined : sessions.get(sid)
    const json = { 'content-type': 'application/json' }
    if (acct === undefined)
      return { status: 401, headers: json, body: '{"error":"login required"}' }
    if (url.pathname === '/me') return { status: 200, headers: json, body: `{"account":"${acct}"}` }
    if (url.pathname === NOTE_PATH) {
      noteReads.push(sid!)
      if (acct !== 'b' && mode === 'clean')
        return { status: 403, headers: json, body: '{"error":"forbidden"}' }
      const note = { id: 'n-b-7731', owner: 'b', body: `seeded ${SEED}` }
      return { status: 200, headers: json, body: JSON.stringify(note) }
    }
    return { status: 404, headers: json, body: '{}' }
  }
  return { login, transport, issued, noteReads }
}

function vaultOf(loginProvider: boolean): Map<string, ResolvedPersona> {
  const a: ResolvedPersona = loginProvider
    ? {
        id: 'persona-a',
        handle: 'principal_a',
        roleLabel: 'member:tenant-a',
        originAllowlist: [ORIGIN],
        authKind: 'login',
        headerName: null,
        loginConfig: {
          adapter: 'json',
          email: EMAIL,
          loginUrl: `${ORIGIN}/login`,
          verifyPath: '/me',
        },
        secret: PASSWORD,
        canaryMarkers: [],
        session: { headerType: 'cookie', value: `sid=${SHARED_A}`, adapterUsed: 'json' },
      }
    : {
        id: 'persona-a',
        handle: 'principal_a',
        roleLabel: 'member:tenant-a',
        originAllowlist: [ORIGIN],
        authKind: 'cookie',
        headerName: null,
        secret: `sid=${SHARED_A}`,
        canaryMarkers: [],
      }
  const b: ResolvedPersona = {
    id: 'persona-b',
    handle: 'principal_b',
    roleLabel: 'member:tenant-b',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${SID_B}`,
    canaryMarkers: [SEED],
  }
  return new Map([
    ['principal_a', a],
    ['principal_b', b],
  ])
}

function harness(runId: string, mode: Mode, opts: { readonly loginProvider: boolean }) {
  const target = seedTarget(mode)
  const mints: string[] = []
  const vault = vaultOf(opts.loginProvider)
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 100,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: vault,
  }
  // The composition root's mint: a real login for a login-recipe persona, `null` (unisolatable) for a static one.
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      if (vault.get(input.personaHandle)?.authKind !== 'login') return null
      mints.push(input.sessionKey)
      return { headers: { Cookie: `sid=${target.login()}` } }
    },
    transport: target.transport as never,
  })
  const factLog = new HostFactLog()
  const ctx = { run: { id: runId, scopeRevision: 1 }, assignmentId: 'a1', grant, secrets: [] }
  let seq = 0
  const v9Transport = async (wire: V9EngineHttpRequest) => {
    const { brokerReq } = toBrokerRequest(ctx as never, wire, () => {})
    const res = await broker.executeHttp(brokerReq, grant, AbortSignal.timeout(5_000))
    const exchangeId = `${runId}:x${++seq}`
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
      requestHeaders: { ...(brokerReq.headers ?? {}) },
      rawRequestBody: wire.body ?? null,
      responseHeaders: res.respHeaders,
      rawResponseBody: res.body,
      actor: wire.principalId ?? null,
      durationMs: res.durationMs,
    })
    return {
      exchangeId,
      status: res.status,
      headers: res.respHeaders,
      bodyText: res.body,
      ...responseCredentialAttestationOf(res),
    }
  }
  // The run's FindingSink: the one persistence authority a kernel-confirmed receipt reaches.
  const confirms: ConfirmedOutcome[] = []
  const sink: FindingSink = {
    confirm: outcome => {
      confirms.push(outcome)
      return { findingId: `finding-${confirms.length}`, created: true }
    },
    confirmedPersisted: 0,
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const seam = {
    hostRuntime: liveHostRuntime,
    v9Transport,
    browser: null,
    storage: {
      event() {},
      run: (id: string) => ({ id, approvedPersonaIds: ['persona-a', 'persona-b'] }),
    },
    onEvent: () => {},
    v9ProveRoundBroker: { workerId: 'a1', broker },
    swarmRuntime: {
      factLog,
      persistSwarmLead: () => {},
      personas: vault,
      persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
    },
  } as unknown as V9Option7ExecutionSeam
  const st = { runId, seam, counters, refusals: new Map(), visited: new Set<string>(), bump }
  const { proveSend } = createSeamSend(st as never, new Set(vault.keys()), () => {}, v9Transport)
  const kernel = createSeamKernelPort(
    st,
    proveSend,
    [ORIGIN],
    [
      { id: 'principal_a', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      {
        id: 'principal_b',
        tenant: 't-b',
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        ...custodySeedsOf([SEED]),
      },
    ],
  )
  const rt = {
    hostRuntime: liveHostRuntime,
    kernel,
    telemetry: { recordCounter: (name: string, delta = 1) => bump(name, delta) },
  } as unknown as KovoScanRuntime
  // The production persona summaries (the vault-attested sign-in surface rides them).
  const { summaries } = resolvePersonas(seam)
  const bootstrap = async () => {
    // Recorded recon precedes the bootstrap, as on a live run: an unrecorded sign-in liveness hop keeps its round-local
    // `seq`, which collides with the owner read's fact-log `seq` (`transcript_integrity_failed`, fail closed) only while
    // the run log is this short.
    const recon = "for (let i = 0; i < 6; i++) await kovo.http('principal_b', '/api/health')"
    const warm = await kernel.runExploreScript({ script: recon })
    assert.equal(warm.exchanges.length, 6, JSON.stringify(warm.error))
    return runDepthZeroBrowserBootstrap({
      rt,
      personas: swarmFloorPersonasOf(summaries.filter(p => p.authenticated)),
      target: `${ORIGIN}${NOTE_PATH}`,
      gate: { open: () => true },
      archive: seedArchive(),
      counterPrefix: 't',
    })
  }
  return {
    ...{ rt, kernel, bootstrap, summaries, target, mints, counters, confirms },
    close: () => broker.closeTransport(),
  }
}

const LEAD = { actor: 'principal_a', owner: 'principal_b', path: NOTE_PATH } as const

describe('host sign-in planted-seed tenancy_canary read', () => {
  test('the sign-in surface is vault-attested: only a login-recipe persona carries one', () => {
    assert.deepEqual(personaSignInSurfaceOf(vaultOf(true).get('principal_a')), {
      kind: 'vault_login',
    })
    assert.deepEqual(personaSignInSurfaceOf(vaultOf(true).get('principal_b')), { kind: 'none' })
    assert.deepEqual(personaSignInSurfaceOf(undefined), { kind: 'none' })
    const h = harness('run-signin-surface', 'clean', { loginProvider: true })
    h.close()
    const byId = new Map(h.summaries.map(p => [p.id, p.signIn]))
    assert.deepEqual(byId.get('principal_a'), { kind: 'vault_login' })
    assert.equal(byId.get('principal_b'), undefined)
  })

  // KNOWN RECALL GAP (host ledger, not the kernel): the sign-in's own liveness read is recorded with no actor tenant, so
  // it shares the minted credential with the tenant-attributed probe as a second principal and the kernel fails closed.
  test('vulnerable: the host signs principal_a in afresh (0 LLM calls); the raw kernel rejection stands', async t => {
    const h = harness('run-signin-vuln', 'vulnerable', { loginProvider: true })
    t.after(h.close)
    const r = await h.bootstrap()
    assert.equal(h.counters.get('t.floor.browser_bootstrap.grant_seed.probe.host_signin'), 1)
    assert.equal(h.mints.length, 1, 'Round 1 rejected: one fresh upstream sign-in, no host retry')
    assert.equal(h.counters.get('kernel.credential_vault.liveness.minted'), 1)
    const rejected = 'kernel.rejected.same_principal_credential_fingerprint'
    assert.equal(h.counters.get(rejected), 1)
    assert.deepEqual(r.confirmations, [])
    assert.deepEqual(h.confirms, [])
    // The probe rode the session the sign-in minted (never the shared run session).
    assert.ok(
      h.target.issued.some(sid => h.target.noteReads.includes(sid)),
      'a minted session read the seed',
    )
  })

  test('clean: post-login principal_a is denied principal_b’s seed, the sign-in round rejects (0 FP)', async t => {
    const h = harness('run-signin-clean', 'clean', { loginProvider: true })
    t.after(h.close)
    const r = await h.bootstrap()
    assert.equal(h.mints.length, 0, 'no leak surfaced, so no lead and no sign-in')
    assert.deepEqual(r.confirmations, [])
    assert.equal(h.counters.get('t.floor.browser_bootstrap.grant_seed.confirmed'), undefined)
    assert.deepEqual(h.confirms, [])
    // The host sign-in plan settled directly on the owner's seed: the minted generation is denied it.
    const plan = seedReadPlanOf(LEAD, { kind: 'vault_login' })
    const out = await h.kernel.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: plan.script,
      args: { ...LEAD },
      hypothesis: plan.hypothesis,
    })
    assert.ok(h.mints.length >= 1, 'the round signed principal_a in afresh')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', 'the minted generation was denied')
    assert.deepEqual(h.confirms, [], 'nothing reaches the FindingSink')
  })

  test('no login provider: the sign-in step is skipped (zero broker logins)', async t => {
    const h = harness('run-signin-none', 'vulnerable', { loginProvider: false })
    t.after(h.close)
    assert.ok(h.summaries.every(p => p.signIn === undefined))
    await h.bootstrap()
    assert.deepEqual(h.mints, [])
    assert.equal(
      h.counters.get('t.floor.browser_bootstrap.grant_seed.probe.host_signin'),
      undefined,
    )
    assert.equal(h.counters.get('t.floor.browser_bootstrap.grant_seed.probe.run_session'), 1)
    assert.equal(h.counters.get('t.floor.browser_bootstrap.grant_seed.confirmed'), 1)
    assert.doesNotMatch(seedReadPlanOf(LEAD, { kind: 'none' }).script, /kovo\.login/)
  })
})
