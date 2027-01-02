/**
 * Retest transports re-settle a confirmed proof under the SAME round session semantics as the live seam
 * (`roundSessionBrokerHandle`): an ordinary prove round rides the persona's existing upstream session in a round-scoped
 * cookie/CSRF jar (zero target logins), and only a revocation round (`upstreamLoginSessionKey`) mints its own login.
 * The Verify-Fix replay retest (`retestPersistedProveArtifact`) and the Gate-6 retest (`gate6ProveRetestDeps`) once
 * hashed round keys with private digests that never yield a `jar-` handle, so every retest round minted a fresh
 * isolated login (target login rate limit -> `isolated_mint_failed`, or eviction of a single-session login).
 *
 * Real `RequestBroker` over an in-process transport + public-address resolver stub (< 5s, no network).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  roundSessionBrokerHandle,
  upstreamLoginSessionKey,
} from '../src/server/broker-session-isolation.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { SOURCE_REPO_DIR, mountSourceRepo } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

const ORIGIN = 'https://app.retest-round-jar.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const PERSONA = 'alice'
const SHARED_TOKEN = `sess_tok_shared_${'a'.repeat(16)}`

/** Stateful target: every token but the shared one is a fresh login; `POST /logout` revokes the caller's token. */
function harness() {
  let minted = 0
  const live = new Set<string>([SHARED_TOKEN])
  const wire: Array<{ path: string; token: string }> = []
  const mints: string[] = []
  const sessions: Array<string | undefined> = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { method?: string; headers?: Record<string, string> },
  ) => {
    const method = (options?.method ?? 'GET').toUpperCase()
    const auth = Object.entries(options?.headers ?? {}).find(
      ([k]) => k.toLowerCase() === 'authorization',
    )
    const token = (auth?.[1] ?? '').replace(/^Bearer\s+/i, '')
    wire.push({ path: url.pathname, token })
    if (method === 'POST' && url.pathname === '/logout') {
      live.delete(token)
      return { status: 204, headers: {}, body: '' }
    }
    return live.has(token)
      ? { status: 200, headers: { 'content-type': 'application/json' }, body: '{"ok":true}' }
      : {
          status: 401,
          headers: { 'content-type': 'application/json' },
          body: '{"error":"unauthorized"}',
        }
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    mintIsolatedSession: async input => {
      mints.push(input.sessionKey)
      const token = `sess_tok_${++minted}_${'b'.repeat(16)}`
      live.add(token)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
    transport: transport as never,
  })
  const realExecute = broker.executeHttp.bind(broker)
  broker.executeHttp = async (req: BrokerHttpRequest, ...rest) => {
    sessions.push(req.session)
    return realExecute(req, ...rest)
  }
  const persona: ResolvedPersona = {
    id: `persona-${PERSONA}`,
    handle: PERSONA,
    roleLabel: 'member',
    tenantRef: 'tenant-a',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    headerName: null,
    secret: SHARED_TOKEN,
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
  return { broker, grant, wire, mints, sessions, live, close: () => broker.closeTransport() }
}

function artifactOf(grant: Grant, proof: { oracle: string; mode: string; script: string }) {
  return buildPersistedProveArtifact({
    proof: { ...proof, hypothesis: 'retest round session parity' },
    targetOrigin: ORIGIN,
    personas: provePersonasOfGrant(grant),
    createdAt: Date.now(),
  } as Parameters<typeof buildPersistedProveArtifact>[0])
}

async function replayRetest(
  t: TestContext,
  h: ReturnType<typeof harness>,
  artifact: PersistedProveArtifact,
) {
  const [runId, findingId] = ['retest-round-jar', 'finding-round-jar']
  const { store: storage, projectId } = realRunStore(close => t.after(close), { runs: [runId] })
  mountSourceRepo(storage.directory, projectId)
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  return retestPersistedProveArtifact({
    spec: { kind: 'http_chain', origin: ORIGIN, steps: [] },
    broker: h.broker,
    grant: h.grant,
    signal: AbortSignal.timeout(4_000),
    storage,
    runId,
    assignmentId: 'a1',
    findingId,
    reposDir: projectReposDir(storage.directory, projectId),
  })
}

const PROBE_SCRIPT = `
await kovo.probe(() => kovo.user('alice').fetch('/api/items'))
await kovo.control('benignControl', () => kovo.user('alice').fetch('/api/profile'))
`

const REVOCATION_SCRIPT = `
await kovo.control('baselineAuthRead', () => kovo.user('alice').fetch('/api/me'))
await kovo.control('effectBefore', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/logout', { method: 'POST', json: {} }))
await kovo.control('effectAfter', () => kovo.user('alice').fetch('/api/settings'))
await kovo.control('anonControl', () => kovo.user('anonymous').fetch('/api/me'))
await kovo.control('postRevokeReplay', () => kovo.user('alice').fetch('/api/me'))
`

const JAR_HANDLE = /^jar-[0-9a-f]{28}$/

describe('retest transports share the live seam round session handle', () => {
  test('Verify-Fix replay retest: ordinary rounds ride round jars and never mint an upstream login', async t => {
    const h = harness()
    t.after(h.close)
    const artifact = artifactOf(h.grant, {
      oracle: 'file_boundary',
      mode: 'archive_entry_traversal',
      script: PROBE_SCRIPT,
    })
    const out = await replayRetest(t, h, artifact)
    assert.ok(out, 'artifact loaded')
    const roundSessions = h.sessions.filter((s): s is string => s !== undefined)
    assert.ok(roundSessions.length > 0, `retest sent round-scoped hops: ${JSON.stringify(h.wire)}`)
    for (const s of roundSessions)
      assert.match(s, JAR_HANDLE, 'round key maps to a jar-only handle')
    assert.deepEqual(h.mints, [], 'no per-round isolated login was minted')
    for (const hop of h.wire.filter(w => w.token !== ''))
      assert.equal(hop.token, SHARED_TOKEN, `${hop.path} rides the persona's existing session`)
  })

  test('Verify-Fix replay retest: a revocation round still mints its own login and spares the shared one', async t => {
    const h = harness()
    t.after(h.close)
    const artifact = artifactOf(h.grant, {
      oracle: 'temporal_revocation',
      mode: 'same_surface_reuse',
      script: REVOCATION_SCRIPT,
    })
    assert.ok(await replayRetest(t, h, artifact), 'artifact loaded')
    assert.ok(h.mints.length >= 1, 'the revocation round minted an isolated upstream session')
    const logouts = h.wire.filter(w => w.path === '/logout')
    assert.ok(logouts.length >= 1)
    for (const hop of logouts)
      assert.notEqual(hop.token, SHARED_TOKEN, 'logout never ends the shared session')
    assert.ok(h.live.has(SHARED_TOKEN), 'the shared persona session survives the revocation round')
  })

  test('Gate-6 retest send: round key -> jar-only handle; upstream-login key -> isolated login', async t => {
    const h = harness()
    t.after(h.close)
    const artifact = artifactOf(h.grant, {
      oracle: 'file_boundary',
      mode: 'archive_entry_traversal',
      script: PROBE_SCRIPT,
    })
    const deps = gate6ProveRetestDeps({
      runId: 'g6-round-jar',
      assignmentId: 'a1',
      broker: h.broker,
      grant: h.grant,
      artifact,
      sanitizedRepoDir: SOURCE_REPO_DIR,
    })
    const signal = AbortSignal.timeout(4_000)
    for (const session of ['r1:1', 'r2:2']) {
      const res = await deps.send(
        PERSONA,
        {
          method: 'GET',
          url: `${ORIGIN}/api/items`,
          session,
          hopCustody: 'isolated_prove',
          round: { kind: 'no_round', reason: 'test' },
        },
        signal,
      )
      assert.equal(res.status, 200)
    }
    assert.deepEqual(h.sessions, [
      roundSessionBrokerHandle('r1:1'),
      roundSessionBrokerHandle('r2:2'),
    ])
    for (const s of h.sessions) assert.match(s ?? '', JAR_HANDLE)
    assert.deepEqual(h.mints, [], 'jar-only rounds never mint an upstream login')
    const upstream = upstreamLoginSessionKey('r1:3')
    const logout = { method: 'POST', url: `${ORIGIN}/logout`, session: upstream }
    await deps.send(
      PERSONA,
      { ...logout, hopCustody: 'isolated_prove', round: { kind: 'no_round', reason: 'test' } },
      signal,
    )
    assert.equal(h.sessions.at(-1), roundSessionBrokerHandle(upstream))
    assert.equal(h.mints.length, 1, 'an upstream-login round mints exactly its own login')
    assert.ok(h.live.has(SHARED_TOKEN), 'the shared persona session survives')
  })
})
