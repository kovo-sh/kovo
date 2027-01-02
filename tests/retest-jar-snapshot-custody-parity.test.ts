/**
 * A prove hop's host credential custody (`RuntimeHostCookieCustody`) must reach the broker on every send path. The live
 * seam maps it with `hostCookieCustodyBrokerFields`; the Verify-Fix retest (`replay-prove-retest.ts`) and the Gate-6
 * retest (`patch-workflow-gate6-prove.ts`) must send the same fields, or a still-vulnerable target stops reproducing.
 *
 * The app's login sets a session cookie and an anti-forgery cookie, and its flaw is a forced logout of any account the
 * request names. The kernel confirms it only on host reads that present the session cookie alone (`vault_atom`): a retest
 * that drops the custody sends both cookies again and never re-confirms the finding. The Gate-6 send is also pinned on
 * `jar_snapshot`, whose broker field is `pinnedJarSnapshot`.
 *
 * Real `RequestBroker`, prove host and kernel over an in-process transport + public-address resolver stub (< 5s, no
 * network). Defensive QA verification only: synthetic fixture app.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { roundReadbackJarSessionKey } from '../src/server/broker-session-isolation.ts'
import type { RuntimeJarSnapshotHandle } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { gate6ProveRetestDeps } from '../src/server/remediation/patch-workflow-gate6-prove.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { retestProveScript } from '../src/server/verify/coding-prove/retest-prove-script.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

const ORIGIN = 'https://app-a-retest-jar'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const HANDLES = ['victor', 'carol', 'bob'] as const
type Handle = (typeof HANDLES)[number]

interface App {
  /** `true`: the forced logout still ends the session of whichever account the request names. */
  readonly vulnerable: boolean
  /** `true`: a login also sets an anti-forgery cookie that no read checks. */
  readonly csrfCookie: boolean
}

const cookiesOf = (header: string | undefined): Map<string, string> =>
  new Map(
    (header ?? '')
      .split(';')
      .map(part => part.trim().split('='))
      .flatMap(([name, value]) => (name && value ? [[name, value] as const] : [])),
  )

function harness(t: TestContext, app: App) {
  const sessions = new Map<string, { readonly handle: Handle; live: boolean }>()
  const newest = new Map<Handle, string>()
  const brokerReqs: BrokerHttpRequest[] = []
  /** The cookie names each `/me` read carried on the wire. */
  const reads: string[][] = []
  const login = (handle: Handle): string => {
    const sid = `sid-${sessions.size}-${handle}-2c7e9a0b41d3f8`
    sessions.set(sid, { handle, live: true })
    newest.set(handle, sid)
    return app.csrfCookie ? `sid=${sid}; csrf=csrf-${sessions.size}-8f1d3b5a7c9e` : `sid=${sid}`
  }
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const cookies = cookiesOf(
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1],
    )
    const send = (status: number, val: unknown) => ({
      status,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(val),
    })
    if (url.pathname === '/rp/hint') {
      const victim = sessions.get(newest.get('victor') ?? '')
      if (app.vulnerable && victim && url.searchParams.get('hint') === 'victor') victim.live = false
      return send(200, { ok: true })
    }
    if (url.pathname !== '/me') return send(404, {})
    reads.push([...cookies.keys()].sort())
    return sessions.get(cookies.get('sid') ?? '')?.live === true
      ? send(200, { page: 'home', items: [{ id: 7, label: 'Welcome' }] })
      : send(401, { error: 'unauthenticated' })
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  t.after(() => broker.closeTransport())
  broker.setMintIsolatedSession(async ({ personaHandle }) => {
    const handle = HANDLES.find(h => personaHandle.includes(h))
    assert.ok(handle, personaHandle)
    return mintedLogin({ headers: { Cookie: login(handle) } })
  })
  const realExecute = broker.executeHttp.bind(broker)
  broker.executeHttp = async (req: BrokerHttpRequest, ...rest) => {
    brokerReqs.push(req)
    return realExecute(req, ...rest)
  }
  const persona = (handle: Handle): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    tenantRef: 't1',
    originAllowlist: [ORIGIN],
    authKind: 'cookie',
    headerName: null,
    secret: login(handle),
    canaryMarkers: [],
  })
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(HANDLES.map(h => [h, persona(h)])),
  }
  const artifact = buildPersistedProveArtifact({
    proof: {
      oracle: 'forced_session_invalidation',
      mode: 'isolated_generation_target',
      script: SCRIPT,
      hypothesis: 'forced logout of another account',
    },
    targetOrigin: ORIGIN,
    personas: provePersonasOfGrant(grant),
    createdAt: 0,
  })
  return { broker, grant, artifact, brokerReqs, reads }
}

const SCRIPT = `
await kovo.control('controlAliveBefore', () => kovo.user('carol').fetch('/me'))
await kovo.control('actorBaselineDenied', () => kovo.user('bob').fetch('/rp/hint'))
await kovo.probe(() => kovo.user('bob').fetch('/rp/hint', { query: { hint: 'victor' } }), {
  observe: () => kovo.user('victor').fetch('/me'),
})`

type Harness = ReturnType<typeof harness>

/** Both retest send paths over the same app: the verdict, and what to print when it is wrong. */
const RETESTS = {
  'Verify-Fix': async (h: Harness, t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-retest-custody-'))
    const storage = openPrimedStore(join(dir, 'data'))
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId, projectId } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const findingId = 'finding-custody'
    storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(h.artifact))
    const out = await retestPersistedProveArtifact({
      spec: { kind: 'http_chain', origin: ORIGIN, steps: [] },
      ...{ broker: h.broker, grant: h.grant, signal: AbortSignal.timeout(10_000) },
      ...{ storage, runId, assignmentId: 'a1', findingId },
      reposDir: projectReposDir(storage.directory, projectId),
    })
    assert.ok(out, 'artifact loaded')
    return { verdict: out.verdict, why: JSON.stringify(out.replay.evidencePayload) }
  },
  'Gate-6': async (h: Harness) => {
    const out = await retestProveScript(h.artifact, gate6DepsOf(h))
    return { verdict: out.verdict, why: out.reasonCode }
  },
} as const

const gate6DepsOf = (h: Harness) =>
  gate6ProveRetestDeps({
    ...{ runId: 'g6-custody', assignmentId: 'a1', sanitizedRepoDir: SOURCE_REPO_DIR },
    ...{ broker: h.broker, grant: h.grant, artifact: h.artifact },
  })

const loneAtomHops = (h: Harness) => h.brokerReqs.filter(r => r.hostOnlyVaultAtom !== undefined)

for (const [path, retest] of Object.entries(RETESTS))
  describe(`${path} retest of a finding confirmed on one session cookie alone`, () => {
    test('harness control: a still-vulnerable single-cookie login reproduces', async t => {
      const h = harness(t, { vulnerable: true, csrfCookie: false })
      const { verdict, why } = await retest(h, t)
      assert.equal(verdict, 'reproduced', why)
    })

    test('a still-vulnerable two-cookie login reproduces', async t => {
      const h = harness(t, { vulnerable: true, csrfCookie: true })
      const { verdict, why } = await retest(h, t)
      assert.equal(verdict, 'reproduced', `${why}; lone-atom hops=${loneAtomHops(h).length}`)
      assert.ok(loneAtomHops(h).length > 0, 'the custody reached the broker')
      assert.ok(
        h.reads.some(names => names.join() === 'sid'),
        `a read carried the session cookie alone: ${JSON.stringify(h.reads)}`,
      )
    })

    test('clean twin: the patched two-cookie app never reproduces', async t => {
      const h = harness(t, { vulnerable: false, csrfCookie: true })
      const { verdict, why } = await retest(h, t)
      assert.notEqual(verdict, 'reproduced', why)
      // The kernel judged a served round: neither a script error nor a dead target.
      assert.match(why, /retest_rejected_inconclusive/)
      assert.ok(h.reads.length > 0)
    })
  })

test('Gate-6 send: a jar_snapshot hostCookieCustody hop reaches the broker as pinnedJarSnapshot', async t => {
  const h = harness(t, { vulnerable: true, csrfCookie: false })
  const snapshot = Object.freeze({}) as RuntimeJarSnapshotHandle
  const send = gate6DepsOf(h).send(
    'carol',
    {
      method: 'GET',
      url: `${ORIGIN}/me`,
      session: roundReadbackJarSessionKey('r1:1'),
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
      hostCookieCustody: { kind: 'jar_snapshot', snapshot },
    },
    AbortSignal.timeout(4_000),
  )
  // The broker never issued this handle: it refuses the hop instead of sending it on another jar.
  await assert.rejects(send)
  assert.equal(h.brokerReqs.length, 1)
  assert.equal(h.brokerReqs[0]?.pinnedJarSnapshot, snapshot)
  assert.deepEqual(h.reads, [])
})
