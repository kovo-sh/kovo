/**
 * Verify-Fix retest of a cross-tenant write whose correct fix hides the object (`404`) (<5s, `$0`, Rung 1). Real
 * 127.0.0.1 app, broker, prove host, run store and replay retest, untouched kernel; only the lab's fork checkout is
 * faked (a fresh copy of the app).
 *
 * The app keeps prefixed random ids (`rep_...`). Its guard reads the path as sent and routes it decoded, so alice's
 * `PATCH /api/%72eports/{id}` writes bob's report. No one else ever writes that report, and an id of this shape is not
 * folded into the route's operation key: once fixed, no `2xx` of the round carries the refused probe's key, although
 * alice's edit of her own report on the same route is served in that very round.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import {
  buildPersistedProveArtifact,
  proveArtifactStorageRow,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import {
  provePersonasOfGrant,
  retestPersistedProveArtifact,
} from '../src/server/verify/replay/replay-prove-retest.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
}))

/** `flawed`: the guard reads the path as sent. `fixed_*`: it reads the routed path. `removed`: no edit route is left. */
type Edits = 'flawed' | 'fixed_403' | 'fixed_404' | 'removed'
interface App {
  edits: Edits
}
interface Report {
  readonly id: string
  readonly owner: string
  readonly title: string
  note: string
}

function startApp(t: TestContext, app: App): Promise<string> {
  const reports = new Map<string, Report>()
  return startJsonFixture(t, PERSONAS, ({ actor, method, url, json }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST') {
      const id = `rep_${randomBytes(12).toString('hex')}`
      const report = { id, owner: actor, title: String(json['title']), note: '' }
      reports.set(id, report)
      return [201, report]
    }
    const hidden = [404, { error: 'not_found' }] as const
    if (method === 'PATCH' && app.edits === 'removed') return hidden
    const report = reports.get(decodeURIComponent(url.pathname).split('/')[3] ?? '')
    if (report === undefined) return hidden
    const walksPast = app.edits === 'flawed' && !url.pathname.startsWith('/api/reports/')
    if (report.owner !== actor && !walksPast)
      return app.edits === 'fixed_403' || app.edits === 'flawed'
        ? [403, { error: 'forbidden' }]
        : hidden
    if (method === 'GET') return [200, report]
    report.note = String(json['note'])
    return [200, { ok: true }]
  })
}

const PROOF = {
  ...{ oracle: 'tenancy_canary', mode: 'write' },
  script: `
  const json = { note: kovo.mint('mutationCanary') }
  const edit = path => kovo.user('alice').fetch(path, { method: 'PATCH', json })
  const own = await (await kovo.user('alice').fetch('/api/reports', { method: 'POST', json: { title: 'mine' } })).json()
  await edit('/api/reports/' + own.id)
  await edit('/api/%72eports/' + own.id)
  const made = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/api/reports', {
    method: 'POST', json: { title: kovo.mint('victimCanary') } }))
  const { id } = await made.json()
  await edit('/api/reports/' + id)
  await kovo.control('beforeRead', () => kovo.user('bob').fetch('/api/reports/' + id))
  await kovo.probe(() => edit('/api/%72eports/' + id))
  await kovo.control('afterRead', () => kovo.user('bob').fetch('/api/reports/' + id))
  await edit('/api/reports/' + id)
  const anonymous = { note: kovo.mint('mutationCanary') }
  await kovo.user('anonymous').fetch('/api/%72eports/' + id, { method: 'PATCH', json: anonymous })
  await kovo.user('bob').fetch('/api/reports/' + id)
`,
}

function grantOf(origin: string): Grant {
  const persona = ({ handle, tenant, role, token }: LoopbackPersona) =>
    ({
      ...{ id: `persona-${handle}`, handle, roleLabel: role, tenantRef: tenant },
      ...{ originAllowlist: [origin], authKind: 'header', headerName: 'X-Fixture-Session' },
      ...{ secret: token, canaryMarkers: [] },
      session: { headerType: 'header', value: token, adapterUsed: 'static' },
    }) as ResolvedPersona
  return {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000 },
    canRead: o => new URL(o).origin === origin,
    isStateChangeApproved: () => ({ kind: 'approved' }),
    audit: () => undefined,
    personas: new Map(PERSONAS.map(p => [p.handle, persona(p)])),
    secrets: PERSONAS.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` })),
  }
}

/** The proof as the scan settles it: every round on a fresh fork of the app. */
async function proveOn(t: TestContext, app: App) {
  const origin = await startApp(t, app)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const pod = { fsSentinel: { kind: 'not_armed' }, ...FRESH_FORK_POD, ...FORK_IDLE } as const
        const dbSnapshots = { kind: 'unavailable', reason: 'no_lab_db' } as const
        const copy = { origin: await startApp(t, app), dbSnapshots }
        return { kind: 'forked', fork: { forkId, ...pod, ...copy, dispose: async () => undefined } }
      },
    },
  }
  const ports = { forkUniverse, sessions: 'frozen_at_first_hop' } as const
  const { host, counters, factLog } = loopbackProveHost(t, origin, PERSONAS, ports)
  bindProberIdentityPort(factLog, new Map(PERSONAS.map(p => [p.handle, [p.handle]])))
  const out = await host.runProofScript(PROOF)
  const dump = JSON.stringify([{ ...out, timeline: [] }, ...counters], null, 1)
  const artifact = buildPersistedProveArtifact({
    ...{ proof: PROOF, targetOrigin: origin, receipt: out.receipt, createdAt: 0 },
    personas: provePersonasOfGrant(grantOf(origin)),
  })
  return { out, dump, artifact }
}

/** The finding's Verify-Fix retest against the target as it now is, and every edit it sent. */
async function verifyFix(t: TestContext, artifact: PersistedProveArtifact) {
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const dir = mkdtempSync(join(tmpdir(), 'retest-hidden-write-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const seeds = [artifact.targetOrigin]
  const { runId, projectId } = await setupApprovedRun(storage, { seeds, environment: 'local-lab' })
  const findingId = 'finding-hidden-write'
  storage.findingsRepo.recordProveArtifact(runId, findingId, proveArtifactStorageRow(artifact))
  const edits: string[] = []
  const result = await retestPersistedProveArtifact({
    spec: { kind: 'http_chain', origin: artifact.targetOrigin, steps: [] },
    ...{ broker, grant: grantOf(artifact.targetOrigin), signal: AbortSignal.timeout(4_000) },
    ...{ storage, runId, assignmentId: 'a1', findingId },
    reposDir: projectReposDir(storage.directory, projectId),
    onExchange: ex => {
      if (ex.method === 'PATCH') edits.push(`${ex.personaHandle ?? 'anonymous'} ${ex.status}`)
      return undefined
    },
  })
  assert.ok(result)
  return { observed: result.replay.outcome.observed, verdict: result.verdict, edits }
}

async function retestAfter(t: TestContext, edits: Exclude<Edits, 'flawed'>) {
  const app: App = { edits: 'flawed' }
  const { out, dump, artifact } = await proveOn(t, app)
  assert.equal(out.confirmed, true, dump)
  assert.deepEqual(artifact.confirmingLabPlanes, [], 'the wire alone confirmed the write')
  app.edits = edits
  return verifyFix(t, artifact)
}

describe('a confirmed cross-tenant write, retested once the app refuses it', () => {
  for (const status of [403, 404] as const)
    test(`a fix that answers ${status} is reported fixed`, async t => {
      const { observed, verdict, edits } = await retestAfter(t, `fixed_${status}`)
      // The round itself shows the edit route alive for the prober's own report.
      assert.deepEqual(edits.slice(0, 4), [
        ...['alice 200', 'alice 200', `alice ${status}`, `alice ${status}`],
      ])
      assert.equal(verdict, 'fixed', observed)
      assert.match(observed, /fixed: kernel_refuted:probe_not_ok_or_empty_data/)
    })

  test('clean twin: a 404 of an edit route served to nobody proves no fix', async t => {
    const { observed, verdict, edits } = await retestAfter(t, 'removed')
    assert.ok(!edits.some(e => e.endsWith(' 200')), String(edits))
    assert.equal(verdict, 'inconclusive', observed)
    assert.match(observed, /retest_probe_access_unobserved/)
  })
})

test('clean twin: a first proof on the fixed app confirms nothing', async t => {
  const { out, dump } = await proveOn(t, { edits: 'fixed_404' })
  assert.equal(out.confirmed, false, dump)
  assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', dump)
})
