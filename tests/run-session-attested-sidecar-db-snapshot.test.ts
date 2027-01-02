/**
 * The run session's DB snapshot port never counts a host-attested bridge sidecar as an undiscovered database
 * (hermetic, < 5s): the REAL `openRunSession` over the real shared LabRunner, whose container CLI is a PATH `docker`
 * shim rendering `inspect` templates from two container documents (an attached app, and an outside mail relay its env
 * names by alias).
 *
 *   - attested (`LabRunner.attestAttachBridgePeers`, as `kovo scan` does): the relay leaves no gap, so a whole-lab read
 *     is never refused `database_unverified` on its account (pmr-947999c3fa97);
 *   - unattested, or another container attested: the relay may be a database, so the read still refuses naming it.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { shimListings } from './helpers/sqlite-archives.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

const APP = 'a'.repeat(64)
const RELAY = 'b'.repeat(64)
const OTHER = 'c'.repeat(64)
const PROJECT = { 'com.docker.compose.project': 'app-a' }

/** The engine's own container document. */
const documentOf = (id: string, alias: string, env: string[], labels: object, ports: object) => ({
  Id: id,
  Name: `/${alias}`,
  Image: `sha256:${'e'.repeat(64)}`,
  State: { Status: 'running', Running: true, StartedAt: '2026-01-01T00:00:00Z' },
  Config: { Env: env, WorkingDir: '/srv', User: '1000:1000', Cmd: ['serve'], Labels: labels },
  HostConfig: { Tmpfs: null, IpcMode: 'private' },
  Mounts: [],
  NetworkSettings: {
    Networks: { 'app-a_default': { NetworkID: 'net-app-a', Aliases: [alias], DNSNames: null } },
    Ports: ports,
  },
})

/** A `docker` CLI shim: `ps` filters and `inspect` templates over the two documents; no container holds a DB file. */
function writeDockerShim(dir: string, port: number): void {
  const published = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: String(port) }] }
  const docs = [
    documentOf(APP, 'web', ['SMTP_HOST=mail-relay'], PROJECT, published),
    documentOf(RELAY, 'mail-relay', [], {}, {}),
  ]
  const shim = `#!${process.execPath}
const DOCS = ${JSON.stringify(docs)}, a = process.argv.slice(2)
const ok = s => { process.stdout.write(s); process.exit(0) }
if (a[0] === 'ps') {
  const [kind, key, value] = (a.includes('--filter') ? a[a.indexOf('--filter') + 1] : '').split('=')
  ok(DOCS.filter(d => (kind === 'label' ? d.Config.Labels[key] === value : kind === 'network' || d.Id === ${JSON.stringify(APP)}))
    .map(d => d.Id + '\\n').join(''))
}
const render = (format, doc) => format.replace(/\\{\\{json ([^}]*)\\}\\}/g, (_, path) =>
  JSON.stringify(path.split('.').filter(Boolean).reduce((at, key) => at?.[key === 'ID' ? 'Id' : key], doc) ?? null))
if (a[0] === 'inspect') {
  const at = a.indexOf('--format')
  ok(a.slice(at + 2).map(id => render(a[at + 1], DOCS.find(d => d.Id === id)) + '\\n').join(''))
}
const argv = a
${shimListings([])}
process.stderr.write('unhandled ' + JSON.stringify(a))
process.exit(1)
`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
}

/** The refusal of a whole-lab read through a real session's snapshot port, `peers` attested before it opens. */
async function scopeRefusal(t: TestContext, peers: ReadonlySet<string> | null): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-attested-snapshot-'))
  const shimDir = join(dir, 'bin')
  mkdirSync(shimDir)
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'))
  writeDockerShim(shimDir, port)
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    PATH: `${shimDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    KOVO_LAB_STATE_DIR: join(dir, 'lab-state'),
  })
  const storage = new Store(dir)
  const labRunner = getSharedLabRunner()
  const { runId } = await setupApprovedRun(storage, {
    environment: 'local-lab',
    seeds: [`http://127.0.0.1:${port}`],
    tier: 2,
    budgetRequests: 10,
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  if (peers !== null) labRunner.attestAttachBridgePeers(runId, peers)
  const graph = composeRun(
    {
      storage,
      broker: new RequestBroker({ resolve: async () => [] }),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  const session = openRunSession(
    graph,
    storage.run(runId),
    {
      kind: 'null',
      worker: { title: 'snapshot probe', objective: 'read the lab whole' },
    },
    sourceDirOf(storage, runId),
  )
  t.after(async () => {
    await session.dispose()
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const snapshot = session.dbSnapshot
  if (snapshot.kind !== 'bound') return assert.fail(`snapshot port ${snapshot.kind}`)
  const capture = await snapshot.captureScope(AbortSignal.timeout(4_000))
  return capture.kind === 'refused' ? capture.reason : assert.fail(capture.kind)
}

test('an attested sidecar leaves no gap on the run session snapshot port', async t => {
  // This stack holds no database at all, so the read names that, never the sidecar.
  assert.equal(await scopeRefusal(t, new Set([RELAY])), 'lab_db_tables_unmatched')
})

for (const [what, peers] of [
  ['no attestation', null],
  ['another container attested', new Set([OTHER])],
] as const)
  test(`${what}: the outside container still refuses the whole-lab read`, async t => {
    assert.match(
      await scopeRefusal(t, peers),
      /^database_unverified; no_engine_env: .*bbbbbbbbbbbb/,
    )
  })
