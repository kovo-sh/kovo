/**
 * The lab and the worker on a real engine: a lab of two services reaches itself and nothing else, a patch swaps the app
 * behind a stable address, and neither container gets out of its limits. Each case leaves no container or network behind.
 *
 * Runs with `KOVO_REQUIRE_DOCKER_TESTS=1`; a missing engine or image then fails, it never skips.
 *
 * @landing-docker-images node:24-bookworm-slim kovo-worker:tree
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { labConfigSchema } from '../src/domain.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  assertZeroKovoOrphans,
  makeLabGrant,
  makeTempDir,
  withEnv,
  writeLabRepoFixture,
} from './v4-tier-helpers.ts'

const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

const APP = { enabled: true, dockerfile: 'Dockerfile', internalPort: 3000, healthPath: '/health' }
const inLab = <T>(fn: () => Promise<T>): Promise<T> => withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, fn)
const docker = async (...args: string[]) =>
  (await promisify(execFile)('docker', args)).stdout.trim()

/** A run of the fixture app on a runner that is stopped with the test. */
function labRun(t: TestContext) {
  const repoDir = makeTempDir(t, 'kovo-lab-docker-')
  writeLabRepoFixture(repoDir, { withCompose: true })
  const runner = new LabRunner()
  t.after(() => runner.stopAll())
  const runId = randomUUID()
  const start = (config: object) =>
    inLab(() =>
      runner.startLabTarget({
        ...{ runId, environment: 'local-lab', repoDir },
        labConfig: labConfigSchema.parse(config),
      }),
    )
  return { runner, runId, start }
}

/** Runs `expression` in `container` and prints what it resolves to; a rejection prints `failed`. */
const inContainer = (container: string, expression: string) =>
  docker(
    ...['exec', container, 'node', '-e'],
    `(${expression}).then(v => console.log(v), () => console.log('failed'))`,
  )
const bodyOf = (url: string) =>
  `fetch(${JSON.stringify(url)}, { signal: AbortSignal.timeout(1500) }).then(r => r.text())`

test(
  'a lab of two compose services: they reach each other, not the internet and not the host',
  { skip },
  async t => {
    const { runner, runId, start } = labRun(t)
    const lab = await start({ ...APP, dockerComposeFile: 'docker-compose.yml' })
    const [network] = JSON.parse(await docker('network', 'inspect', lab.networkName))
    assert.equal(network.Internal, true)
    assert.equal(network.Options['com.docker.network.bridge.inhibit_ipv4'], 'true')

    const { port } = await listenDisposable(t, (_req, res) => res.end('HOST_SECRET'), {
      host: '0.0.0.0',
    })
    const bridge = await docker(
      'network',
      'inspect',
      'bridge',
      '--format',
      '{{(index .IPAM.Config 0).Gateway}}',
    )
    assert.equal(
      await (await fetch(`http://${bridge}:${port}`)).text(),
      'HOST_SECRET',
      'the host does listen',
    )

    assert.equal(await inContainer(lab.containerName, bodyOf('http://cache:6379')), 'ok')
    assert.equal(await inContainer(lab.containerName, bodyOf('http://1.1.1.1')), 'failed')
    assert.equal(await inContainer(lab.containerName, bodyOf(`http://${bridge}:${port}`)), 'failed')
    await runner.stopAll()
    await assertZeroKovoOrphans(runId)
  },
)

test(
  'a patch that fixes the app is live after the rebuild, at the same address',
  { skip },
  async t => {
    const { runner, runId, start } = labRun(t)
    const { origin } = await start(APP)
    const quoted = () =>
      inLab(() =>
        new SealedRunBroker({ rejectUnauthorized: false }).executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            ...{ origin, method: 'GET', pathAndQuery: "/api/orders?id=1'" },
          },
          makeLabGrant(origin),
          AbortSignal.timeout(30_000),
        ),
      )
    const before = await quoted()
    assert.equal(before.status, 500)
    assert.match(before.body, /SQLITE_ERROR/)
    const patch = [
      '--- a/server.mjs',
      '+++ b/server.mjs',
      '@@ -6,3 +6,2 @@',
      "   if (u.pathname === '/api/orders') {",
      "-    const id = u.searchParams.get('id') || '1'",
      "-    if (id.includes(\"'\")) { res.statusCode = 500; res.end('SQLITE_ERROR: near syntax error'); return }",
      "+    const id = String(parseInt(u.searchParams.get('id') || '1', 10) || 1)",
    ].join('\n')
    const rebuilt = await inLab(() => runner.rebuildWithPatch(runId, patch))
    assert.equal(rebuilt.origin, origin)
    const after = await quoted()
    assert.equal(after.status, 200)
    assert.equal(JSON.parse(after.body).id, '1')
    await runner.stopAll()
    await assertZeroKovoOrphans(runId)
  },
)

/** What a program in the worker finds out about its own limits. */
const WORKER_PROBE = `
import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const writes = path => { try { writeFileSync(path, 'x'); return true } catch { return false } }
const running = []
const refused = await new Promise(done => {
  const next = () => {
    if (running.length === 150) return done(false)
    try {
      const child = spawn('sleep', ['60'], { stdio: 'ignore' })
      child.once('error', () => done(true)).once('spawn', next)
      running.push(child)
    } catch { done(true) }
  }
  next()
})
for (const child of running) child.kill('SIGKILL')
const metadata = await fetch('http://169.254.169.254/latest/meta-data/', { signal: AbortSignal.timeout(1500) })
  .then(() => 'reached', () => 'failed')
console.log(JSON.stringify({ uid: process.getuid(), root: writes('/etc/x'), repo: writes('/repos/app/x'), refused, metadata }))
process.exit(0)
`

test(
  'a worker writes neither its root nor the repository, runs out of processes and has no network',
  { skip },
  async t => {
    const reposDir = makeTempDir(t, 'kovo-worker-docker-')
    writeLabRepoFixture(join(reposDir, 'app'))
    chmodSync(join(reposDir, 'app'), 0o755)
    const runId = randomUUID()
    const session = await new LinuxWorkerBackend({ runId }).openSession(
      randomUUID(),
      AbortSignal.timeout(45_000),
      { reposDir, pidsLimit: 64 },
    )
    try {
      const encoded = Buffer.from(WORKER_PROBE).toString('base64')
      const { exitCode, stdout, stderr } = await session.shellExec(
        {
          command: `node --input-type=module -e "$(printf %s ${encoded} | base64 -d)"`,
          timeoutMs: 30_000,
        },
        AbortSignal.timeout(45_000),
      )
      assert.equal(exitCode, 0, stderr)
      assert.deepEqual(JSON.parse(stdout), {
        ...{ uid: 10001, root: false, repo: false },
        ...{ refused: true, metadata: 'failed' },
      })
    } finally {
      await session.close()
    }
    await assertZeroKovoOrphans(runId)
  },
)
