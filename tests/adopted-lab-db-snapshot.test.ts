/**
 * The command line boots a lab under its own id and the scan adopts it. The scan's run session must look for the databases
 * under the lab's id: under its own it would find none, and say nothing about it.
 *
 * Real here: `LabRunner`, `openRunSession` and the search for databases, which reaches the engine through a `docker` on
 * `PATH`. Scripted: the container engine.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { bootedLabEngine } from './helpers/booted-lab-engine.ts'
import { dockerOnPath } from './helpers/docker-on-path.ts'
import { realGrant } from './helpers/real-grant.ts'
import { mountSourceRepo, sourceDirOf } from './helpers/source-repo.ts'
import { withEnv } from './helpers/with-env.ts'

test('the session of a scan finds the databases of the lab it adopted', async t => {
  const ends: (() => unknown)[] = []
  t.after(async () => {
    for (const end of ends) await end()
  })
  /** What begins last ends first: the lab is stopped while its engine still answers. */
  const host = { after: (end: unknown) => void ends.unshift(end as () => unknown) }
  const dir = mkdtempSync(join(tmpdir(), 'kovo-adopted-db-'))
  const engine = bootedLabEngine(host)
  const calls: (readonly string[])[] = []
  const path = await dockerOnPath(host, dir, async (args, signal, role) => {
    calls.push(args)
    return engine.docker(args, signal, role)
  })
  const env = withEnv({
    ...{ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_LAB_STATE_DIR: join(dir, 'state'), PATH: path },
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
  })
  const runner = getSharedLabRunner()
  host.after(async () => {
    await runner.stopAll()
    env[Symbol.dispose]()
    rmSync(dir, { recursive: true, force: true })
  })

  const [labId, scanId] = [randomUUID(), randomUUID()]
  const repoDir = join(dir, 'repo')
  mkdirSync(repoDir)
  writeFileSync(join(repoDir, 'server.js'), '')
  const services = {
    web: { image: 'node:24-bookworm-slim', command: 'node /app/server.js', expose: ['8080'] },
    db: { image: 'postgres:16', environment: { POSTGRES_PASSWORD: 'pw' } },
  }
  writeFileSync(join(repoDir, 'compose.yml'), JSON.stringify({ services }))
  const lab = await runner.startLabTarget({
    ...{ runId: labId, environment: 'local-lab', repoDir },
    labConfig: {
      ...{ enabled: true, healthPath: '/health', internalPort: 8080 },
      dockerComposeFile: 'compose.yml',
    },
  })
  const { graph, run, stored } = realGrant(host, { runId: scanId, origins: [lab.origin] })
  mountSourceRepo(stored.store.directory, stored.projectId)
  runner.adoptLabTarget(scanId, lab.runId)

  calls.length = 0
  const worker = { title: 'Scan', objective: 'Read the lab whole' }
  const session = openRunSession(
    graph,
    run,
    { kind: 'null', worker },
    sourceDirOf(stored.store, scanId),
  )
  try {
    const { dbSnapshot } = session
    if (dbSnapshot.kind !== 'bound') return assert.fail(`snapshot port ${dbSnapshot.kind}`)
    await dbSnapshot.captureScope(AbortSignal.timeout(4_000))
  } finally {
    await session.dispose()
  }

  const searches = calls.filter(([verb]) => verb === 'ps').map(args => args.join(' '))
  assert.ok(
    searches.some(search => search.includes(`label=dev.kovo.run=${labId}`)),
    String(searches),
  )
  const db = engine.containerOf('db')
  const asksDb = ([verb, ...words]: readonly string[]) =>
    verb === 'exec' && words.some(word => word === db.id || word === db.name)
  assert.ok(calls.some(asksDb), 'the database server of the lab is asked')
  const named = calls.filter(args => args.some(word => word.includes(scanId)))
  assert.deepEqual(named, [], 'nothing asks the engine for the scan')
})
