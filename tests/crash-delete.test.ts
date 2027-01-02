/**
 * Kovo is killed while it deletes a run or a project: the rows are gone with one commit, and the files follow one by one. After
 * every stop the next start and the sweep of the storage upkeep run, and what is still on the disk then stays for good: no row
 * names it, and a second delete finds nothing to delete.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { cpSync, mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { PERSONA_SIDECARS } from '../src/server/core/ports/persona-sidecars.ts'
import { StorageMaintenanceController } from '../src/server/storage/storage-maintenance.ts'
import { Store } from '../src/server/store.ts'
import { KillSwitch } from './helpers/kill-switch.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const APP = 'https://app-a.example.test'
const LATER_MS = 2 * 60 * 60_000
const KINDS = {
  'credential files': /^credentials\//,
  'captured sign-ins of the run': /^capability-vaults\//,
  'source code of the project': /^repos\//,
  'worker sessions': /^agent-sessions\//,
  'stored answers and proofs': /^artifacts\//,
} as const
type Kind = keyof typeof KINDS

interface Left {
  /** Right after the stop. */
  readonly atStop: readonly string[]
  /** After the next start and the sweep. */
  readonly forGood: readonly string[]
  readonly after: string
}

let scratch = ''
let projectId = ''
let runId = ''
const seed = () => join(scratch, 'seed')

function put(path: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, 'x', { mode: 0o600 })
}

const filesIn = (dir: string): string[] =>
  readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter(entry => entry.isFile())
    .map(entry => join(entry.parentPath, entry.name).slice(dir.length + 1))
    .filter(file => Object.values(KINDS).some(kind => kind.test(file)))
    .sort()

/** `text` with names in place of the ids of this test. */
const named = (text: string): string =>
  text
    .replaceAll(runId, '<run>')
    .replaceAll(projectId, '<project>')
    .replaceAll(/(persona|session)-[0-9a-f-]{36}/g, '<$1>')
    .replaceAll(/blob-[0-9a-f]{64}/g, '<blob>')

/** A project with a test account and its source, and a run with one file of every kind that a run leaves. */
function fill(store: Store): void {
  const dir = store.directory
  projectId = store.createProject({ requestId: randomUUID(), name: 'App A', seeds: [APP] }).id
  store.client.prepare(`UPDATE projects SET tenant_id = 'tenant-a' WHERE id = ?`).run(projectId)
  createProjectPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'user-a', roleLabel: 'member' },
    ...{ originAllowlist: [APP], authKind: 'bearer', secret: 'token-a-11111111' },
    canaryMarkers: [],
  })
  const { id } = store.client.prepare('SELECT credential_id AS id FROM personas').get() as {
    id: string
  }
  for (const { suffix } of Object.values(PERSONA_SIDECARS))
    put(join(dir, 'credentials', id + suffix))
  put(join(dir, 'repos', projectId, 'acme', 'app', 'index.ts'))

  const asked = newRun.parse({ requestId: randomUUID(), projectId, goal: 'Check' })
  runId = store.createRun(asked).id
  const worker = store.makeWorker(store.run(runId), 'investigation', undefined, 'Worker', 'Look.')
  const sessionId = `session-${randomUUID()}`
  store.client.prepare('UPDATE assignments SET session_id = ?').run(sessionId)
  for (const end of ['', '-wal', '-shm'])
    put(join(dir, 'agent-sessions', `${sessionId}.sqlite${end}`))
  put(join(dir, 'agent-sessions', runId, 'trace.log'))
  put(join(dir, 'capability-vaults', `${runId}.json`))
  store.recordExchange({
    ...{ runId, assignmentId: worker.id, scopeRevision: 0, method: 'GET', status: 200 },
    ...{ origin: APP, finalOrigin: APP, redirectOrigins: [], pathAndQuery: '/api/items' },
    ...{ reqHeaders: {}, respHeaders: {}, mediaType: 'application/json', durationMs: 1 },
    ...{ body: '{"id":1}', extent: 'whole', personaHandle: 'user-a' },
  })
}

/** Deletes in a copy of the folder, once per step, and returns what each stop leaves. The last entry was not stopped. */
async function killed(
  t: TestContext,
  remove: (store: Store) => { deleted: boolean },
): Promise<Left[]> {
  t.mock.method(console, 'warn', () => {})
  const kill = new KillSwitch(t)
  const stops: Left[] = []
  for (let at = 0; ; at++) {
    const dir = join(scratch, `${t.name}-${at}`)
    cpSync(seed(), dir, { recursive: true })
    const store = new Store(dir, { autoRecover: false })
    const { wasKilled, after } = await kill.run(dir, at, () =>
      assert.equal(remove(store).deleted, true, 'the rows are gone before the first file is'),
    )
    store.close()
    const atStop = filesIn(dir)

    const next = new Store(dir)
    const { errors } = new StorageMaintenanceController({
      ...{ store: next, ttlRetention: { kind: 'from_env' }, env: {} },
    }).runMaintenanceCycle({ now: Date.now() + LATER_MS })
    assert.deepEqual(errors, [])
    assert.equal(remove(next).deleted, false, 'nobody can ask for the files again')
    next.close()
    stops.push({ atStop, forGood: filesIn(dir), after })
    rmSync(dir, { recursive: true, force: true })
    if (!wasKilled) return stops
  }
}

const TARGETS = {
  run: (store: Store) => store.deleteRun(runId),
  project: (store: Store) => store.deleteProject(projectId),
} as const

before(() => {
  scratch = storeScratchDir('kovo-crash-delete-')
  const store = openPrimedStore(seed(), { autoRecover: false })
  fill(store)
  store.close()
})
after(() => rmSync(scratch, { recursive: true, force: true }))

for (const [target, kinds] of [
  ['run', ['worker sessions', 'stored answers and proofs', 'captured sign-ins of the run']],
  ['project', Object.keys(KINDS) as Kind[]],
] as const) {
  describe(`Kovo is killed while it deletes a ${target}`, () => {
    let stops: Left[] = []

    test('a delete that is not stopped leaves nothing', async t => {
      const before = filesIn(seed())
      for (const kind of kinds)
        assert.ok(
          before.some(file => KINDS[kind].test(file)),
          kind,
        )
      stops = await killed(t, TARGETS[target])
      t.diagnostic(`${stops.length - 1} stops`)
      const own = stops.at(-1)!.atStop.filter(file => kinds.some(kind => KINDS[kind].test(file)))
      assert.deepEqual(own, [])
    })

    for (const kind of kinds)
      test(`the next start or the sweep removes the ${kind}`, () => {
        const mine = (files: readonly string[]) => files.filter(file => KINDS[kind].test(file))
        assert.ok(
          stops.some(({ atStop }) => mine(atStop).length > 0),
          'some stop leaves them',
        )
        const left = stops
          .map(({ after, forGood }) => ({ after, files: mine(forGood) }))
          .filter(({ files }) => files.length > 0)
          .map(({ after, files }) => named(`after ${after}: ${files.length}, as ${files[0]}`))
        assert.equal(
          left.length,
          0,
          `${left.length} of ${stops.length - 1} stops:\n${left.join('\n')}`,
        )
      })
  })
}
