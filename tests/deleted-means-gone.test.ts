/**
 * A delete that leaves files behind names them, and a failed swap of a checkout never removes the last copy of the repo.
 * Every case goes through the real entry point on a real data folder.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import fs, {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { newRun } from '../src/domain.ts'
import { loadOrCreateReceiptSigningKeyPair } from '../src/server/app/export/receipt-export-signing.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import {
  cleanupOrphanedRepoDirs,
  cloneGithubRepos,
  projectReposDir,
  unlinkProjectMountedRepoLocked,
} from '../src/server/remediation/github-repo-sync.ts'
import { shownRunError } from '../src/server/orchestration/run-secrets.ts'
import { syncLinkedReposAtScanStart } from '../src/server/remediation/scan-start-repo-sync.ts'
import {
  Store,
  deleteProjectWithActiveGuard,
  deleteRunWithActiveGuard,
} from '../src/server/store.ts'
import { makeDeleteControls } from './helpers/delete-controls.ts'

const ORIGIN = 'https://app-a.example.test'

function openStore(t: TestContext): { dir: string; store: Store } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-deleted-'))
  const store = new Store(dir, { autoRecover: false })
  t.after(() => {
    store.close()
    execFileSync('chmod', ['-R', 'u+rwX', dir])
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, store }
}

const makeProject = (store: Store) =>
  store.createProject({
    requestId: randomUUID(),
    name: 'App A',
    seeds: [ORIGIN],
  })

const makeRun = (store: Store, projectId: string) =>
  store.createRun(newRun.parse({ requestId: randomUUID(), projectId, goal: 'Check app A' }))

function put(path: string, content = 'x'): string {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, { mode: 0o600 })
  return path
}

test('a deleted run names the vault file that stays on disk', async t => {
  const { dir, store } = openStore(t)
  const project = makeProject(store)
  const { exec, lab } = makeDeleteControls()
  const warn = t.mock.method(console, 'warn', () => {})
  const remove = async (runId: string) => deleteRunWithActiveGuard(store, exec, lab, { runId })
  const vaultOf = (runId: string) => join(dir, 'capability-vaults', `${runId}.json`)

  const stuck = makeRun(store, project.id)
  const vault = put(vaultOf(stuck.id), 'captured-value')
  const artifact = put(join(dir, 'artifacts', stuck.id, 'aa', 'a.txt'))
  chmodSync(dirname(vault), 0o500)
  const left = await remove(stuck.id)
  chmodSync(dirname(vault), 0o700)
  assert.equal(existsSync(vault), true)
  assert.equal(existsSync(artifact), false, 'one failure does not stop the rest')
  assert.deepEqual(left.leftOnDisk, [vault])
  assert.doesNotMatch(JSON.stringify(warn.mock.calls.map(c => c.arguments)), /captured-value/)

  const clean = makeRun(store, project.id)
  put(vaultOf(clean.id))
  const gone = await remove(clean.id)
  assert.equal(existsSync(vaultOf(clean.id)), false)
  assert.deepEqual(gone, {
    deleted: true,
    projectId: project.id,
    runId: clean.id,
    leftOnDisk: [],
  })
})

test('a deleted project names the source folder and the credential file that stay on disk', async t => {
  const { dir, store } = openStore(t)
  const { exec, lab } = makeDeleteControls()
  t.mock.method(console, 'warn', () => {})
  const remove = async (projectId: string) =>
    deleteProjectWithActiveGuard(store, exec, lab, { projectId })
  const sourceOf = (projectId: string) =>
    put(join(dir, 'repos', projectId, 'acme', 'app', 'index.ts'))

  const stuck = makeProject(store)
  chmodSync(dirname(sourceOf(stuck.id)), 0o500)
  createProjectPersona(store, {
    requestId: randomUUID(),
    projectId: stuck.id,
    handle: 'user-a',
    roleLabel: 'member',
    originAllowlist: [ORIGIN],
    authKind: 'bearer',
    secret: 'token-a-11111111',
    canaryMarkers: [],
  })
  const row = store.client
    .prepare('SELECT credential_id AS id FROM personas WHERE project_id = ?')
    .get(stuck.id) as { id: string }
  // A folder in the place of the file: removing it as a file fails.
  const sidecar = join(dir, 'credentials', `${row.id}.headers`)
  mkdirSync(sidecar)
  const left = await remove(stuck.id)
  assert.equal(existsSync(join(dir, 'repos', stuck.id)), true)
  assert.deepEqual(left.leftOnDisk, [sidecar, join(dir, 'repos', stuck.id)])

  const clean = makeProject(store)
  sourceOf(clean.id)
  const gone = await remove(clean.id)
  assert.equal(existsSync(join(dir, 'repos', clean.id)), false)
  assert.deepEqual(gone, { deleted: true, projectId: clean.id, deletedRuns: 0, leftOnDisk: [] })
})

test('a signing key that cannot be read is moved aside, and the new key is named', t => {
  const { store } = openStore(t)
  const warn = t.mock.method(console, 'warn', () => {})
  const first = loadOrCreateReceiptSigningKeyPair(store)
  assert.equal(loadOrCreateReceiptSigningKeyPair(store).keyId, first.keyId)
  assert.equal(warn.mock.callCount(), 0, 'a good key is kept without a message')

  const locked = generateKeyPairSync('ed25519')
    .privateKey.export({
      type: 'pkcs8',
      format: 'pem',
      cipher: 'aes-256-cbc',
      passphrase: 'phrase-a',
    })
    .toString()
  writeFileSync(first.privateKeyPath, locked, { mode: 0o600 })
  const made = loadOrCreateReceiptSigningKeyPair(store)
  assert.notEqual(made.keyId, first.keyId)
  const folder = dirname(first.privateKeyPath)
  const kept = readdirSync(folder).filter(name =>
    name.startsWith(`${basename(first.privateKeyPath)}.unreadable-`),
  )
  assert.equal(kept.length, 1)
  assert.equal(readFileSync(join(folder, kept[0]!), 'utf8'), locked)
  assert.equal(statSync(join(folder, kept[0]!)).mode & 0o777, 0o600)
  assert.equal(warn.mock.callCount(), 1)
  const logged = String(warn.mock.calls[0]?.arguments[0])
  assert.ok(logged.includes(made.keyId) && logged.includes(kept[0]!))
  for (const line of locked.split('\n').filter(Boolean)) assert.ok(!logged.includes(line))
  assert.equal(loadOrCreateReceiptSigningKeyPair(store).keyId, made.keyId)
})

/** A GitHub origin with `acme/app`, and the options that clone from it. */
function origin(dir: string) {
  const source = join(dir, 'source')
  const git = (...args: string[]) => execFileSync('git', ['-C', source, ...args], { stdio: 'pipe' })
  put(join(source, 'README.md'), 'version 1\n')
  git('init', '-q', '-b', 'main')
  const commit = () => {
    git('add', '-A')
    git('-c', 'user.name=QA', '-c', 'user.email=qa@example.test', 'commit', '-qm', 'x')
  }
  commit()
  const bare = join(dir, 'origin', 'acme', 'app.git')
  execFileSync('git', ['clone', '-q', '--bare', source, bare], { stdio: 'pipe' })
  return {
    publish(text: string) {
      writeFileSync(join(source, 'README.md'), text)
      commit()
      git('push', '-q', bare, 'main')
    },
    options: {
      patPath: put(join(dir, 'github.pat'), 'github_pat_11TEST_DELETED_0123456789\n'),
      gitBaseUrl: `file://${join(dir, 'origin')}`,
      allowLocalFileProtocol: true,
    },
  }
}

/** While `run` runs, a folder cannot be renamed to `path` when `fails` says so for the folder that is moved. */
async function withFailingRename<T>(
  t: TestContext,
  path: string,
  fails: (from: string) => boolean,
  run: () => Promise<T>,
): Promise<T> {
  const { renameSync } = fs
  const mock = t.mock.method(fs, 'renameSync', (...args: Parameters<typeof renameSync>) => {
    if (String(args[1]) === path && fails(basename(String(args[0]))))
      throw Object.assign(new Error('EIO: i/o error, rename'), { code: 'EIO' })
    return renameSync(...args)
  })
  syncBuiltinESMExports()
  try {
    return await run()
  } finally {
    mock.mock.restore()
    syncBuiltinESMExports()
  }
}

test('a checkout that can be neither replaced nor put back is kept, until a later sync brings a new one', async t => {
  const { dir, store } = openStore(t)
  const { options, publish } = origin(dir)
  const project = makeProject(store)
  const root = projectReposDir(dir, project.id)
  const owner = join(root, 'acme')
  const checkout = join(owner, 'app')
  const sync = () => cloneGithubRepos(['acme/app'], root, undefined, options)
  await sync()
  publish('version 2\n')

  await withFailingRename(
    t,
    checkout,
    name => name.startsWith('.tmp-'),
    async () => {
      await assert.rejects(sync, /EIO/)
    },
  )
  assert.deepEqual(readdirSync(owner), ['app'], 'the old checkout is back in its place')
  assert.equal(readFileSync(join(checkout, 'README.md'), 'utf8'), 'version 1\n')

  const run = makeRun(store, project.id)
  const outcome = await withFailingRename(
    t,
    checkout,
    () => true,
    () =>
      syncLinkedReposAtScanStart(
        store,
        { id: run.id, projectId: project.id },
        {
          env: {},
          shownError: (error, max) => shownRunError(store, store.run(run.id), error, max),
          hasCredential: () => true,
          syncOptions: options,
        },
      ),
  )
  const [kept, ...others] = readdirSync(owner)
  assert.ok(kept?.startsWith('.old-app-') && others.length === 0, 'only the old checkout is left')
  const backup = join(owner, kept)
  assert.equal(readFileSync(join(backup, 'README.md'), 'utf8'), 'version 1\n')
  assert.deepEqual(outcome.repos, [], 'no checkout is claimed to be scanned')
  assert.equal(outcome.warnings[0]?.reasonCode, 'restore_failed')
  const events = store.client
    .prepare(`SELECT message FROM events WHERE run_id = ? AND kind = 'repo.scan_sync_warning'`)
    .all(run.id) as { message: string }[]
  assert.equal(events.length, 1)
  assert.ok(events[0]!.message.includes(backup))
  assert.doesNotMatch(events[0]!.message, /scanning cached clone/)

  await withFailingRename(
    t,
    checkout,
    () => true,
    async () => {
      await assert.rejects(sync, /EIO/)
    },
  )
  assert.equal(existsSync(backup), true, 'the next sync does not sweep the last copy')

  await sync()
  assert.equal(readFileSync(join(checkout, 'README.md'), 'utf8'), 'version 2\n')
  assert.equal(cleanupOrphanedRepoDirs(root).removed.length, 1)
  assert.deepEqual(readdirSync(owner), ['app'])
})

test('a backup that could not be put back is named also when the run stops meanwhile, or another repo failed first', async t => {
  const { dir, store } = openStore(t)
  const { options, publish } = origin(dir)
  const project = makeProject(store)
  const root = projectReposDir(dir, project.id)
  const owner = join(root, 'acme')
  const checkout = join(owner, 'app')
  const sync = () => cloneGithubRepos(['acme/app'], root, undefined, options)
  const backup = () =>
    join(
      owner,
      readdirSync(owner).find(name => name.startsWith('.old-app-'))!,
    )
  await sync()
  publish('version 2\n')

  const run = makeRun(store, project.id)
  const stop = new AbortController()
  const stopped = withFailingRename(
    t,
    checkout,
    () => {
      stop.abort(new Error('run paused'))
      return true
    },
    () =>
      syncLinkedReposAtScanStart(
        store,
        { id: run.id, projectId: project.id },
        {
          ...{ env: {}, hasCredential: () => true, syncOptions: options, signal: stop.signal },
          shownError: (error, max) => shownRunError(store, store.run(run.id), error, max),
        },
      ),
  )
  await assert.rejects(stopped, /run paused/)
  const told = store.client
    .prepare(`SELECT message FROM events WHERE run_id = ? AND kind = 'repo.scan_sync_warning'`)
    .all(run.id) as { message: string }[]
  assert.equal(told.length, 1, 'the stopped run says where the last copy is')
  assert.ok(told[0]!.message.includes(backup()))

  await sync()
  publish('version 3\n')
  const both = withFailingRename(
    t,
    checkout,
    () => true,
    () =>
      cloneGithubRepos(['acme/none', 'acme/app'], root, undefined, {
        ...options,
        continueOnError: true,
      }),
  )
  await assert.rejects(both, (error: Error) => {
    assert.match(error.message, /acme\/none/)
    assert.ok(error.message.includes(backup()), error.message)
    return true
  })
})

test('unlinking a repo removes its own leftovers first, and never the last copy of another repo', async t => {
  const { dir, store } = openStore(t)
  const project = makeProject(store)
  const owner = join(projectReposDir(dir, project.id), 'acme')
  const unlink = () => unlinkProjectMountedRepoLocked(dir, project.id, 'acme/app')
  const other = put(join(owner, `.old-app-two-${randomUUID()}`, 'index.ts'))
  const own = put(join(owner, `.old-app-${randomUUID()}`, 'index.ts'))
  const checkout = put(join(owner, 'app', 'index.ts'))

  chmodSync(dirname(own), 0o500)
  await assert.rejects(unlink, /EACCES/)
  assert.equal(
    existsSync(checkout),
    true,
    'the repo stays listed, so that it can be unlinked again',
  )

  chmodSync(dirname(own), 0o700)
  assert.deepEqual(await unlink(), { unlinked: true, fullName: 'acme/app' })
  assert.equal(existsSync(checkout) || existsSync(own), false)
  assert.equal(existsSync(other), true)
})
