/**
 * DooD (Compose) scratch custody, Rung 1 (<5s, loopback filesystem only, no Docker):
 *
 * - `kovo.repoExec` mounts resolve through `resolveDoodMountArg`: with `KOVO_WORKER_SCRATCH_VOLUME` every `--mount` is a
 *   `type=volume,...,volume-subpath=` of the scratch volume and no source is a container-local `/tmp` path (exit 125);
 * - the run scratch root is DooD-aware (`<containerScratchDir>/runs/<runId>`), so a sticky workspace persists;
 * - a released sticky workspace widens its scratch for the host while the container is still up;
 * - the orphan sweep surfaces EACCES instead of silently skipping a worker-owned `0o000` tree.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  execInPatchedRepo,
  type RepoExecDocker,
  type RepoExecEgress,
} from '../src/server/remediation/repo-exec.ts'
import {
  prepareStickyScratchDir,
  resolveRunScratchParent,
  resolveRunScratchRoot,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { sweepStaleTree } from '../src/server/storage/storage-maintenance-orphans.ts'

const RUN_ID = 'run_dood_scratch_0001'
const VOLUME = 'kovo-scratch'

let base = ''
let containerScratch = ''
let doodEnv: NodeJS.ProcessEnv = {}
beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dood-')))
  containerScratch = join(base, 'scratch')
  doodEnv = { KOVO_WORKER_SCRATCH_VOLUME: VOLUME, KOVO_CONTAINER_SCRATCH_DIR: containerScratch }
})
afterEach(() => rmSync(base, { recursive: true, force: true }))

function makeRepo(files: Record<string, string>): string {
  const repo = join(base, 'repo')
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(join(repo, rel, '..'), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  return repo
}

/** `volume-subpath=<rel>` → the server-side path inside `KOVO_CONTAINER_SCRATCH_DIR` the sibling would see. */
function subpathDir(mount: string): string {
  const rel = /volume-subpath=([^,]+)/.exec(mount)?.[1]
  assert.ok(rel, `volume-subpath mount expected: ${mount}`)
  return join(containerScratch, rel)
}

test('repoExec DooD: every mount is a scratch-volume subpath, never a raw /tmp bind', async () => {
  const repo = makeRepo({
    'package.json': JSON.stringify({ name: 'app', version: '1.0.0' }),
    'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: {} }),
    'test.js': 'process.exit(0)\n',
  })
  const mounts: string[] = []
  const docker: RepoExecDocker = async args => {
    const own = args.flatMap((a, i) => (a === '--mount' ? [args[i + 1]!] : []))
    mounts.push(...own)
    // Phase 1 installs into the staged `/work` (the egress run is the only one with a `/kovo-egress` mount).
    if (own.some(m => m.includes('target=/kovo-egress'))) {
      const work = own.find(m => m.includes('target=/work'))!
      mkdirSync(join(subpathDir(work), 'node_modules', 'left'), { recursive: true })
      writeFileSync(join(subpathDir(work), 'node_modules', 'left', 'index.js'), '')
    }
    return { exitCode: 0, stdout: 'ok', stderr: '', outputTruncated: false }
  }
  const egressDirs: string[] = []
  const egress: RepoExecEgress = async socketDir => {
    egressDirs.push(socketDir)
    return { socketDir, denials: [], close: async () => {} }
  }
  const res = await execInPatchedRepo({
    repoDir: repo,
    command: 'node test.js',
    image: 'kovo-toolchain:test',
    cacheDir: join(base, 'cache'),
    registryPolicy: 'allow_public',
    docker,
    egress,
    env: doodEnv,
  })
  assert.equal(res.status, 'passed', JSON.stringify(res))
  assert.equal(res.tier, 'registry_deps')
  assert.ok(mounts.length >= 3, 'phase-1 work + egress and phase-2 work mounts')
  for (const mount of mounts) {
    assert.match(
      mount,
      new RegExp(`^type=volume,source=${VOLUME},target=/[a-z-]+,volume-subpath=repo-exec-`),
    )
    assert.ok(!mount.includes('source=/'), `no host-path source in DooD mode: ${mount}`)
  }
  assert.ok(
    mounts.some(m =>
      /target=\/kovo-egress,volume-subpath=repo-exec-[^/]+\/egress,readonly$/.test(m),
    ),
  )
  assert.equal(egressDirs.length, 1)
  assert.ok(egressDirs[0]!.startsWith(`${containerScratch}/repo-exec-`))
  // The per-call session dir (work + egress + phase1) is removed after the run.
  assert.deepEqual(readdirSync(containerScratch), [])
})

test('run scratch root is DooD-aware: <containerScratchDir>/runs/<runId> persists a sticky workspace', () => {
  const dataDir = join(base, 'data')
  assert.equal(resolveRunScratchRoot(dataDir, RUN_ID, {}), join(dataDir, 'scratch', RUN_ID))
  assert.equal(resolveRunScratchParent(dataDir, doodEnv), join(containerScratch, 'runs'))
  const runRoot = resolveRunScratchRoot(dataDir, RUN_ID, doodEnv)
  assert.equal(runRoot, join(containerScratch, 'runs', RUN_ID))
  assert.equal(resolveRunScratchRoot(dataDir, '../escape', doodEnv), null)
  const sticky = prepareStickyScratchDir(doodEnv, runRoot!)
  assert.equal(sticky.persistent, true)
  assert.ok(sticky.scratchDir.startsWith(`${runRoot}/ws-`))
  writeFileSync(join(sticky.scratchDir, 'board.md'), '# board\n')
  sticky.cleanup()
  assert.ok(existsSync(join(sticky.scratchDir, 'board.md')), 'board.md survives release')
})

test('sticky workspace release widens its scratch for the host before dropping the container', async () => {
  const commands: string[] = []
  const released: boolean[] = []
  const session = {
    shellExec: async (req: { command: string }) => {
      commands.push(req.command)
      return { exitCode: 0, stdout: '', stderr: '', truncated: false as const }
    },
  }
  const counters: string[] = []
  const sandbox = createSeamSandbox({
    timeline: UNRECORDED_TURN0,
    leaseMode: 'sticky_workspace',
    pool: {
      acquire: async () =>
        ({ session, release: async (broken: boolean) => void released.push(broken) }) as never,
    },
    bump: name => void counters.push(name),
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), RUN_ID, {}),
  })
  const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
  await ws.sandbox.execBash({ command: 'mktemp -d' })
  await ws.release()
  await sandbox.dispose()
  assert.equal(commands.length, 2)
  assert.equal(commands[0], 'mktemp -d')
  assert.match(commands[1]!, /find \/kovo-scratch .*-user "\$u" -exec chmod u\+rwX,g\+rwX \{\} \+$/)
  assert.doesNotMatch(commands[1]!, /chmod -R/)
  assert.deepEqual(released, [false])
  assert.ok(!counters.includes('workspace.scratch_chmod_failed'))
})

test('sweepStaleTree surfaces a non-zero scratchEacces on a 0o000 worker-owned dir', t => {
  if (process.getuid?.() === 0) return t.skip('root bypasses directory permission bits')
  const root = join(base, 'sweep')
  const locked = join(root, 'ws-locked')
  mkdirSync(locked, { recursive: true })
  writeFileSync(join(locked, 'spill.txt'), 'x')
  chmodSync(locked, 0o000)
  try {
    const swept = sweepStaleTree(root, Date.now() + 60_000, { removeRootIfEmpty: false })
    assert.ok(swept.scratchEacces > 0, JSON.stringify(swept))
  } finally {
    chmodSync(locked, 0o700)
  }
  const clean = sweepStaleTree(root, Date.now() + 60_000, { removeRootIfEmpty: false })
  assert.equal(clean.scratchEacces, 0)
  assert.equal(clean.filesDeleted, 1)
})
