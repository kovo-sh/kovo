import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { cp } from 'node:fs/promises'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { Store } from '../src/server/store.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const SYNC = join(REPO, 'scripts/kovo-pool-sync.mjs')
const JOIN = join(REPO, 'scripts/pool-join.sh')
const BLIND = 'frozen-blind-targets.json'
const CORPUS = 'oss-corpus-manifest.json'
const BLIND_BYTES = '{"targets":["fixture/sealed"]}\n'
const CORPUS_BYTES =
  '{"schema":"kovo.oss-corpus-manifest/v1","repos":{"fixture/corpus":{"cohort":"train"}}}\n'
const OLD_BYTES = '{"schema":"kovo.oss-corpus-manifest/v1","repos":{}}\n'
const NODES = ['w1', 'w2']

interface SyncReport {
  exitCode: number
  warnings: string[]
  local: { creds: Record<string, string> }
  nodes: Array<{
    node: string
    status: string
    creds: Record<string, { state: string; detail: string | null }>
  }>
}

interface PoolSyncModule {
  parseArgs(argv: string[]): unknown
  poolSync(opts: unknown, deps: { env: NodeJS.ProcessEnv }): Promise<SyncReport>
}
/**
 * The sync runs in-process through the exported `poolSync` (the CLI's `main` is parseArgs -> poolSync -> JSON): a node
 * cold start per sync was the slow part of every case on a loaded runner. Every path it reads comes from the passed
 * `env` (HOME, KOVO_* dirs, KOVO_SSH_BIN), so the fixture stays hermetic; the pool-join case keeps the real CLI.
 */
const { parseArgs, poolSync } = (await import(pathToFileURL(SYNC).href)) as PoolSyncModule

/** What a fixture needs from its owner: teardown of its private tree. */
interface FixtureOwner {
  after(fn: () => unknown): void
}

const tempRoot = () => mkdtempSync(join(tmpdir(), 'kovo-pool-manifests-'))

/** Every path and env var derives from `root`, so a copied fixture tree runs unchanged under its new root. */
function layout(root: string) {
  const home = join(root, 'coordinator')
  const bin = join(root, 'bin')
  const localState = join(home, '.config/kovo')
  const pool = join(root, 'pool.json')
  const repo = join(root, 'repo')
  const foundry = join(root, 'foundry')
  const label = join(root, 'label')
  const log = join(root, 'state-file-argv')
  const env = {
    HOME: home,
    PATH: `${bin}:${process.env.PATH}`,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'qa',
    GIT_AUTHOR_EMAIL: 'qa@example.invalid',
    GIT_COMMITTER_NAME: 'qa',
    GIT_COMMITTER_EMAIL: 'qa@example.invalid',
    KOVO_DATA_DIR: join(home, 'guardian-data'),
    KOVO_STATE_DIR: join(root, 'override-state'),
    KOVO_POOL_CONFIG: pool,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: '/bin/false',
    KOVO_CYBER_ENV_FILE: join(root, 'missing.env'),
    FAKE_POOL_ROOT: root,
    // The gate runner's compile cache (when set) keeps every spawned sync and remote creds program warm.
    ...(process.env.NODE_COMPILE_CACHE
      ? { NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE }
      : {}),
  }
  const remoteState = (node: string) => join(root, node, '.config/kovo')
  return { bin, env, repo, foundry, pool, label, log, localState, remoteState }
}

function fixture(root: string) {
  const { env, repo, foundry, pool, log, localState, remoteState } = layout(root)
  const sync = async (args: string[] = [], extraEnv = {}) => {
    const opts = parseArgs(['--with-creds', '--json', ...args])
    const result = await poolSync(opts, {
      env: { ...env, KOVO_SYNC_REPO: repo, KOVO_FOUNDRY_DIR: foundry, ...extraEnv },
    })
    // The CLI's own channels: the JSON report on stdout, each warning on stderr, the exit code as status.
    return {
      status: result.exitCode,
      stdout: JSON.stringify(result),
      warnings: result.warnings,
      result,
    }
  }
  return { sync, env, repo, foundry, pool, log, localState, remoteState }
}

/** One-time setup (git repos, worker clones, Stores, shims) shared by every case through `copyFixture`. */
function seedFixture(root: string) {
  const { bin, env, repo, foundry, pool, label, localState } = layout(root)
  const git = (dir: string, ...args: string[]) =>
    execFileSync('git', ['-C', dir, ...args], { env, encoding: 'utf8' }).trim()
  const seed = (dir: string) => {
    mkdirSync(join(dir, 'worker'), { recursive: true })
    git(dir, 'init', '-qb', 'main')
    writeFileSync(join(dir, 'worker/fixture.txt'), 'worker\n')
    git(dir, 'add', '-A')
    git(dir, 'update-ref', 'HEAD', git(dir, 'commit-tree', git(dir, 'write-tree'), '-m', 'fixture'))
  }
  const writeExec = (name: string, script: string[]) =>
    writeFileSync(join(bin, name), ['#!/bin/sh', ...script, ''].join('\n'), { mode: 0o755 })

  mkdirSync(bin)
  mkdirSync(localState, { recursive: true })
  writeFileSync(join(localState, BLIND), BLIND_BYTES, { mode: 0o600 })
  writeFileSync(join(localState, CORPUS), CORPUS_BYTES, { mode: 0o600 })
  writeFileSync(pool, JSON.stringify({ nodes: ['local', ...NODES] }))
  seed(repo)
  seed(foundry)
  writeFileSync(label, `${git(repo, 'rev-parse', 'HEAD:worker')}\n`)
  new Store(env.KOVO_DATA_DIR, { autoRecover: false }).close()
  for (const node of NODES) {
    const lab = join(root, node, 'guardian-lab')
    mkdirSync(lab, { recursive: true })
    git(lab, 'clone', '-q', '--no-checkout', repo, 'repo')
    git(lab, 'clone', '-q', '--no-checkout', foundry, 'foundry')
    symlinkSync(join(REPO, 'src'), join(lab, 'repo/src'))
    new Store(join(root, node, 'guardian-data'), { autoRecover: false }).close()
  }
  writeExec('docker', [
    'case "$1" in info) exit 0 ;; image) exec cat "$FAKE_POOL_ROOT/label" ;; esac',
    'exit 1',
  ])
  // Run the manifest commands under each worker's HOME. The onboarding shim supplies machine prerequisites.
  writeExec('ssh', [
    // The runtime smoke (kovo-runtime-smoke --host) ssh-es without `--`: answer its verdict first.
    `case "$*" in *kovo-runtime-smoke.mts*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;; esac`,
    'while [ "$#" -gt 0 ] && [ "$1" != -- ]; do shift; done',
    'node=$2; shift 2',
    '[ "$#" -gt 0 ] || exit 0',
    'export HOME="$FAKE_POOL_ROOT/$node"',
    'case "$1" in',
    '  *pool-join:preflight*)',
    "    printf '%s\\n' cpus=96 ram_kb=100000000 docker=ok node=v99.0.0 git=2.50.0 rsync=ok claude=ok qemu=ok " +
      'linger=yes kvm=rw npmrc=ok uvtoml=ok cow=reflink; exit 0 ;;',
    '  *pool-join:deps*) printf "npm=skip\\nworker_npm=skip\\nimage=fresh\\nworker_hash=%s\\n" "$(cat "$FAKE_POOL_ROOT/label")"; exit 0 ;;',
    '  *ms-playwright*) exit 0 ;;',
    `  *preflight-node-capabilities.ts*) echo '{"ok":true,"codes":[]}'; exit 0 ;;`,
    '  *FROZEN_BLIND_TARGETS=*|*OSS_CORPUS_MANIFEST=*)',
    '    printf "%s\\n" "$1" >>"$FAKE_POOL_ROOT/state-file-argv"',
    '    case "$node:$1" in',
    '      "${TRUNCATE_NODE:-}:"*base64*OSS_CORPUS_MANIFEST=*) head -c 4 | sh -c "$1"; exit $? ;;',
    '    esac ;;',
    'esac',
    'exec sh -c "$1"',
  ])
}

/** A private copy of a seeded tree: the async copy keeps sibling cases' event loop free while it runs. */
async function copyFixture(t: FixtureOwner, template: string) {
  const root = tempRoot()
  t.after(() => rmSync(root, { recursive: true, force: true }))
  await cp(template, root, { recursive: true, verbatimSymlinks: true, preserveTimestamps: true })
  return fixture(root)
}

// No fixed per-case cap: every sync forks the ssh shim per remote step (it really runs the remote scripts), so its
// wall time is process-bound and scales with host load; the runner's own case budget is the clock.
describe('pool manifest sync', { concurrency: 3 }, () => {
  // Seeded once per file: `fresh` is the untouched fixture and `synced` is `fresh` after one full sync, so no case
  // pays for git seeding and each case runs at most two in-process syncs.
  let fresh = ''
  let synced = ''
  after(() => {
    for (const root of [synced, fresh]) if (root) rmSync(root, { recursive: true, force: true })
  })
  before(async () => {
    fresh = tempRoot()
    synced = tempRoot()
    seedFixture(fresh)
    await cp(fresh, synced, { recursive: true, verbatimSymlinks: true, preserveTimestamps: true })
    const first = await fixture(synced).sync()
    assert.equal(first.status, 0, first.stdout)
  })

  test('pool sync check reports drift and the first sync repairs both manifests across workers', async t => {
    const { sync, log, remoteState } = await copyFixture(t, fresh)
    const w1 = remoteState('w1')
    const w2 = remoteState('w2')
    mkdirSync(w2, { recursive: true })
    for (const [file, bytes] of [
      [BLIND, BLIND_BYTES],
      [CORPUS, CORPUS_BYTES],
    ]) {
      writeFileSync(join(w2, file), bytes)
      chmodSync(join(w2, file), 0o644)
    }

    const check = await sync(['--check'])
    assert.equal(check.status, 1)
    for (const key of ['frozenBlindTargets', 'ossCorpusManifest']) {
      assert.equal(check.result.local.creds[key], 'present')
      assert.deepEqual(
        check.result.nodes.map(n => n.creds[key]),
        [
          { state: 'missing', detail: 'missing' },
          { state: 'drift', detail: 'mode' },
        ],
      )
    }
    assert.equal(existsSync(w1), false)
    assert.equal(statSync(join(w2, BLIND)).mode & 0o777, 0o644)
    assert.equal(statSync(join(w2, CORPUS)).mode & 0o777, 0o644)
    assert.doesNotMatch(readFileSync(log, 'utf8'), /base64 -d/)

    const first = await sync()
    assert.equal(first.status, 0, first.stdout)
    for (const node of first.result.nodes) {
      for (const key of ['frozenBlindTargets', 'ossCorpusManifest'])
        assert.equal(node.creds[key].state, 'synced')
      for (const [file, bytes] of [
        [BLIND, BLIND_BYTES],
        [CORPUS, CORPUS_BYTES],
      ]) {
        const path = join(remoteState(node.node), file)
        assert.equal(readFileSync(path, 'utf8'), bytes)
        assert.equal(statSync(path).mode & 0o777, 0o600)
      }
    }
    assert.equal(statSync(w1).mode & 0o777, 0o700)
    for (const bytes of [BLIND_BYTES, CORPUS_BYTES]) {
      for (const output of [first.stdout, first.warnings.join('\n'), readFileSync(log, 'utf8')]) {
        assert.equal(output.includes(bytes.trim()), false)
        assert.equal(output.includes(Buffer.from(bytes).toString('base64')), false)
      }
    }
  })

  // Split from the check+first-sync case and started from the `synced` tree (its first sync runs in `before`).
  test('a truncated manifest write keeps the old file and the retry converges', async t => {
    const { sync, remoteState } = await copyFixture(t, synced)
    const w1 = remoteState('w1')
    const w2 = remoteState('w2')

    const corpus = join(w1, CORPUS)
    const convergedInode = statSync(join(w2, CORPUS)).ino
    writeFileSync(corpus, OLD_BYTES)
    const oldInode = statSync(corpus).ino
    const truncated = await sync([], { TRUNCATE_NODE: 'w1' })
    assert.equal(truncated.status, 1)
    assert.equal(truncated.result.nodes[0].creds.ossCorpusManifest.state, 'error')
    assert.equal(readFileSync(corpus, 'utf8'), OLD_BYTES)
    assert.equal(statSync(corpus).ino, oldInode)
    assert.deepEqual(readdirSync(w1).sort(), [BLIND, CORPUS])

    const retry = await sync()
    assert.equal(retry.status, 0, retry.stdout)
    assert.equal(readFileSync(corpus, 'utf8'), CORPUS_BYTES)
    assert.notEqual(statSync(corpus).ino, oldInode)
    assert.equal(retry.result.nodes[1].status, 'converged')
    assert.deepEqual(retry.result.nodes[1].creds.frozenBlindTargets, {
      state: 'ok',
      detail: null,
    })
    assert.equal(statSync(join(w2, CORPUS)).ino, convergedInode)
  })

  test('absent coordinator manifests leave the worker copies intact', async t => {
    const { sync, localState, remoteState, log } = await copyFixture(t, fresh)
    rmSync(localState, { recursive: true })
    const w1 = remoteState('w1')
    mkdirSync(w1, { recursive: true })
    writeFileSync(join(w1, CORPUS), OLD_BYTES, { mode: 0o600 })
    const absent = await sync()
    assert.equal(absent.status, 0, absent.stdout)
    for (const [key, name] of [
      ['frozenBlindTargets', BLIND],
      ['ossCorpusManifest', CORPUS],
    ]) {
      assert.equal(absent.result.local.creds[key], 'absent')
      assert.ok(
        absent.warnings.some(w => w.includes(`coordinator ${name} missing`)),
        absent.stdout,
      )
      for (const node of absent.result.nodes) assert.equal(node.creds[key].state, 'skip')
    }
    assert.equal(existsSync(log), false)
    assert.equal(readFileSync(join(w1, CORPUS), 'utf8'), OLD_BYTES)
  })

  // The one real-process case (bash pool-join.sh -> node kovo-pool-sync.mjs): its children are bound by t.signal.
  test('pool join with credentials syncs both manifests before registration', async t => {
    const { env, repo, foundry, pool, remoteState } = await copyFixture(t, fresh)
    const r = await spawnAsync(
      t,
      'bash',
      [
        JOIN,
        'w1',
        '--with-creds',
        '--repo-dir',
        basename(repo),
        '--foundry-dir',
        basename(foundry),
        '--pool-config',
        pool,
      ],
      { cwd: dirname(repo), env, signal: t.signal },
    )
    assert.equal(r.status, 0, r.stdout + r.stderr)
    assert.match(r.stdout, /CREDS node=w1 status=synced[\s\S]*REGISTER [\s\S]*READY node=w1/)
    for (const [file, bytes] of [
      [BLIND, BLIND_BYTES],
      [CORPUS, CORPUS_BYTES],
    ]) {
      const path = join(remoteState('w1'), file)
      assert.equal(readFileSync(path, 'utf8'), bytes)
      assert.equal(statSync(path).mode & 0o777, 0o600)
    }
    assert.equal(existsSync(remoteState('w2')), false)
  })
})
