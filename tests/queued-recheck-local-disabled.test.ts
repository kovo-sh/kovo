/**
 * Queued-ticket recheck with the pool registry disabling `local` (scripts/lib/merge-train-queued-recheck.mts, spawned
 * for real over the real pool-scheduler.mjs with loopback ssh / scp shims): only git plumbing runs on the merge host;
 * check-clones + check-oxfmt-changed run as ONE remote-exec batch on the picked node, whose per-ticket frames settle
 * the queue here. With no node placed, every ticket needing the static checks is UNPLACED: it stays queued, the CLI
 * exits 0 (the train never waits), and no check ran anywhere. A plumbing-only conflict still settles locally.
 */
import { after, before, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { probeFixture, IDLE_PROBE } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const q = await import(pathToFileURL(join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href)
const CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queued-recheck.mts')
const NODE = 'kovo-worker-1'
const COPIED = [
  'scripts/check-clones.ts',
  'scripts/lib/path-aliases.ts',
  'scripts/path-moves.json',
  'scripts/check-oxfmt-changed.mjs',
  '.oxfmtrc.json',
]
const slugHelper = (name: string) =>
  [
    `export function ${name}(raw: string): string {`,
    '  const cleaned = raw.trim()',
    '  const folded = cleaned.toLowerCase()',
    "  const words = folded.split(' ')",
    "  return words.join('_')",
    '}',
    '',
  ].join('\n')

const dir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-recheck-local-off-'))
const repo = join(dir, 'repo')
const remoteHome = join(dir, 'remote-home')
const bin = join(dir, 'bin')
const nodeLog = join(dir, 'node-shim.log')
const gitEnv = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const shas: Record<string, string> = {}

function git(cwd: string, ...args: string[]): string {
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...gitEnv } })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

function commit(files: Record<string, string>, msg: string): string {
  for (const [f, body] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    writeFileSync(join(repo, f), body)
  }
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', msg)
  return git(repo, 'rev-parse', 'HEAD')
}

function branch(name: string, files: Record<string, string>): void {
  git(repo, 'checkout', '-q', '-b', name, 'base')
  shas[name] = commit(files, name)
  git(repo, 'checkout', '-q', 'main')
}

/** ssh runs the script here as the node (HOME = its checkout's home); probes come from KOVO_POOL_PROBE_FIXTURE. */
function writeShims(): void {
  rmSync(bin, { recursive: true, force: true })
  mkdirSync(bin)
  const strip =
    'while [[ $# -gt 0 ]]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const shims: Record<string, string> = {
    ssh: [
      '#!/usr/bin/env bash',
      'set -euo pipefail',
      strip,
      'shift; SCRIPT="$*"',
      `HOME=${JSON.stringify(remoteHome)} /bin/sh -c "$SCRIPT"`,
      '',
    ].join('\n'),
    scp: ['#!/usr/bin/env bash', 'set -euo pipefail', strip, 'cp "${1#*:}" "${2#*:}"', ''].join(
      '\n',
    ),
    // The node's `node`: records where each check ran, then runs it for real.
    node: `#!/bin/sh\necho "$PWD $*" >> ${JSON.stringify(nodeLog)}\nexec ${JSON.stringify(process.execPath)} "$@"\n`,
  }
  for (const [name, body] of Object.entries(shims)) {
    writeFileSync(join(bin, name), body)
    chmodSync(join(bin, name), 0o755)
  }
}

type Entry = { branch: string; state: string; status: string | null; reason?: string }

function recheck(probeOk: boolean, tag: string) {
  writeShims()
  rmSync(nodeLog, { force: true })
  const queue = join(dir, 'state', `${tag}-queue.json`)
  for (const b of Object.keys(shas)) q.enqueueBranch({ branch: b, sha: shas[b] }, { file: queue })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...gitEnv,
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }]),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: probeOk ? IDLE_PROBE : null }),
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_STATE_DIR: join(dir, `${tag}-kovo-state`),
    KOVO_POOL_LEASES_PATH: join(dir, `${tag}-pool-leases.json`),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    KOVO_TMPDIR: join(dir, 'kovo-tmp'),
    PATH: `${bin}:${process.env.PATH}`,
  }
  for (const k of ['CI', 'KOVO_POOL_OFF', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'])
    delete env[k]
  const r = spawnSync(process.execPath, [CLI, '--repo', repo, '--base', 'main', '--queue', queue], {
    cwd: repo,
    encoding: 'utf8',
    env,
    timeout: 90_000,
  })
  const ticket = (b: string): Entry => q.readQueue(queue).entries.find((e: Entry) => e.branch === b)
  const ran = existsSync(nodeLog) ? readFileSync(nodeLog, 'utf8').trim().split('\n') : []
  return { r, ticket, ran, out: `${r.stdout}\n${r.stderr}` }
}

before(() => {
  mkdirSync(repo, { recursive: true })
  for (const f of COPIED) {
    mkdirSync(dirname(join(repo, f)), { recursive: true })
    copyFileSync(join(ROOT, f), join(repo, f))
  }
  const deps = realpathSync(join(ROOT, 'node_modules'))
  symlinkSync(deps, join(repo, 'node_modules'))
  git(repo, 'init', '-q', '-b', 'main')
  const baseline = { version: 1, dir: 'src/server', minLines: 6, groups: [] }
  commit(
    {
      '.gitignore': '/node_modules\n',
      'scripts/clone-baseline.json': `${JSON.stringify({ ...baseline, ticketedSafetyPrimitiveDebt: [] }, null, 2)}\n`,
      'src/server/shared.ts': "export const shared = 'base'\n",
    },
    'base',
  )
  git(repo, 'branch', 'base')
  branch('agents/clean', { 'src/server/clean.ts': 'export const clean = 2\n' })
  branch('agents/clone', { 'src/server/dup.ts': slugHelper('slugWords') })
  branch('agents/conflict', { 'src/server/shared.ts': "export const shared = 'branch'\n" })
  commit(
    {
      'src/server/helper.ts': slugHelper('foldWords'),
      'src/server/shared.ts': "export const shared = 'main'\n",
    },
    'sibling landed',
  )
  // The node's own checkout (at the landed tip, deps linked); the merged trees arrive as --extra-ref commits.
  const nodeRepo = join(remoteHome, 'guardian-lab', 'repo')
  mkdirSync(dirname(nodeRepo), { recursive: true })
  git(dir, 'clone', '-q', repo, nodeRepo)
  symlinkSync(deps, join(nodeRepo, 'node_modules'))
})

after(() => rmSync(dir, { recursive: true, force: true }))

test('local disabled + a placed node: the static checks run there in one batch; verdicts settle here', () => {
  const { r, ticket, ran, out } = recheck(true, 'remote')
  assert.equal(r.status, 0, out)
  assert.match(r.stdout, /clean=1 failed=2 skipped=0 error=0 unplaced=0 ran_on=kovo-worker-1/, out)
  assert.match(r.stdout, /QUEUED_RECHECK CLEAN branch=agents\/clean /)
  assert.equal(ticket('agents/clean').state, 'queued')
  const clone = ticket('agents/clone')
  assert.equal(clone.status, 'STATIC_COLLISION', out)
  assert.match(String(clone.reason), /new clone group .*src\/server\/dup\.ts/)
  assert.equal(ticket('agents/conflict').status, 'CONFLICT_DEFERRED')
  const checks = ran.filter(l => l.includes('scripts/check-clones.ts'))
  assert.ok(checks.length >= 2, `check-clones never ran on the node:\n${ran.join('\n')}\n${out}`)
  for (const line of ran.filter(l => l.includes('scripts/check-'))) {
    const cwd = line.split(' ')[0]!
    assert.ok(
      cwd.includes('kovo-remote-'),
      `a check ran outside the node's remote-exec worktree: ${line}`,
    )
    assert.ok(!cwd.startsWith(repo), `a check ran in the merge host checkout: ${line}`)
  }
  assert.ok(
    ran.some(l => l.includes('check-oxfmt-changed.mjs')),
    ran.join('\n'),
  )
  assert.equal(git(repo, 'worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
  assert.deepEqual(
    JSON.parse(readFileSync(join(dir, 'remote-pool-leases.json'), 'utf8')).leases,
    [],
  )
})

test('local disabled + no node placed: UNPLACED, tickets stay queued, exit 0, no check ran anywhere', () => {
  const { r, ticket, ran, out } = recheck(false, 'unplaced')
  assert.equal(r.status, 0, out)
  assert.match(r.stdout, /clean=0 failed=1 skipped=0 error=0 unplaced=2 ran_on=unplaced/, out)
  assert.match(r.stdout, /QUEUED_RECHECK UNPLACED branch=agents\/clone sha=\w+ pick: /)
  for (const b of ['agents/clean', 'agents/clone']) {
    assert.equal(ticket(b).state, 'queued', b)
    assert.equal(ticket(b).status, null, b)
  }
  assert.equal(ticket('agents/conflict').status, 'CONFLICT_DEFERRED', 'git plumbing still settles')
  assert.deepEqual(ran, [], 'no node process ran on any host')
  assert.equal(git(repo, 'worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})
