/**
 * The rules every pool-op.mts operation shares: an answer belongs to its question (operation, code, working tree,
 * request), a checkout without the installed packages gives none, and the kernel operations get a whole check's time.
 * The node half runs as a real process; the pool scheduler is replaced at its process edge.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { behaviouralKernelFiles } from '../scripts/lib/kernel-review-staleness.mts'
import { gateSessionFindings } from '../scripts/lib/kernel-review-repro-gate-cli.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from '../scripts/lib/merge-train-kernel-review.mts'
import { packJson, POOL_OP_ANSWER, unpackJson } from '../scripts/lib/pool-op-wire.mts'
import type { PoolOpReply } from '../scripts/lib/pool-op-wire.mts'
import { poolOpPorts, runPoolOp } from '../scripts/lib/pool-op.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import { answering } from './helpers/pool-op-reply.ts'

const ROOT = resolve(import.meta.dirname, '..')
const root = realpathSync(mkdtempSync(join(tmpdir(), 'pool-op-bound-')))
after(() => rmSync(root, { recursive: true, force: true }))
const repo = join(root, 'repo')
mkdirSync(repo)
const ident = ['-c', 'user.name=t', '-c', 'user.email=t@t']
const git = (...args: string[]) =>
  execFileSync('git', ['-C', repo, ...ident, ...args], { encoding: 'utf8' }).trim()
const commit = (file: string, text: string) => {
  mkdirSync(join(repo, file, '..'), { recursive: true })
  writeFileSync(join(repo, file), text)
  git('add', '-Af')
  git('commit', '-qm', file)
  return git('rev-parse', 'HEAD')
}
git('init', '-q', '-b', 'main')
const first = commit('a.ts', 'export const a = [1, 2, 3, 4]\n')
const ownPackages = commit('node_modules/zod/index.js', '\n')
git('rm', '-rq', 'node_modules')
git('commit', '-qm', 'without them')
const main = git('rev-parse', 'main')

const env = {
  ...process.env,
  KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }, 'n1'] }),
  KOVO_POOL_REMOTE: undefined,
  KOVO_ALLOW_LOCAL_HEAVY: undefined,
}
const portsOf = (scheduler: SchedulerSpawn) => ({ ...poolOpPorts(env), say: () => {}, scheduler })

test('an answer to any other question is no verdict', () => {
  const ask = (forge: Partial<PoolOpReply>) =>
    runPoolOp<number>(
      {
        label: 'op',
        script: 'scripts/lib/some-op.mts',
        input: { head: main },
        repo,
        tree: { commit: first },
        refs: [],
        waitForCapacity: false,
        here: () => assert.fail('this host is parked'),
        decode: v => (typeof v === 'number' ? v : null),
      },
      portsOf(answering(7, forge)),
    )
  assert.deepEqual(ask({}), { kind: 'answered', value: 7 })
  const forged: Partial<PoolOpReply>[] = [
    { script: 'scripts/lib/other-op.mts' },
    { code: first },
    { tree: main },
    { tree: null },
    { question: 'f'.repeat(64) },
  ]
  for (const forge of forged) {
    const r = ask(forge)
    assert.equal(r.kind, 'no_verdict', JSON.stringify(forge))
    assert.match(r.kind === 'no_verdict' ? r.reason : '', /answered another /)
  }
})

test('the two kernel operations run under the time of a whole kernel check', () => {
  const limits: number[] = []
  const seen = (value: unknown) => portsOf(answering(value, {}, ms => limits.push(ms)))
  const range = { repoRoot: repo, base: first, head: main }
  const files = behaviouralKernelFiles(range, ['a.ts'], seen({ kind: 'files', files: [] }))
  assert.deepEqual(files, [])
  const gated = gateSessionFindings(
    { approved: true, findings: [{}], worktree: repo, base: first, logDir: join(root, 'log') },
    { env, spawnSync },
    seen({ blocking: [], notes: [], scripts: {} }),
  )
  assert.equal(gated.kind, 'gated')
  assert.deepEqual(limits, [KERNEL_REVIEW_CHILD_TIMEOUT_MS, KERNEL_REVIEW_CHILD_TIMEOUT_MS])
})

/** `file-kinds-op.mts` as a node runs it, in `repo`; the script itself loads its packages from its own checkout. */
function onNode(tree: string | null) {
  const packed = packJson({ tree, input: ['a.ts'] })
  const op = join(ROOT, 'scripts/lib/file-kinds-op.mts')
  const r = spawnSync(process.execPath, [op, packed], {
    cwd: repo,
    encoding: 'utf8',
    env: { ...process.env, KOVO_TMPDIR: root },
  })
  const line = r.stdout.split('\n').find(l => l.startsWith(POOL_OP_ANSWER))
  const reply = line && (unpackJson(line.slice(POOL_OP_ANSWER.length)) as PoolOpReply)
  return { status: r.status, stderr: r.stderr, reply }
}

test('a checkout without the installed packages gives no answer', () => {
  for (const tree of [null, first]) {
    const bare = onNode(tree)
    assert.deepEqual([bare.status, bare.reply], [1, undefined])
    assert.match(bare.stderr, /has no node_modules: no answer/)
  }
  symlinkSync(realpathSync(join(ROOT, 'node_modules')), join(repo, 'node_modules'))
  const linked = onNode(first)
  assert.equal(linked.status, 0, linked.stderr)
  assert.ok(linked.reply)
  assert.deepEqual(
    [linked.reply.code, linked.reply.tree, linked.reply.value],
    [main, first, ['code-module']],
  )
  // A commit that brings a node_modules of its own is not read with the installed packages.
  const own = onNode(ownPackages)
  assert.deepEqual([own.status, own.reply], [1, undefined])
  assert.match(own.stderr, /not linked \(present\): no answer/)
})
