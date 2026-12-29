/**
 * Repeat-patch tripwire, red main: `main-red.lock` on disk exempts every bugfix job on a twice-patched file, and naming
 * the `post-merge-p0` emergency must not take that away. The automated P0 dispatcher names it on every manifest, so
 * during a red main its fix of a kernel file must be admitted like the same job naming no emergency. With main green
 * the same manifest stays refused.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { stampRedLock } from '../scripts/lib/main-red-lock-ownership.mts'
import { p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0FindingLease, writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const KERNEL_FILE = 'src/server/kernel/rule.ts'
const ID = 'pmr-0123456789ab'
const STREAM = `fix-p0-${ID}`

const dir = realpathSync(mkdtempSync(join(tmpdir(), 'repeat-patch-red-main-')))
after(() => rmSync(dir, { recursive: true, force: true }))
const repo = join(dir, 'repo')
const greenGate = join(dir, 'gate-green')
const redGate = join(dir, 'gate-red')
const stateDir = join(dir, 'state')
for (const d of [
  join(repo, 'scripts'),
  join(repo, 'src/server/kernel'),
  greenGate,
  redGate,
  stateDir,
])
  mkdirSync(d, { recursive: true })
stampRedLock(join(redGate, 'main-red.lock'), 'sha=abcdef0\nsource=merge_batch_main_red\n', 'create')

const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_POOL_OFF: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
    cwd: repo,
    env,
  })
git('init', '-q', '-b', 'main')
writeFileSync(join(repo, 'scripts/kernel-manifest.json'), `{ "files": ["${KERNEL_FILE}"] }\n`)
for (const n of [1, 2]) {
  writeFileSync(join(repo, KERNEL_FILE), `export const n = ${n}\n`)
  git('add', '-A')
  git('commit', '-qm', `fix(kernel): patch ${n}`)
}

const promptFile = join(dir, 'brief.md')
writeFileSync(promptFile, '# Task\n\n## Goal\nFix the rule and add one focused test.\n')
const plan = p0FindingLease([{ id: ID, file: KERNEL_FILE }], f => f === KERNEL_FILE, dir)
assert.ok(plan.kind === 'leased')
const p0Manifest = join(dir, 'p0.dag.json')
writeP0DagManifest(p0Manifest, { stream: STREAM, promptFile, lease: plan.lease })
/** The same node with its emergency removed. */
const plainManifest = join(dir, 'plain.dag.json')
const [p0Node] = JSON.parse(readFileSync(p0Manifest, 'utf8')) as Record<string, unknown>[]
const { emergency, emergencyRef, ...plainNode } = p0Node ?? {}
assert.deepEqual([emergency, emergencyRef], ['post-merge-p0', STREAM])
writeFileSync(plainManifest, JSON.stringify([plainNode]))

function validate(dagFile: string, gateDir: string) {
  const [, ...argv] = p0DispatchArgv(dagFile, { kernel: true, rawEvidence: false })
  return runKovoDispatchCli(['--validate', ...argv], {
    cwd: repo,
    env: { ...env, KOVO_GATE_STATE_DIR: gateDir },
  })
}

describe('repeat-patch tripwire: a post-merge P0 fix of a twice-patched kernel file', () => {
  it('control: the lock alone admits the same job naming no emergency', async () => {
    const red = await validate(plainManifest, redGate)
    assert.equal(red.code, 0, red.stdout + red.stderr)
    const green = await validate(plainManifest, greenGate)
    assert.equal(green.code, 2, green.stdout + green.stderr)
    assert.match(green.stderr, /REPEAT_PATCH_TRIPWIRE_TRIGGERED/)
  })

  it('during a red main the automated P0 fix is admitted too', async () => {
    const r = await validate(p0Manifest, redGate)
    assert.equal(r.code, 0, r.stdout + r.stderr)
  })

  it('clean twin: with main green the same P0 fix stays refused', async () => {
    const r = await validate(p0Manifest, greenGate)
    assert.equal(r.code, 2, r.stdout + r.stderr)
    assert.match(r.stdout + r.stderr, /post-merge-p0 never covers a kernel file/)
  })
})
