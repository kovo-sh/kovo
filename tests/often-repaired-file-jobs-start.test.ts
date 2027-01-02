/**
 * A file that was repaired again and again gets its next repair. A kernel file with three repairs in 72 hours: the real
 * dispatcher accepts a repair job for it (and still asks for the kernel review), so does the automatic repair of a
 * post-merge fault, and the ticket worker plans such a ticket. Job files with the retired exception fields are accepted
 * at launch, on `--append` and from a node, with one line saying that the fields can go. The status text lists the file as
 * information only.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type { ProbedNode } from '../scripts/lib/coord-backlog-drainer-capacity.mts'
import { planWave, readDrainerFleet } from '../scripts/lib/coord-backlog-drainer.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { validateRelayRequest } from '../scripts/lib/dispatch-from-node.mts'
import { normalizeJob } from '../scripts/lib/kovo-dispatch-job-fields.mts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { KovoDispatchUsageError } from '../scripts/lib/kovo-dispatch-results.mjs'
import { parseDispatchArgs } from '../scripts/lib/kovo-dispatch-args.mts'
import { p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0FindingLease, writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const KERNEL_FILE = 'src/server/kernel/rule.ts'
const dir = realpathSync(mkdtempSync(join(tmpdir(), 'often-repaired-')))
after(() => rmSync(dir, { recursive: true, force: true }))
const repo = join(dir, 'repo')
const stateDir = join(dir, 'state')
for (const d of [join(repo, 'scripts'), join(repo, 'src/server/kernel'), stateDir])
  mkdirSync(d, { recursive: true })
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_GATE_STATE_DIR: stateDir,
  KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
  KOVO_POOL_OFF: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
    cwd: repo,
    env,
  })
git('init', '-q', '-b', 'main')
writeFileSync(
  join(repo, 'scripts/kernel-manifest.json'),
  JSON.stringify({ files: [KERNEL_FILE], semanticLocks: [] }),
)
for (const n of [1, 2, 3]) {
  writeFileSync(join(repo, KERNEL_FILE), `export const n = ${n}\n`)
  git('add', '-A')
  git('commit', '-qm', `fix(kernel): patch ${n}`)
}
const promptFile = join(dir, 'brief.md')
writeFileSync(promptFile, '# Task\n\n## Goal\nFix the rule and add one focused test.\n')

const manifest = (name: string, job: Record<string, unknown>): string => {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify([{ stream: 'fix-rule', promptFile, ...job }]))
  return path
}
/** The real `--validate` process. */
const validate = (...argv: string[]) =>
  spawnSync(
    process.execPath,
    [join(SCRIPTS, 'kovo-dispatch.mjs'), '--validate', '--pool', 'auto', ...argv],
    { cwd: repo, env, encoding: 'utf8' },
  )

describe('a kernel file with three repairs in 72 hours', () => {
  it('its repair job is accepted, and still needs the kernel review', () => {
    const lease = [KERNEL_FILE]
    const ok = validate('--dag', manifest('ok.json', { lease, kernelReview: true }))
    assert.equal(ok.status, 0, ok.stdout + ok.stderr)
    const unreviewed = validate('--dag', manifest('plain.json', { lease }))
    assert.equal(unreviewed.status, 2, unreviewed.stdout + unreviewed.stderr)
    assert.match(unreviewed.stderr, /KERNEL_LEASE_NEEDS_FLAG: .*"kernelReview": true/)
  })

  it('so is the automatic repair of a post-merge fault, first attempt and widened retry', () => {
    const id = 'pmr-0123456789ab'
    const plan = p0FindingLease([{ id, file: KERNEL_FILE }], f => f === KERNEL_FILE, dir)
    assert.ok(plan.kind === 'leased')
    for (const stream of [`fix-p0-${id}`, `fix-p0-${id}-w`]) {
      const dagFile = join(dir, `${stream}.dag.json`)
      writeP0DagManifest(dagFile, { stream, promptFile, lease: plan.lease })
      const [, ...argv] = p0DispatchArgv(dagFile, { kernel: true, rawEvidence: false })
      const r = validate(...argv)
      assert.equal(r.status, 0, r.stdout + r.stderr)
      const [node] = JSON.parse(readFileSync(dagFile, 'utf8')) as Record<string, unknown>[]
      assert.equal(node?.priority, 'critical', 'an urgent fix takes the next free node')
    }
  })

  it('the ticket worker plans its ticket, with the kernel review', async () => {
    const at = '2026-12-01T00:00:00.000Z'
    const ticket: BacklogItem = {
      ...{ id: 'fix-rule', source: 'qa', track: 'recall', priority: 'p0', urgency: 'pull' },
      ...{ files: [KERNEL_FILE], summary: 'Tighten the rule.', allowKernel: true },
      ...{ status: 'open', createdAt: at, updatedAt: at },
    }
    const gb = 1024 * 1024
    const node = {
      ...{ name: 'w1', host: 'w1', local: false, interactive: false, online: true },
      ...{ hasClaude: true, hasDocker: true, load1: 0, load5: 0, nproc: 64, diskAvailGb: 500 },
      ...{ memTotalKb: 256 * gb, memAvailKb: 240 * gb, heavyProcs: { total: 0 } },
    } as unknown as ProbedNode
    const plan = await planWave([ticket], readDrainerFleet(env, [], repo), {
      ...{ maxWip: 9, stateDir, repoDir: repo, probe: async () => [node] },
    })
    assert.ok(plan.status === 'planned', JSON.stringify(plan))
    assert.deepEqual(
      plan.wave.manifest.jobs.map(job => [job.stream, job.kernelReview]),
      [['fix-rule', true]],
    )
  })
})

describe('the retired job fields systemicRedesign, emergency and emergencyRef', () => {
  /** Forms the removed check refused: no such report, no reference, an unknown name, a read-only job. */
  const OLD = [
    { systemicRedesign: 'gone.md', emergency: 'post-merge-p0', emergencyRef: 'fix-p0-x' },
    { emergency: 'fp-p0' },
    { emergencyRef: 7, emergency: 'other' },
    { mode: 'research', systemicRedesign: 'gone.md' },
  ]
  const LINE = /RETIRED_JOB_KEYS .*can be removed/

  it('are accepted at launch, dropped, and named in one line', () => {
    for (const fields of OLD) {
      const path = manifest('old.json', fields)
      const r = validate('--dag', path)
      assert.equal(r.status, 0, r.stdout + r.stderr)
      const said: string[] = []
      const notice = (line: string) => void said.push(line)
      const { jobs } = parseDispatchArgs(['--dag', path], { env, cwd: repo, notice })
      const names = Object.keys(fields).filter(k => k !== 'mode')
      assert.deepEqual(
        names.filter(k => k in (jobs[0] ?? {})),
        [],
      )
      const lines = said.filter(l => LINE.test(l))
      assert.equal(lines.length, 1, said.join('\n'))
      for (const name of names) assert.ok(lines[0]?.includes(name))
    }
    const said: string[] = []
    const notice = (line: string) => void said.push(line)
    parseDispatchArgs(['--dag', manifest('new.json', {})], { env, cwd: repo, notice })
    assert.deepEqual(
      said.filter(l => LINE.test(l)),
      [],
    )
  })

  it('are accepted on --append, by the appender and by the live run', async () => {
    const said: string[] = []
    const run = openDagRun({
      ...{ env, repo, baseRef: 'main', waveTitle: '', appendWindowSec: 600, pollMs: 3_600_000 },
      kernelFlags: { allowKernel: false, kernelReview: false },
      normalizeJob: normalizeJob as never,
      UsageError: KovoDispatchUsageError,
      say: line => void said.push(line),
      signoffs: { admit: () => {} },
    })
    const nodes: { id: string }[] = []
    try {
      const wordOf = () => 'pending'
      run.start({ nodes, wordOf, pump: () => {}, isAborted: () => false } as never)
      const path = manifest('append.json', OLD[0] ?? {})
      const r = await runKovoDispatchCli(['--append', run.runId, '--dag', path], { cwd: repo, env })
      assert.equal(r.code, 0, r.stdout + r.stderr)
      assert.match(r.stdout + r.stderr, LINE)
      assert.equal(run.settle(), true, said.join('\n'))
      assert.deepEqual(
        nodes.map(n => n.id),
        ['fix-rule'],
      )
    } finally {
      run.close()
    }
  })

  it('are accepted from a node', () => {
    const entry = { stream: 'fix-rule', promptFile: 'f0.md', ...OLD[0] }
    const files = [
      { name: 'f0.md', content: '# Task\n' },
      { name: 'f1.json', content: JSON.stringify([entry]) },
    ]
    const origin = { node: 'w1', room: 'room-a' }
    validateRelayRequest({ version: 1, origin, argv: ['--dag', 'f1.json'], files })
  })
})

it('the status text lists an often repaired file, and names no stop or exception', () => {
  const input = JSON.stringify({
    repeatPatchEscalations: [{ file: KERNEL_FILE, reasons: ['3 fix commits in last 30'] }],
  })
  const args = [join(SCRIPTS, 'lib/repeat-hit-adt-gate.mts'), 'render-r310']
  const r = spawnSync(process.execPath, args, { env, input, encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  const [line = ''] = r.stdout.split('\n')
  assert.equal(line, `often changed: ${KERNEL_FILE} (3 fix commits in last 30)`)
})
