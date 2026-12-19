/**
 * Per-job DAG integration-branch targets + full wave-ledger launch jobs (KILL-USELESS-WAKEUPS a): one `--dag`
 * (or one wave-ledger entry) carries main-bound Wave 0 jobs and cutover-bound Wave 2 jobs together.
 */
import { describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  approveWave,
  emptyLedger,
  launchableJobs,
  loadLedger,
  parseLaunchPlan,
  registerWave,
  saveLedger,
} from '../scripts/wave-ledger.mts'
import { waveJobDagFields } from '../scripts/lib/wave-launch-job.mts'
import { CLAUDE_DISPATCH_MODELS, isDispatchModel } from '../scripts/lib/dispatch-model-choices.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Record<string, any>
const cli = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')

const CUTOVER = 'agents/c108-cutover'

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** parseDispatchArgs over an in-memory --dag manifest (the drainer's checkWave seam). */
function parseDag(manifest: unknown[], extra: string[] = []) {
  return cli.parseDispatchArgs(['--dag', '/virtual/wave.dag.json', ...extra], {
    readFile: (p: string) => {
      assert.equal(p, '/virtual/wave.dag.json')
      return JSON.stringify(manifest)
    },
    env: { KOVO_POOL_OFF: '1' },
    cwd: REPO_ROOT,
  })
}

const job = (stream: string, more: Record<string, unknown> = {}) => ({
  stream,
  promptFile: `${stream}.md`,
  ...more,
})

describe('kovo-dispatch --dag per-job targets', () => {
  it('accepts targetBranch / promoteMain alongside dependsOn and afterBranches', () => {
    const opts = parseDag([
      job('w0-main'),
      job('w2-cutover', {
        dependsOn: ['w0-main'],
        afterBranches: ['agents/peer'],
        targetBranch: CUTOVER,
      }),
      job('w2-promote', { dependsOn: ['w2-cutover'], targetBranch: CUTOVER, promoteMain: true }),
    ])
    const byId = new Map<string, any>(opts.dag.map((n: any) => [n.id, n]))
    assert.equal(opts.targetBranch, null, 'CLI-level target stays unset')
    assert.equal(byId.get('w0-main').targetBranch, undefined)
    assert.equal(byId.get('w2-cutover').targetBranch, CUTOVER)
    assert.deepEqual(byId.get('w2-cutover').afterBranches, ['agents/peer'])
    assert.deepEqual(byId.get('w2-cutover').dependsOn, ['w0-main'])
    assert.equal(byId.get('w2-promote').promoteMain, true)
    assert.ok(
      !('targetBranch' in byId.get('w2-promote').job),
      'target keys stay on the node, not the job',
    )
  })

  it('unknown keys and inconsistent target sets fail closed', () => {
    assert.throws(
      () => parseDag([job('a', { targetBranchh: CUTOVER })]),
      /unknown key\(s\): targetBranchh/,
    )
    const bad: [Record<string, unknown>, RegExp][] = [
      [{ promoteMain: true }, /promoteMain requires a targetBranch/],
      // removed opt-in: a TARGET_SYNC conflict always runs the resolver, so the key is unknown
      [
        { targetBranch: CUTOVER, autoResolveTargetSync: true },
        /unknown key\(s\): autoResolveTargetSync/,
      ],
      [{ targetBranch: 'main' }, /targetBranch: main cannot be an integration branch/],
      [{ targetBranch: 'agents/a' }, /targetBranch agents\/a is also job a's own branch/],
      [{ targetBranch: CUTOVER, promoteMain: 'yes' }, /promoteMain must be a boolean/],
      [{ targetBranch: CUTOVER, promoteMain: true, autoMerge: false }, /autoMerge false/],
      [{ targetBranch: CUTOVER, mode: 'research', out: 'x.md' }, /only apply to implement jobs/],
    ]
    for (const [more, re] of bad)
      assert.throws(() => parseDag([job('a', more)]), re, JSON.stringify(more))
    assert.throws(
      () => parseDag([{ id: 'c', cmd: 'true', targetBranch: CUTOVER }]),
      /do not apply to a cmd job/,
    )
  })

  it('node fields fall back to the CLI-level target flags (backwards compatible)', () => {
    const opts = parseDag([job('a', { promoteMain: true })], ['--target-branch', CUTOVER])
    assert.equal(opts.targetBranch, CUTOVER)
    assert.equal(opts.dag[0].promoteMain, true)
    assert.equal(parseDag([job('a')], ['--target-branch', CUTOVER]).dag[0].targetBranch, undefined)
  })

  it('runDagDispatch syncs + promotes only a node-owned target; main-bound nodes plan with no target', async () => {
    const nodes = dag.validateDag([
      {
        id: 'w0',
        kind: 'job',
        job: { stream: 'w0', mode: 'implement', model: 'opus' },
        dependsOn: [],
      },
      {
        id: 'w2',
        kind: 'job',
        job: { stream: 'w2', mode: 'implement', model: 'opus' },
        dependsOn: ['w0'],
        targetBranch: CUTOVER,
        promoteMain: true,
      },
    ])
    const seen: string[] = []
    const executePlan = async (_p: unknown, o: any) => {
      const stream = o.jobs[0].stream
      seen.push(`run ${stream} target=${o.targetBranch} promote=${o.promoteMain}`)
      const row = {
        stream,
        mode: 'implement',
        model: 'opus',
        branch: `agents/${stream}`,
        exit: 0,
        detail: null,
      }
      return { exitCode: 0, rows: [row] }
    }
    const sink = () => {
      const o = { text: '' }
      return { o, w: { write: (c: string) => ((o.text += c), true) } }
    }
    const opts = {
      dag: nodes,
      jobs: nodes.map((n: any) => n.job),
      autoMerge: true,
      targetBranch: null,
    }
    const host = (nodeTarget: unknown, promoteExit = 0) => ({
      planFor: () => ({ repoRoot: REPO_ROOT }),
      executePlan,
      poolOk: () => true,
      env: {},
      stdout: sink().w,
      stderr: sink().w,
      signalTarget: {},
      nodeTarget: nodeTarget && {
        ensure: async (o: any) => (seen.push(`ensure ${o.targetBranch}`), { ok: true }),
        promote: async (o: any, code: number) => (
          seen.push(`promote ${o.targetBranch} ${code}`),
          promoteExit
        ),
      },
    })
    assert.equal(await dag.runDagDispatch(opts, host(true)), 0)
    assert.deepEqual(seen, [
      'run w0 target=null promote=undefined',
      `ensure ${CUTOVER}`,
      `run w2 target=${CUTOVER} promote=true`,
      `promote ${CUTOVER} 0`,
    ])
    seen.length = 0
    assert.notEqual(
      await dag.runDagDispatch(opts, host(true, 1)),
      0,
      'a failed promotion fails the node',
    )
    seen.length = 0
    assert.notEqual(
      await dag.runDagDispatch(opts, host(false)),
      0,
      'unwired node target fails closed',
    )
    assert.deepEqual(
      seen,
      ['run w0 target=null promote=undefined'],
      'w2 never runs without its target primitive',
    )
  })

  it('real process: --dag --dry-run renders each node target', t => {
    const dir = tempDir(t, 'kovo-dag-targets-')
    for (const s of ['w0-main', 'w2-cutover'])
      writeFileSync(
        join(dir, `${s}.md`),
        // Cutover-shaped streams must pre-author a `## Deliverable Check` manifest (check-worker-brief.mjs).
        `# ${s}\n\nRefactor the helper module and add a unit test.\n\n## Deliverable Check\n\n` +
          '```json\n{ "must_exist": [{ "kind": "file", "path": "src/helper.ts" }] }\n```\n',
      )
    const manifest = [
      job('w0-main'),
      job('w2-cutover', { dependsOn: ['w0-main'], targetBranch: CUTOVER, promoteMain: true }),
    ]
    writeFileSync(join(dir, 'wave.dag.json'), JSON.stringify(manifest))
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'),
        '--dag',
        join(dir, 'wave.dag.json'),
        '--dry-run',
      ],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 30_000,
        env: { ...process.env, KOVO_POOL_OFF: '1' },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.match(
      r.stdout,
      new RegExp(`w2-cutover \\[implement/opus auto-merge promote-main\\] target=${CUTOVER}`),
    )
    assert.doesNotMatch(r.stdout, /w0-main \[[^\]]*\] target=/)
  })
})

describe('wave-ledger full launch jobs', () => {
  const plan = {
    deps: [],
    jobs: {
      'c108-w2': {
        brief: 'plans/c108-w2.md',
        lease: ['scripts/x.mts'],
        model: 'opus-cyber',
        allowKernel: false,
        targetBranch: CUTOVER,
        promoteMain: true,
        afterBranches: ['agents/c108-w0'],
        effort: 'high',
        allowRawSecurityTerms: true,
      },
    },
  }

  it('opus-cyber + targetBranch + promoteMain + afterBranches round-trips through approve/save/load/launch', t => {
    const parsed = parseLaunchPlan(JSON.stringify(plan), 'plan.json')
    const at = '2026-12-16T00:00:00.000Z'
    const reg = registerWave(
      emptyLedger(),
      { wave: 'c108-w2', room: 'c108', streams: ['c108-w2'] },
      at,
    )
    const path = join(tempDir(t, 'wave-ledger-targets-'), 'wave-ledger.json')
    saveLedger(path, approveWave(reg, 'c108-w2', parsed, 'operator', at))
    const reloaded = loadLedger(path)
    assert.deepEqual(reloaded.waves['c108-w2']!.launch!.jobs, plan.jobs)
    const { ready } = launchableJobs(reloaded, stream => ({ stream, landed: false }))
    assert.deepEqual(ready[0]!.job, plan.jobs['c108-w2'])
    assert.deepEqual(waveJobDagFields(ready[0]!.job), {
      model: 'opus-cyber',
      allowKernel: false,
      kernelReview: false,
      targetBranch: CUTOVER,
      promoteMain: true,
      afterBranches: ['agents/c108-w0'],
      effort: 'high',
      allowRawSecurityTerms: true,
    })
    assert.match(readFileSync(path, 'utf8'), /"targetBranch": "agents\/c108-cutover"/)
  })

  it('launch jobs validate against the canonical dispatch model list and fail closed', () => {
    for (const model of [
      'opus',
      'opus-cyber',
      'fable-cyber',
      'sol',
      'sol-fast',
      'sol-6',
      'opencode',
    ])
      assert.ok(isDispatchModel(model), model)
    assert.deepEqual([...CLAUDE_DISPATCH_MODELS].sort(), Object.keys(cli.MODEL_MAP).sort())
    const base = plan.jobs['c108-w2']
    const bad: [Record<string, unknown>, RegExp][] = [
      [{ model: 'gpt-4o' }, /not a kovo-dispatch model/],
      [{ model: 'sol-fast', allowKernel: true, effort: undefined }, /may never allow kernel files/],
      [{ model: 'sol-6', effort: 'high' }, /effort only applies to Claude models/],
      [{ targetBranch: undefined }, /promoteMain needs a targetBranch/],
      [{ autoResolveTargetSync: true }, /unknown key\(s\) autoResolveTargetSync/],
      [{ afterBranches: [] }, /afterBranches must be a non-empty array/],
      [{ surprise: 1 }, /unknown key\(s\) surprise/],
    ]
    for (const [more, re] of bad) {
      const j = JSON.parse(JSON.stringify({ ...base, ...more }))
      const doc = JSON.stringify({ deps: [], jobs: { s: j } })
      assert.throws(() => parseLaunchPlan(doc, 'plan.json'), re, JSON.stringify(more))
    }
  })
})
