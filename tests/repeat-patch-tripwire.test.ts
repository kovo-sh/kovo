/**
 * REPEAT_PATCH_TRIPWIRE (scripts/lib/repeat-patch-tripwire.mts): an implement job leasing a `src/server/**` file with
 * >= 2 bugfix commits in 72 hours fails closed at launch, `--validate`, `--dag` and `--append` unless it names a real
 * exemption. Real git histories in a temp repo; the CLI cases run the real dispatcher (one real spawn).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { collectFleetSnapshot, formatFleetSnapshot } from '../scripts/fleet-snapshot.mts'
import type { FleetSnapshot } from '../scripts/fleet-snapshot.mts'
import { planSkipReporter, repeatPatchSkipOf } from '../scripts/lib/coord-backlog-drainer-brief.mts'
import { planWave, readDrainerFleet } from '../scripts/lib/coord-backlog-drainer.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0FindingLease, writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import {
  assertRepeatPatchTripwire,
  isBugfixShapedJob,
  readRepeatPatchedFiles,
  repeatPatchExemptionFields,
} from '../scripts/lib/repeat-patch-tripwire.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const CODE = 'REPEAT_PATCH_TRIPWIRE_TRIGGERED'
const DISPATCH = resolve(fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url)))
const SNAPSHOT = resolve(fileURLToPath(new URL('../scripts/fleet-snapshot.mts', import.meta.url)))
const dir = realpathSync(mkdtempSync(join(tmpdir(), 'repeat-patch-')))
after(() => rmSync(dir, { recursive: true, force: true }))
const repo = join(dir, 'repo')
const gateDir = join(dir, 'gate')
const redGateDir = join(dir, 'gate-red')
const stateDir = join(dir, 'state')
for (const d of [repo, gateDir, redGateDir, stateDir]) mkdirSync(d)
writeFileSync(join(redGateDir, 'main-red.lock'), 'sha=abc\nreason=fast tests\n')
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_GATE_STATE_DIR: gateDir,
  KOVO_POOL_OFF: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const redEnv = { ...env, KOVO_GATE_STATE_DIR: redGateDir }

function git(args: string[], hoursAgo = 1): string {
  const date = new Date(Date.now() - hoursAgo * 3_600_000).toISOString()
  const who = { GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.test' }
  const by = { GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.test' }
  const at = { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date }
  return execFileSync('git', args, {
    cwd: repo,
    env: { ...env, ...who, ...by, ...at },
    encoding: 'utf8',
  }).trim()
}
let edits = 0
function commit(file: string, message: string, hoursAgo = 1): string {
  mkdirSync(dirname(join(repo, file)), { recursive: true })
  writeFileSync(join(repo, file), `export const n = ${++edits}\n`)
  git(['add', '-A'])
  git(['commit', '-qm', message], hoursAgo)
  return git(['rev-parse', 'HEAD']).slice(0, 12)
}

const f = (name: string) => `src/server/api/${name}.ts`
git(['init', '-q', '-b', 'main'])
commit('README.md', 'init', 200)
mkdirSync(join(repo, 'scripts'))
writeFileSync(
  join(repo, 'scripts/kernel-manifest.json'),
  '{ "files": ["src/server/kernel/index.ts"] }\n',
)
commit(f('one'), 'fix(engine): old one', 100)
commit(f('one'), 'fix(engine): only recent one')
commit(f('none'), 'feat: add none')
const hotShas = [commit(f('hot'), 'fix(engine): first'), commit(f('hot'), 'improve\n\nFixes: H-12')]
commit(f('noise'), 'fix(engine): real one')
for (const type of ['style', 'chore', 'test(engine)', 'docs'])
  commit(f('noise'), `${type}: pin the regression\n\nFixes: H-9`)
commit(f('noise'), 'fix(engine)!: rebuilt\n\nSystemic-redesign: audits/engine.md')
commit(
  f('noise'),
  'fix(engine): rebuilt again\n\nDispatched with --systemic-redesign audits/engine.md',
)
git(['checkout', '-qb', 'agents/redesign'])
commit(f('landed'), 'fix(engine): redesign part 1')
commit(f('landed'), 'fix(engine): redesign part 2')
git(['checkout', '-q', 'main'])
git([
  'merge',
  '-q',
  '--no-ff',
  '-m',
  'Merge agents/redesign\n\nSystemic-redesign: audits/engine.md',
  'agents/redesign',
])
for (const type of ['feat', 'refactor(engine)', 'perf', 'build', 'ci'])
  commit(f('planned'), `${type}: fix the regression\n\nFixes: H-9`)
/** Land `commits` on main through a `--no-ff` merge of `agents/<stream>`. */
function land(stream: string, commits: () => void): void {
  git(['checkout', '-qb', `agents/${stream}`])
  commits()
  git(['checkout', '-q', 'main'])
  const subject = `Merge agents/${stream} (merge batch)`
  git(['merge', '-q', '--no-ff', '-m', subject, `agents/${stream}`])
}
for (const stream of ['council-engine', 'tsaf-wh-s1'])
  land(stream, () => {
    commit(f('streamed'), 'fix(engine): one')
    commit(f('streamed'), 'fix(engine): two')
  })
land('engine-cutover', () => {
  commit(f('integrated'), 'fix(engine): cutover part')
  git(['checkout', '-qb', 'agents/fix-nested'])
  commit(f('nested'), 'fix(engine): one')
  commit(f('nested'), 'fix(engine): two')
  git(['checkout', '-q', 'agents/engine-cutover'])
  git(['merge', '-q', '--no-ff', '-m', 'Merge agents/fix-nested', 'agents/fix-nested'])
  commit(f('integrated'), 'fix(engine): cutover part 2')
})
writeFileSync(join(repo, f('shrunk')), 'a\nb\nc\nd\n')
git(['add', '-A'])
git(['commit', '-qm', 'feat: add shrunk'])
for (const text of ['a\nb\nc\n', 'a\nb\n']) {
  writeFileSync(join(repo, f('shrunk')), text)
  git(['commit', '-qam', 'fix(engine): drop a dead branch'])
}
git(['checkout', '-qb', 'agents/regression-fix'])
commit(f('merged'), 'fix(engine): one landing')
git(['checkout', '-q', 'main'])
git(['merge', '-q', '--no-ff', '-m', 'Merge agents/regression-fix', 'agents/regression-fix'])

const BRIEF = join(dir, 'brief.md')
writeFileSync(BRIEF, '# Task\n\n## Goal\nAdd a small helper and one focused test.\n')
const LEASED_BRIEF = join(dir, 'leased.md')
writeFileSync(
  LEASED_BRIEF,
  `# Task\n\n## Goal\nAdd a helper.\n\n## Strictly Scoped File Lease\n- \`${f('hot')}\`\n`,
)
const REPORT = join(dir, 'report.md')
writeFileSync(
  REPORT,
  '# Engine audit\n\n## Verdict\nTwo writers race.\n\n## Redesign\nOne owner per lease.\n',
)
const EMPTY = join(dir, 'empty.md')
writeFileSync(EMPTY, ' \n')

class UsageError extends Error {}
function check(
  lease: string[],
  fields: Record<string, unknown> = {},
  o: { mode?: string; env?: typeof env; stream?: string; brief?: string } = {},
) {
  const notices: string[] = []
  const mode = o.mode ?? 'implement'
  const job = {
    stream: o.stream ?? 'fix-s',
    promptFile: BRIEF,
    mode,
    ...repeatPatchExemptionFields(fields, { mode, baseDir: dir, where: 'job (s)', UsageError }),
  }
  assertRepeatPatchTripwire([{ job, lease }], {
    repoDir: repo,
    env: o.env ?? env,
    readFile: () => o.brief ?? '',
    UsageError,
    notice: line => void notices.push(line),
  })
  return notices
}
const blocked = (why: RegExp) => (err: unknown) => {
  assert.ok(err instanceof UsageError)
  assert.equal(Reflect.get(err, 'code'), CODE)
  assert.match(err.message, new RegExp(`^${CODE}: `))
  assert.match(err.message, why)
  return true
}

describe('repeat-patch tripwire verdicts', () => {
  it('0 or 1 bugfix in 72h passes (older fixes and one merged landing included)', () => {
    for (const name of ['none', 'one', 'merged', 'not-created-yet'])
      assert.deepEqual(check([f(name)]), [])
  })

  it('2 bugfixes in 72h fail closed with the file and both SHAs, through a glob too', () => {
    for (const lease of [[f('hot')], ['src/server/**'], ['src/server/{engine,api}/h*.ts']])
      assert.throws(() => check(lease), blocked(new RegExp(`${f('hot')} has 2 bugfixes`)))
    assert.throws(
      () => check([f('hot')]),
      (err: Error) => hotShas.every(sha => err.message.includes(sha)),
    )
    assert.deepEqual(check([f('hot')], {}, { mode: 'review' }), [])
  })

  it('style / chore / test / docs commits and systemic-redesign landings are not bugfixes', () => {
    assert.deepEqual(check([f('noise'), f('landed')]), [])
    assert.deepEqual(
      readRepeatPatchedFiles(repo).map(h => h.file),
      [f('hot'), f('nested')],
    )
  })

  it('--systemic-redesign needs an existing, non-empty report file', () => {
    assert.match(
      check([f('hot')], { systemicRedesign: 'report.md' }).join(),
      /TRIPWIRE_EXEMPT stream=fix-s via=systemic/,
    )
    assert.throws(
      () => check([f('hot')], { systemicRedesign: 'absent.md' }),
      blocked(/unreadable: ENOENT/),
    )
    assert.throws(() => check([f('hot')], { systemicRedesign: '.' }), blocked(/unreadable: EISDIR/))
    assert.throws(() => check([f('hot')], { systemicRedesign: EMPTY }), blocked(/is empty/))
    assert.throws(
      () => check([f('none')], { systemicRedesign: 'absent.md' }),
      blocked(/unreadable/),
    )
  })

  it('emergencies: red main by lock or flag, fp-p0 only with a ref', () => {
    assert.match(
      check([f('hot')], {}, { env: redEnv }).join(),
      /via=red-main source=main-red\.lock/,
    )
    assert.match(check([f('hot')], { emergency: 'red-main' }).join(), /via=red-main source=flag/)
    const ref = { emergency: 'fp-p0', emergencyRef: 'INC-7' }
    assert.match(check([f('hot')], ref).join(), /via=fp-p0 ref="INC-7"/)
    for (const emergency of ['fp-p0', 'post-merge-p0'])
      assert.throws(
        () => check([f('hot')], { emergency }),
        blocked(new RegExp(`--emergency ${emergency} needs --emergency-ref`)),
      )
    assert.throws(
      () => check([f('hot')], { emergency: 'fp-p0', emergencyRef: ' ' }),
      /non-empty string/,
    )
    assert.throws(
      () => check([f('hot')], { emergency: 'urgent' }),
      /must be one of red-main\|fp-p0\|post-merge-p0/,
    )
    assert.throws(() => check([f('hot')], { emergencyRef: 'INC-7' }), /needs an emergency/)
    assert.throws(() => check([f('hot')]), blocked(/bugfixes/))
  })

  it('an unreadable history fails closed', () => {
    const job = { stream: 'fix-s', promptFile: BRIEF, mode: 'implement' }
    const o = {
      repoDir: join(dir, 'absent'),
      env,
      readFile: () => '',
      UsageError,
      notice: () => {},
    }
    assert.throws(
      () => assertRepeatPatchTripwire([{ job, lease: [f('hot')] }], o),
      blocked(/cannot read/),
    )
  })

  it('the drainer skips only the hot item, so it never bounces its wave', () => {
    const skip = repeatPatchSkipOf(repo)
    assert.equal(skip(row('fix-one', 'one')), null)
    assert.equal(skip(row('council-hot', 'hot')), null)
    assert.match(
      skip(row('fix-hot', 'hot'))?.reason ?? '',
      /^repeat_patch: .*hot\.ts has 2 bugfixes/,
    )
  })
})

const row = (id: string, name: string, priority: BacklogItem['priority'] = 'p0'): BacklogItem => ({
  id,
  source: 'qa',
  track: 'recall',
  priority,
  urgency: 'pull',
  files: [f(name)],
  summary: 'Tighten the engine helper.',
  briefPath: BRIEF,
  status: 'open',
  createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z',
})

describe('only bugfix-shaped jobs are gated', () => {
  const goal = (text: string) => `# Stream: s\n\n## Goal\n${text}\n`

  it('a bugfix stream name or brief trips on a hot file', () => {
    for (const stream of [
      ...['fix-a', 'bugfix-a', 'hotfix-a', 'sl-fix-a', 'p49-fix-a', 'p0-engine-fix-a'],
      ...['recall-a', 'c60-a', 'fix-a-cutover-race'],
    ])
      assert.throws(() => check([f('hot')], {}, { stream }), blocked(/2 bugfixes/), stream)
    for (const text of ['Fix the dropped cookie.', 'A point bugfix. Do not refactor the engine.'])
      assert.throws(
        () => check([f('hot')], {}, { stream: 's', brief: goal(text) }),
        blocked(/2 bugfixes/),
        text,
      )
  })

  it('council, feature, migration and net-deletion jobs pass', () => {
    for (const stream of [
      ...['council-a', 'council-engine-fix', 'feat-a', 'tsaf-wA5-fix-a', 'tsfn-a', 'x-wave-h-2'],
      ...['x-delete-y', 'recall-retire-x', 'x-cutover-land', 'x-cleanup', 'plain'],
    ])
      assert.deepEqual(check([f('hot')], {}, { stream, brief: goal('Add it.') }), [], stream)
    for (const text of [
      'Net-deletion of the legacy reader, with one bugfix on the way.',
      'Fix the seam.\n\n## Context\nImplements the council architecture blueprint.',
      'Fix the seam.\n\n## Context\nDECISION: refactor the engine.',
      'Add a panel.\n\n## Rules\nEvery bugfix needs a test.',
    ])
      assert.deepEqual(check([f('hot')], {}, { stream: 's', brief: goal(text) }), [], text)
    assert.equal(isBugfixShapedJob({ stream: 'plain', briefText: null }), false)
  })

  it('planned commit types, council / migration landings and pure deletions are not bugfixes', () => {
    assert.deepEqual(check([f('planned'), f('streamed'), f('shrunk'), f('integrated')]), [])
    // A bugfix stream merged into an exempt integration branch still counts.
    assert.throws(() => check([f('nested')]), blocked(/2 bugfixes/))
  })
})

describe('--systemic-redesign report structure', () => {
  const report = (text: string) => {
    writeFileSync(join(dir, 'candidate.md'), text)
    return check([f('hot')], { systemicRedesign: 'candidate.md' }).join()
  }

  it('rejects stubs', () => {
    for (const [text, why] of [
      ['Approved.', /no top-level/],
      ['# Engine audit\n', /no `## <section>`/],
      ['# Engine audit\nRoot cause and redesign.\n', /no `## <section>`/],
      ['# Engine audit\n\n## Verdict\n\n## Redesign\n', /no body text/],
      ['# Engine audit\n\n## Notes\nLooks good to me.\n', /needs a second/],
      ['```\n# Engine audit\n## Verdict\nTwo writers race.\n```\n', /no top-level/],
    ] as const)
      assert.throws(() => report(text), blocked(why), text)
  })

  it('accepts two sections, or one that covers the redesign', () => {
    for (const text of [
      '# Engine audit\n\n## Findings\nTwo writers race.\n\n## Plan\nOne owner.\n',
      '# Engine audit\n\n## Root cause\nTwo writers race.\n',
    ])
      assert.match(report(text), /via=systemic-redesign/)
  })
})

describe('skipped rows are visible', () => {
  const rows = [
    row('fix-hot', 'hot'),
    row('recall-hot', 'hot', 'p1'),
    row('council-hot', 'hot'),
    row('fix-one', 'one'),
  ]

  it('the drainer plan and its report carry the count and the tripped P0 ids', async () => {
    const manifest = 'scripts/kernel-manifest.json' // planWave's kernel-lease matcher reads the planned repo's
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    copyFileSync(join(import.meta.dirname, '..', manifest), join(repo, manifest))
    const fleet = readDrainerFleet({ ...env, KOVO_POOL_LEASES_PATH: join(dir, 'l.json') }, [], repo)
    const probe = async () => []
    const plan = await planWave(rows.slice(0, 2), fleet, {
      ...{ maxWip: Infinity, stateDir, repoDir: repo, probe },
    })
    assert.ok(plan.status === 'blocked' && plan.reason === 'no-eligible-items')
    assert.equal(plan.skippedBriefLint, undefined)
    const { count, p0Count, p0Ids, items } = plan.repeatPatchSkipped ?? assert.fail('no summary')
    assert.deepEqual({ count, p0Count, p0Ids }, { count: 2, p0Count: 1, p0Ids: ['fix-hot'] })
    assert.deepEqual(
      items.map(i => [i.id, i.priority, i.file]),
      [
        ['fix-hot', 'p0', f('hot')],
        ['recall-hot', 'p1', f('hot')],
      ],
    )
    const out: [object, string][] = []
    const report = planSkipReporter((event, line) => out.push([event, line]))
    report('main', plan)
    report('main', plan) // an unchanged skip set prints once
    assert.equal(out.length, 1)
    assert.deepEqual(out[0]?.[0], {
      status: 'repeat-patch-skipped',
      lane: 'main',
      repeatPatchSkipped: plan.repeatPatchSkipped,
    })
    assert.match(out[0]?.[1] ?? '', /^repeat-patch-skipped lane=main 2 skipped, p0=1 \(fix-hot\)/)
  })

  it('fleet-snapshot prints them, and stays up on an unreadable history (real process)', () => {
    const state = join(dir, 'snapshot-state')
    mkdirSync(state)
    const backlog = rows.map(r => `${JSON.stringify(r)}\n`).join('')
    writeFileSync(join(state, 'coord-backlog.jsonl'), backlog)
    const args = [SNAPSHOT, '--json', '--no-radar', '--state-dir', state, '--repo', repo]
    const r = spawnSync(process.execPath, args, { env, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const snap = JSON.parse(r.stdout) as FleetSnapshot
    const { backlog: b } = snap
    assert.ok(b?.repeatPatchSkipped.kind === 'read')
    assert.equal(b.repeatPatchSkipped.count, 2)
    assert.deepEqual(b.repeatPatchSkipped.p0Ids, ['fix-hot'])
    assert.match(formatFleetSnapshot(snap), /repeat-patch 2 skipped, p0=1 \(fix-hot\)/)
    const absent = { stateDir: state, repoDir: join(dir, 'absent'), env, radar: false }
    const blind = collectFleetSnapshot(absent)
    assert.deepEqual(blind.errors, [])
    assert.match(formatFleetSnapshot(blind), /repeat-patch unavailable \(/)
  })
})

describe('kovo-dispatch wiring', () => {
  const manifest = (name: string, extra: Record<string, unknown> = {}): string => {
    const path = join(dir, name)
    writeFileSync(
      path,
      JSON.stringify([{ stream: 'hot-fix', promptFile: BRIEF, lease: [f('hot')], ...extra }]),
    )
    return path
  }

  it('--validate of a --dag exits 2 with the structured code (real process), and 0 once exempted', async () => {
    const argv = ['--validate', '--dag', manifest('hot.json')]
    const r = spawnSync(process.execPath, [DISPATCH, ...argv], { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 2, r.stderr)
    const { errors } = JSON.parse(r.stdout) as {
      errors: { code: string; message: string; fixHint: string }[]
    }
    assert.equal(errors[0]?.code, CODE)
    assert.ok(hotShas.every(sha => errors[0]?.message.includes(sha)))
    assert.match(errors[0]?.fixHint ?? '', /--systemic-redesign <report-path>/)
    for (const extra of [
      { systemicRedesign: 'report.md' },
      { emergency: 'fp-p0', emergencyRef: 'INC-7' },
    ]) {
      const ok = await runKovoDispatchCli(['--validate', '--dag', manifest('ok.json', extra)], {
        cwd: repo,
        env,
      })
      assert.equal(ok.code, 0, ok.stderr)
    }
  })

  it('the automated post-merge P0 fix-forward of a hot file is admitted, first attempt and widened retry', () => {
    const id = 'pmr-0123456789ab'
    const plan = p0FindingLease([{ id, file: f('hot') }], () => false, dir)
    assert.ok(plan.kind === 'leased')
    for (const stream of [`fix-p0-${id}`, `fix-p0-${id}-w`]) {
      const dagFile = join(dir, `${stream}.dag.json`)
      const job = { stream, promptFile: BRIEF, lease: plan.lease }
      writeP0DagManifest(dagFile, job)
      const [script = '', ...argv] = p0DispatchArgv(dagFile, { kernel: false, rawEvidence: false })
      assert.equal(resolve(dirname(DISPATCH), '..', script), DISPATCH)
      const r = spawnSync(process.execPath, [DISPATCH, '--validate', ...argv], {
        cwd: repo,
        env,
        encoding: 'utf8',
      })
      assert.equal(r.status, 0, r.stdout + r.stderr)
      const [node] = JSON.parse(readFileSync(dagFile, 'utf8')) as Record<string, unknown>[]
      assert.equal(node?.priority, 'critical', 'an urgent fix takes the next free node')
      const { emergency, emergencyRef } = node ?? {}
      const [audit = ''] = check(plan.lease, { emergency, emergencyRef })
      assert.ok(audit.includes(`via=post-merge-p0 ref="${stream}" files=${f('hot')}`), audit)
    }
  })

  it('a single job is judged on its brief lease; the CLI flags exempt it', async () => {
    const single = ['--stream', 'hot-fix', '--prompt-file', LEASED_BRIEF]
    const run = (...extra: string[]) =>
      runKovoDispatchCli(['--validate', ...single, ...extra], { cwd: repo, env })
    const bad = await run()
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, new RegExp(`PREFLIGHT_FAIL code=${CODE}`))
    for (const flags of [
      ['--systemic-redesign', REPORT],
      ['--emergency', 'red-main'],
    ])
      assert.equal((await run(...flags)).code, 0)
    assert.equal((await run('--emergency', 'fp-p0')).code, 2)
    assert.equal((await run('--emergency', 'fp-p0', '--emergency-ref', 'INC-7')).code, 0)
    const launch = await runKovoDispatchCli(single, { cwd: repo, env }) // no --validate: the launch refuses too
    assert.equal(launch.code, 2)
    assert.match(launch.stderr, new RegExp(`error: ${CODE}`))
  })

  it('a post-merge P0 fix never bypasses the block on a kernel file; a redesign report still does', () => {
    const p0 = { emergency: 'post-merge-p0', emergencyRef: 'fix-p0-pmr-0123456789ab' }
    writeFileSync(
      join(repo, 'scripts/kernel-manifest.json'),
      '{ "files": ["src/server/listed.ts"] }\n',
    )
    for (const file of ['src/server/kernel/rule.ts', 'src/server/listed.ts']) {
      for (const n of [1, 2]) commit(file, `fix(kernel): patch ${n}`)
      assert.throws(() => check([file], p0), blocked(/post-merge-p0 never covers a kernel file/))
      assert.throws(
        () => check([f('hot'), file], p0),
        blocked(new RegExp(`kernel file: ${file} has 2`)),
      )
      assert.match(check([file], { systemicRedesign: 'report.md' }).join(), /via=systemic-redesign/)
      assert.match(check([file], { emergency: 'red-main' }).join(), /via=red-main/)
    }
  })

  it('--append rejects at the appender and again at runner pickup', async () => {
    const said: string[] = []
    const run = openDagRun({
      env,
      repo,
      baseRef: 'main',
      waveTitle: '',
      kernelFlags: { allowKernel: false, kernelReview: false },
      appendWindowSec: 600,
      normalizeJob: (raw: Record<string, unknown>) => ({
        stream: String(raw.stream),
        promptFile: BRIEF,
        model: 'opus',
        mode: 'implement',
      }),
      UsageError,
      say: (line: string) => void said.push(line),
      signoffs: { admit: () => {} },
    })
    const state = {
      nodes: [],
      started: new Set<string>(),
      results: new Map<string, { status: string }>(),
      pump: () => {},
      isAborted: () => false,
    }
    try {
      run.start(state)
      const append = [
        '--append',
        run.runId,
        '--stream',
        'hot-fix',
        '--prompt-file',
        BRIEF,
        '--lease',
        f('hot'),
      ]
      const bad = await runKovoDispatchCli(append, { cwd: repo, env })
      assert.equal(bad.code, 2)
      assert.match(bad.stderr, new RegExp(`error: ${CODE}: job hot-fix: ${f('hot')}`))
      const ok = await runKovoDispatchCli([...append, '--emergency', 'red-main'], {
        cwd: repo,
        env,
      })
      assert.equal(ok.code, 0, ok.stderr)
      // This runner's normalizeJob drops the exemption, so its own re-check must reject the admitted record.
      run.settle()
      assert.match(said.join('\n'), new RegExp(`DAG_APPEND_REJECTED .*${CODE}`))
      assert.equal(state.nodes.length, 0)
    } finally {
      run.close()
    }
  })
})
