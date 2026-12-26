/**
 * REPEAT_PATCH_TRIPWIRE (scripts/lib/repeat-patch-tripwire.mts): an implement job leasing a `src/server/**` file with
 * >= 2 bugfix commits in 72 hours fails closed at launch, `--validate`, `--dag` and `--append` unless it names a real
 * exemption. Real git histories in a temp repo; the CLI cases run the real dispatcher (one real spawn).
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { repeatPatchSkipOf } from '../scripts/lib/coord-backlog-drainer-brief.mts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import { p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { p0FindingLease, writeP0DagManifest } from '../scripts/lib/post-merge-review-p0.mts'
import {
  assertRepeatPatchTripwire,
  readRepeatPatchedFiles,
  repeatPatchExemptionFields,
} from '../scripts/lib/repeat-patch-tripwire.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const CODE = 'REPEAT_PATCH_TRIPWIRE_TRIGGERED'
const DISPATCH = resolve(fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url)))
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
writeFileSync(REPORT, '# Audit\nRoot cause and redesign.\n')
const EMPTY = join(dir, 'empty.md')
writeFileSync(EMPTY, ' \n')

class UsageError extends Error {}
function check(
  lease: string[],
  fields: Record<string, unknown> = {},
  o: { mode?: string; env?: typeof env } = {},
) {
  const notices: string[] = []
  const mode = o.mode ?? 'implement'
  const job = {
    stream: 's',
    promptFile: BRIEF,
    mode,
    ...repeatPatchExemptionFields(fields, { mode, baseDir: dir, where: 'job (s)', UsageError }),
  }
  assertRepeatPatchTripwire([{ job, lease }], {
    repoDir: repo,
    env: o.env ?? env,
    readFile: () => '',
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
      [f('hot')],
    )
  })

  it('--systemic-redesign needs an existing, non-empty report file', () => {
    assert.match(
      check([f('hot')], { systemicRedesign: 'report.md' }).join(),
      /TRIPWIRE_EXEMPT stream=s via=systemic/,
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
    const job = { stream: 's', promptFile: BRIEF, mode: 'implement' }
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
    const item = (name: string) =>
      ({ id: name, files: [f(name)], briefPath: BRIEF }) as unknown as Parameters<typeof skip>[0]
    assert.equal(skip(item('one')), null)
    assert.match(skip(item('hot'))?.reason ?? '', /^repeat_patch: .*hot\.ts has 2 bugfixes/)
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
    const plan = p0FindingLease([{ id, file: f('hot') }], () => false)
    assert.ok(plan.kind === 'leased')
    for (const stream of [`fix-p0-${id}`, `fix-p0-${id}-w`]) {
      const dagFile = join(dir, `${stream}.dag.json`)
      const job = { stream, promptFile: BRIEF, lease: plan.lease, closesPostReviews: [] }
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

  it('--append rejects at the appender and again at runner pickup', async () => {
    const said: string[] = []
    const run = openDagRun({
      env,
      repo,
      baseRef: 'main',
      waveTitle: '',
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
