/**
 * rolling-app-probe.mjs: one-line single-app warm-farm micro-probe (cassette replay | short live scan).
 * Hermetic: `--dry-run` plans run with no child process, and the execution paths use an injected `exec`
 * that writes the structured artifacts a real replay / farm scan would leave behind (no farm, Docker, LLM).
 *  1. `--dry-run --json` plans for cassette (`--cassette` file and `--runs-dir`) and live, local and `--host`.
 *  2. usage errors for missing / conflicting / out-of-range flags (exit 2).
 *  3. no `/tmp` anywhere: plans, out dirs, and the remote prelude stay on the Kovo tmp dir.
 *  4. execution: verdict table from `replay-delta.json` / `scorecard.json`; clean-twin confirm fails closed;
 *     the remote lane relays the remote JSON report and maps an unreachable host to exit 3.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
// @ts-expect-error -- untyped ESM script
import * as probe from '../scripts/rolling-app-probe.mjs'
import { seedPassingRuntimeSmoke } from './helpers/runtime-smoke-seed.ts'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

interface ExecResult {
  code: number
  timedOut: boolean
  stdout: string
  stderr: string
}
type Exec = (
  cmd: string,
  args: string[],
  opts: { cwd: string; timeoutMs: number },
) => Promise<ExecResult>

const scratch = mkdtempSync(join(resolveKovoTmpDir(), 'rolling-app-probe-test-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const NOW = () => new Date('2026-12-06T12:00:00.000Z')
const ok = (stdout = ''): ExecResult => ({ code: 0, timedOut: false, stdout, stderr: '' })

async function run(argv: string[], extra: Record<string, unknown> = {}) {
  const out: string[] = []
  const err: string[] = []
  const code: number = await probe.main(argv, {
    write: (s: string) => out.push(s),
    stderr: (s: string) => err.push(s),
    now: NOW,
    readSha: () => 'abc123def456',
    exists: () => false,
    env: { ...process.env, KOVO_TMPDIR: scratch, KOVO_SSH_BIN: 'ssh' },
    exec: async () => {
      throw new Error('exec must not run')
    },
    ...extra,
  })
  return { code, out: out.join(''), err: err.join('') }
}

const json = (s: string) => JSON.parse(s.trim())
/** Plans print `~`-relative paths. */
const rp = (p: string) => (p.startsWith(`${homedir()}/`) ? `~${p.slice(homedir().length)}` : p)
const noTmp = (s: string) =>
  assert.ok(!/(^|[\s"'=:])\/tmp(\/|\b)/.test(s), 'output must never reference /tmp')

function fixtureCassette(name: string): string {
  const file = join(scratch, 'fixtures', name, 'rec.jsonl')
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, '{"kind":"kovo-v9-cassette-v1"}\n')
  return file
}

/** A warm-farm checkout (`<dir>/scripts/warm-oss-farm.sh`); replay and live both need it. */
function fixtureFoundry(): string {
  const foundry = join(scratch, 'foundry')
  mkdirSync(join(foundry, 'scripts'), { recursive: true })
  writeFileSync(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\n')
  return foundry
}

function fixtureRunsDir(app: string): string {
  const dir = join(scratch, 'runs')
  mkdirSync(join(dir, app, 'cassettes'), { recursive: true })
  writeFileSync(join(dir, app, 'cassettes', `${app}.jsonl`), '{"kind":"kovo-v9-cassette-v1"}\n')
  return dir
}

describe('rolling-app-probe --dry-run --json plans', () => {
  it('cassette mode from --cassette stages the file, then promote + replay one target', async () => {
    const cassette = fixtureCassette('chatapp-clean')
    const r = await run([
      '--app',
      'chatapp-clean',
      '--mode',
      'cassette',
      '--cassette',
      cassette,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.equal(plan.schema, 'kovo.rolling-app-probe/v1')
    assert.equal(plan.dryRun, true)
    assert.equal(plan.kind, 'clean_twin')
    assert.equal(plan.host, 'local')
    assert.deepEqual(
      plan.steps.map((s: { id: string }) => s.id),
      ['stage', 'promote', 'replay'],
    )
    const outDir = join(
      scratch,
      'rolling-probes',
      'chatapp-clean-abc123def456-2026-12-06T12-00-00-000Z',
    )
    assert.equal(plan.outDir, rp(outDir))
    assert.equal(
      plan.steps[0].to,
      rp(join(outDir, 'stage', 'chatapp-clean', 'cassettes', 'chatapp.jsonl')),
    )
    assert.deepEqual(plan.steps[1].argv, [
      'node',
      'scripts/warm-farm-cassette-replay.mjs',
      'promote',
      '--runs-dir',
      rp(join(outDir, 'stage')),
      '--pack-dir',
      rp(join(outDir, 'pack')),
      '--targets',
      'chatapp-clean',
    ])
    const replay: string[] = plan.steps[2].argv
    assert.deepEqual(replay.slice(0, 3), [
      'node',
      'scripts/warm-farm-cassette-replay.mjs',
      'replay',
    ])
    for (const [flag, value] of [
      ['--targets', 'chatapp-clean'],
      ['--concurrency', '1'],
      ['--out', rp(join(outDir, 'replay-delta.json'))],
    ])
      assert.equal(replay[replay.indexOf(flag) + 1], value)
    assert.equal(plan.forensics.found, false)
    assert.equal(plan.forensics.fallback, rp(join(outDir, 'replay-delta.json')))
  })

  it('cassette mode from --runs-dir promotes <runs-dir> directly (no stage step)', async () => {
    const runsDir = fixtureRunsDir('twcrm')
    const r = await run([
      '--app',
      'twcrm',
      '--mode',
      'cassette',
      '--runs-dir',
      runsDir,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const plan = json(r.out)
    assert.deepEqual(
      plan.steps.map((s: { id: string }) => s.id),
      ['promote', 'replay'],
    )
    assert.equal(plan.steps[0].argv[plan.steps[0].argv.indexOf('--runs-dir') + 1], rp(runsDir))
    assert.equal(plan.kind, 'vuln')
  })

  it('live mode records cassettes on one short farm scan with the rolling defaults', async () => {
    const outDir = join(scratch, 'live-out')
    const r = await run([
      '--app',
      'graphapp-clean',
      '--mode',
      'live',
      '--out-dir',
      outDir,
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.deepEqual(plan.budgets, { wallClockSec: 360, durationMin: 6, budgetUsd: 1.5 })
    const [scan] = plan.steps
    assert.equal(scan.id, 'scan')
    assert.equal(scan.argv[0], 'bash')
    assert.ok(scan.argv[1].endsWith('scripts/warm-oss-farm.sh'))
    const argv: string[] = scan.argv.slice(2)
    assert.deepEqual(argv.slice(0, 5), ['scan', '--target', 'graphapp', '--variant', 'clean'])
    assert.ok(argv.includes('--record-cassettes'))
    assert.ok(!argv.includes('--playback-cassettes'))
    assert.equal(argv[argv.indexOf('--budget-usd') + 1], '1.5')
    assert.equal(argv[argv.indexOf('--duration-min') + 1], '6')
    assert.equal(argv[argv.indexOf('--out-dir') + 1], rp(join(outDir, 'scan')))
    assert.equal(scan.timeoutMs, 360_000 + probe.LIVE_GRACE_MS)
    assert.equal(plan.forensics.fallback, rp(join(outDir, 'scan', 'scorecard.json')))
  })

  it('live mode honours --wall-clock-sec / --budget-usd (minutes rounded up)', async () => {
    const r = await run([
      '--app',
      'xwapp',
      '--mode',
      'live',
      '--wall-clock-sec',
      '125',
      '--budget-usd',
      '0.75',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const plan = json(r.out)
    assert.deepEqual(plan.budgets, { wallClockSec: 125, durationMin: 3, budgetUsd: 0.75 })
    assert.ok(!plan.steps[0].argv.includes('--variant'))
  })

  it('--host kovo-worker-1 plans one BatchMode ssh call re-running the probe remotely with --json', async () => {
    const r = await run([
      '--app',
      'labelapp',
      '--mode',
      'live',
      '--host',
      'kovo-worker-1',
      '--out-dir',
      '~/rolling/ls',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    noTmp(r.out)
    const plan = json(r.out)
    assert.equal(plan.host, 'kovo-worker-1')
    assert.equal(plan.steps.length, 1)
    const argv: string[] = plan.steps[0].argv
    assert.deepEqual(argv.slice(0, 7), [
      'ssh',
      '-o',
      'BatchMode=yes',
      '-o',
      'ConnectTimeout=5',
      'kovo-worker-1',
      argv[6],
    ])
    const remote = argv[6]
    assert.ok(remote.startsWith(`cd "$HOME"/'guardian-lab/repo' || exit 3; `))
    assert.ok(remote.includes('KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"'))
    assert.ok(
      remote.includes(`node scripts/rolling-app-probe.mjs '--app' 'labelapp' '--mode' 'live'`),
    )
    assert.ok(remote.includes(`'--out-dir' "$HOME"/'rolling/ls'`))
    assert.ok(remote.includes(`'--wall-clock-sec' '360' '--budget-usd' '1.5' '--json'`))
    assert.ok(!remote.includes('--host'))
    assert.ok(!remote.includes('--dry-run'))
  })

  it('--host cassette mode forwards remote paths verbatim without local existence checks', async () => {
    const r = await run([
      '--app',
      'docapp',
      '--mode',
      'cassette',
      '--host',
      'kovo-worker-1',
      '--runs-dir',
      '~/warm-farm/runs-pack',
      '--remote-repo',
      '/srv/kovo',
      '--dry-run',
      '--json',
    ])
    assert.equal(r.code, 0, r.err)
    const remote: string = json(r.out).steps[0].argv[6]
    assert.ok(remote.startsWith(`cd '/srv/kovo' || exit 3; `))
    assert.ok(remote.includes(`'--runs-dir' "$HOME"/'warm-farm/runs-pack'`))
    assert.ok(!remote.includes('--wall-clock-sec'))
  })

  it('the real CLI prints the same plan as a subprocess (exit 0, no /tmp)', () => {
    const r = spawnSync(
      process.execPath,
      [
        'scripts/rolling-app-probe.mjs',
        '--app',
        'formapp',
        '--mode',
        'live',
        '--dry-run',
        '--json',
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_TMPDIR: scratch }, timeout: 60_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    noTmp(r.stdout)
    const plan = json(r.stdout)
    assert.equal(plan.app, 'formapp')
    assert.ok(plan.outDir.startsWith(rp(scratch)))
  })
})

describe('rolling-app-probe usage errors (exit 2)', () => {
  const cases: [string, string[], RegExp][] = [
    ['missing --app', ['--mode', 'live'], /--app <name> is required/],
    ['bad --app', ['--app', '../etc', '--mode', 'live'], /invalid --app/],
    ['missing --mode', ['--app', 'twcrm'], /--mode must be cassette \| live/],
    ['bad --mode', ['--app', 'twcrm', '--mode', 'full'], /--mode must be cassette \| live/],
    [
      'cassette without source',
      ['--app', 'twcrm', '--mode', 'cassette'],
      /needs --cassette <file> or --runs-dir/,
    ],
    [
      'cassette + runs-dir',
      ['--app', 'twcrm', '--mode', 'cassette', '--cassette', 'a', '--runs-dir', 'b'],
      /only one of/,
    ],
    [
      'live with --cassette',
      ['--app', 'twcrm', '--mode', 'live', '--cassette', 'a'],
      /only applies to --mode cassette/,
    ],
    [
      'cassette with budget',
      ['--app', 'twcrm', '--mode', 'cassette', '--runs-dir', 'b', '--budget-usd', '1'],
      /only applies to --mode live/,
    ],
    [
      'wall clock too low',
      ['--app', 'twcrm', '--mode', 'live', '--wall-clock-sec', '5'],
      /--wall-clock-sec must be an integer/,
    ],
    [
      'wall clock non-int',
      ['--app', 'twcrm', '--mode', 'live', '--wall-clock-sec', '90.5'],
      /--wall-clock-sec must be an integer/,
    ],
    [
      'budget zero',
      ['--app', 'twcrm', '--mode', 'live', '--budget-usd', '0'],
      /--budget-usd must be a number/,
    ],
    [
      'budget too high',
      ['--app', 'twcrm', '--mode', 'live', '--budget-usd', '99'],
      /--budget-usd must be a number/,
    ],
    [
      'ssh option injection',
      ['--app', 'twcrm', '--mode', 'live', '--host=-oProxyCommand=x'],
      /invalid --host/,
    ],
    [
      'remote-repo without host',
      ['--app', 'twcrm', '--mode', 'live', '--remote-repo', '/srv'],
      /only applies with --host/,
    ],
    ['unknown flag', ['--app', 'twcrm', '--mode', 'live', '--nope'], /Unknown option/],
    [
      'out dir under /tmp',
      ['--app', 'twcrm', '--mode', 'live', '--out-dir', '/tmp/x'],
      /must not live under \/tmp/,
    ],
    [
      'cassette under /tmp',
      ['--app', 'twcrm', '--mode', 'cassette', '--cassette', '/tmp/c.jsonl'],
      /must not live under \/tmp/,
    ],
    [
      'missing cassette file',
      ['--app', 'twcrm', '--mode', 'cassette', '--cassette', join(homedir(), 'no-such-x.jsonl')],
      /cassette_not_found/,
    ],
    [
      'missing runs-dir cassettes',
      ['--app', 'nope-app', '--mode', 'cassette', '--runs-dir', join(homedir(), 'no-such-runs')],
      /cassette_dir_not_found/,
    ],
  ]
  for (const [name, argv, re] of cases)
    it(name, async () => {
      const r = await run([...argv, '--dry-run', '--json'])
      assert.equal(r.code, 2)
      assert.ok(re.test(r.err), r.err)
      assert.equal(r.out, '')
    })

  it('a KOVO_TMPDIR under /tmp is refused for the default out dir', async () => {
    const r = await run(['--app', 'twcrm', '--mode', 'live', '--dry-run', '--json'], {
      env: { ...process.env, KOVO_TMPDIR: '/tmp/kovo-x' },
    })
    assert.equal(r.code, 2)
    assert.ok(/must not live under \/tmp/.test(r.err), r.err)
  })
})

describe('rolling-app-probe execution (injected exec)', () => {
  it('cassette mode: stages, promotes, replays, then tabulates replay-delta.json', async () => {
    const outDir = join(scratch, 'exec-cassette')
    const cassette = fixtureCassette('twcrm-exec')
    const calls: string[][] = []
    const exec: Exec = async (cmd, args) => {
      calls.push([cmd, ...args])
      if (args.includes('replay')) {
        writeFileSync(
          args[args.indexOf('--out') + 1],
          JSON.stringify({
            verdict: 'PASS',
            targets: [
              {
                target: 'twcrm',
                kind: 'vuln',
                status: 'lift',
                confirmedAfter: 3,
                confirmedDelta: 1,
                rejectedDelta: -2,
                rejectionDeltas: [{ reasonCode: 'missing_role_restriction_premise', delta: -2 }],
                body: 'raw-body-must-not-leak',
              },
            ],
          }),
        )
      }
      return ok()
    }
    const r = await run(
      [
        '--app',
        'twcrm',
        '--mode',
        'cassette',
        '--cassette',
        cassette,
        '--foundry-dir',
        fixtureFoundry(),
        '--out-dir',
        outDir,
      ],
      { exec },
    )
    assert.equal(r.code, 0, r.err)
    assert.equal(calls.length, 2)
    assert.equal(calls[0][0], process.execPath)
    assert.ok(r.out.includes('ROLLING_PROBE: PASS app=twcrm mode=cassette host=local exit=0'))
    assert.ok(r.out.includes('| twcrm | vuln | lift | 3 | 1 |'))
    assert.ok(r.out.includes('missing_role_restriction_premise×-2'))
    assert.ok(!r.out.includes('raw-body-must-not-leak'))
  })

  it('cassette mode: a scored replay regression (exit 1 + delta JSON) yields the row status verdict', async () => {
    const outDir = join(scratch, 'exec-cassette-regress')
    const runsDir = fixtureRunsDir('chatapp-clean')
    const exec: Exec = async (_cmd, args) => {
      if (!args.includes('replay')) return ok()
      writeFileSync(
        args[args.indexOf('--out') + 1],
        JSON.stringify({
          verdict: 'REGRESSION',
          targets: [
            { target: 'chatapp-clean', kind: 'clean_twin', status: 'twin_fp', confirmedAfter: 1 },
          ],
        }),
      )
      return { code: 1, timedOut: false, stdout: '', stderr: '' }
    }
    const r = await run(
      [
        '--app',
        'chatapp-clean',
        '--mode',
        'cassette',
        '--runs-dir',
        runsDir,
        '--foundry-dir',
        fixtureFoundry(),
        '--out-dir',
        outDir,
        '--json',
      ],
      { exec },
    )
    assert.equal(r.code, 1)
    const report = json(r.out)
    assert.equal(report.verdict, 'twin_fp')
    assert.deepEqual(report.failures, [])
  })

  it('live mode: scorecard rows are count-only, and a clean twin with confirms fails closed', async () => {
    const outDir = join(scratch, 'exec-live')
    const foundry = join(scratch, 'foundry')
    mkdirSync(join(foundry, 'scripts'), { recursive: true })
    writeFileSync(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\n')
    const exec: Exec = async (cmd, args) => {
      assert.equal(cmd, 'bash')
      const scanOut = args[args.indexOf('--out-dir') + 1]
      mkdirSync(scanOut, { recursive: true })
      writeFileSync(
        join(scanOut, 'scorecard.json'),
        JSON.stringify({
          status: 'completed',
          confirmed: 2,
          costUsd: 1.12,
          turnsUsed: 40,
          durableTranscriptTurns: 40,
          phase0_completed: true,
          confirmed_findings: [{ title: 'finding-title-must-not-leak' }],
          top_rejected_attempts: [
            {
              reasonCode: 'ownership_unproven',
              failedStage: 'oracle',
              count: 4,
              pathTemplate: '/api/x',
            },
          ],
        }),
      )
      return ok()
    }
    const argv = ['--mode', 'live', '--foundry-dir', foundry, '--out-dir', outDir, '--json']
    const vuln = await run(['--app', 'graphapp', ...argv], { exec })
    assert.equal(vuln.code, 0, vuln.err)
    const report = json(vuln.out)
    assert.equal(report.verdict, 'pass')
    assert.equal(report.table.source, 'scorecard.json')
    assert.deepEqual(report.table.rows[0].topRejections, [
      { reasonCode: 'ownership_unproven', count: 4, failedStage: 'oracle' },
    ])
    assert.ok(!vuln.out.includes('finding-title-must-not-leak'))
    assert.ok(!vuln.out.includes('/api/x'))
    const twin = await run(['--app', 'graphapp-clean', ...argv], { exec })
    assert.equal(twin.code, 1)
    assert.equal(json(twin.out).verdict, 'twin_fp')
  })

  it('live mode: a timed-out scan is reported as probe_failed with the step code', async () => {
    const foundry = join(scratch, 'foundry')
    const exec: Exec = async () => ({ code: 1, timedOut: true, stdout: '', stderr: 'killed' })
    const r = await run(
      [
        '--app',
        'twcrm',
        '--mode',
        'live',
        '--foundry-dir',
        foundry,
        '--out-dir',
        join(scratch, 'exec-timeout'),
      ],
      { exec },
    )
    assert.equal(r.code, 1)
    assert.ok(r.out.includes('ROLLING_PROBE: PROBE_FAILED'))
    assert.ok(r.out.includes('failures: scan:timeout'))
  })

  it('wave-forensics-summary runs when present and its JSON is embedded', async () => {
    const outDir = join(scratch, 'exec-forensics')
    const foundry = join(scratch, 'foundry')
    const exec: Exec = async (_cmd, args) => {
      if (args[0] === 'scripts/wave-forensics-summary.mjs') {
        assert.equal(args[args.indexOf('--runs-dir') + 1], outDir)
        return ok(JSON.stringify({ cliff: 'S4' }))
      }
      const scanOut = args[args.indexOf('--out-dir') + 1]
      mkdirSync(scanOut, { recursive: true })
      writeFileSync(
        join(scanOut, 'scorecard.json'),
        JSON.stringify({ status: 'completed', confirmed: 1 }),
      )
      return ok()
    }
    const r = await run(
      ['--app', 'twcrm', '--mode', 'live', '--foundry-dir', foundry, '--out-dir', outDir, '--json'],
      {
        exec,
        exists: () => true,
      },
    )
    assert.equal(r.code, 0, r.err)
    const report = json(r.out)
    assert.equal(report.forensics.ran, true)
    assert.deepEqual(report.forensics.summary, { cliff: 'S4' })
  })

  it('cassette mode runs wave-forensics-summary on <out>/replay (where replay copies kovo.sqlite)', async () => {
    const outDir = join(scratch, 'exec-cassette-forensics')
    const runsDir = fixtureRunsDir('twcrm')
    let forensicsRunsDir: string | null = null
    const exec: Exec = async (_cmd, args) => {
      if (args[0] === 'scripts/wave-forensics-summary.mjs') {
        forensicsRunsDir = args[args.indexOf('--runs-dir') + 1]
        return ok(JSON.stringify({ runs: [] }))
      }
      if (args.includes('replay'))
        writeFileSync(
          args[args.indexOf('--out') + 1],
          JSON.stringify({
            verdict: 'PASS',
            targets: [{ target: 'twcrm', kind: 'vuln', status: 'flat' }],
          }),
        )
      return ok()
    }
    const argv = ['--app', 'twcrm', '--mode', 'cassette', '--runs-dir', runsDir]
    const r = await run(
      [...argv, '--foundry-dir', fixtureFoundry(), '--out-dir', outDir, '--json'],
      { exec, exists: () => true },
    )
    assert.equal(r.code, 0, r.err)
    assert.equal(forensicsRunsDir, join(outDir, 'replay'))
    assert.equal(json(r.out).forensics.ran, true)
  })

  it('cassette mode: a missing warm-farm script is infra (exit 3) before any step runs', async () => {
    const r = await run([
      '--app',
      'twcrm',
      '--mode',
      'cassette',
      '--runs-dir',
      fixtureRunsDir('twcrm'),
      '--foundry-dir',
      join(scratch, 'no-such-foundry'),
      '--out-dir',
      join(scratch, 'exec-cassette-no-farm'),
    ])
    assert.equal(r.code, 3)
    assert.ok(/warm_farm_script_missing/.test(r.err), r.err)
  })

  it('resolveFoundry pins --foundry-dir for a non-env hit even when $KOVO_WARM_FARM_SCRIPT is stale', () => {
    const env = { KOVO_WARM_FARM_SCRIPT: join(scratch, 'stale', 'warm-oss-farm.sh') }
    const sibling = join(homedir(), 'guardian-lab', 'foundry', 'scripts', 'warm-oss-farm.sh')
    const r = probe.resolveFoundry({}, env, (p: string) => p === sibling)
    assert.equal(r.found, true)
    assert.equal(r.foundryDir, dirname(dirname(r.script)))
    const viaEnv = probe.resolveFoundry(
      {},
      { KOVO_WARM_FARM_SCRIPT: fixtureFoundry() + '/scripts/warm-oss-farm.sh' },
    )
    assert.equal(viaEnv.found, true)
    assert.equal(viaEnv.foundryDir, null)
  })

  it('remote lane relays the remote JSON report; an unreachable host exits 3', async () => {
    // The remote lane holds a peak-RSS lease: kovo-worker-1 is a verified rootless registry node, probed healthy.
    const farmNode = {
      name: 'kovo-worker-1',
      host: 'kovo-worker-1',
      online: true,
      load1: 0,
      nproc: 32,
      memTotalKb: 256 * 1024 * 1024,
      memAvailKb: 240 * 1024 * 1024,
      hasDocker: true,
      diskAvailGb: 500,
      activeContainers: 0,
    }
    const laneState = join(scratch, 'remote-lane-state')
    const laneEnv = {
      ...process.env,
      KOVO_TMPDIR: scratch,
      KOVO_SSH_BIN: 'ssh',
      KOVO_STATE_DIR: laneState,
      KOVO_COMPUTE_POOL: JSON.stringify([
        { name: 'kovo-worker-1', sandboxRuntime: 'podman_rootless_delegated' },
      ]),
    }
    // Placement reads the smoke ledger through its lease env: seed the passing smoke where it looks.
    seedPassingRuntimeSmoke(laneEnv, ['kovo-worker-1'])
    const leased = {
      env: laneEnv,
      lease: {
        probe: async () => ({ nodes: [farmNode] }),
        leaseOpts: { path: join(laneState, 'pool-leases.json'), env: laneEnv },
      },
    }
    const remoteReport = {
      schema: 'kovo.rolling-app-probe/v1',
      app: 'twcrm',
      mode: 'live',
      host: 'local',
      verdict: 'pass',
      exitCode: 0,
      table: { source: 'scorecard.json', rows: [] },
    }
    const good = await run(
      ['--app', 'twcrm', '--mode', 'live', '--host', 'kovo-worker-1', '--json'],
      {
        ...leased,
        exec: async (cmd: string) => {
          assert.equal(cmd, 'ssh')
          return ok(JSON.stringify(remoteReport))
        },
      },
    )
    assert.equal(good.code, 0, good.err)
    assert.equal(json(good.out).host, 'kovo-worker-1')
    const down = await run(['--app', 'twcrm', '--mode', 'live', '--host', 'kovo-worker-1'], {
      ...leased,
      exec: async () => ({
        code: 255,
        timedOut: false,
        stdout: '',
        stderr: 'ssh: connect refused',
      }),
    })
    assert.equal(down.code, 3)
    assert.ok(/ssh_unreachable/.test(down.err))
  })

  it('--host auto with no pinned home leases a verified node by peak RSS, ssh-es there and records the peak', async () => {
    // Fallback topology pins no app home: `auto` must reach warm-farm-placement's dynamic (anyNode) placement.
    const state = join(scratch, 'auto-state')
    mkdirSync(state, { recursive: true })
    const env: Record<string, string | undefined> = {
      ...process.env,
      KOVO_TMPDIR: scratch,
      KOVO_SSH_BIN: 'ssh',
      KOVO_STATE_DIR: state,
      KOVO_POOL_EVENTS_OFF: '1',
      KOVO_COMPUTE_POOL: JSON.stringify([
        { name: 'box-rootful', host: 'box-rootful', sandboxRuntime: 'docker_rootful' },
        { name: 'box-verified', host: 'w3.lan', sandboxRuntime: 'podman_rootless_delegated' },
      ]),
    }
    delete env.KOVO_WARM_FARM_TOPOLOGY
    seedPassingRuntimeSmoke(env, ['box-verified'])
    const node = (name: string, host: string) => ({
      name,
      host,
      online: true,
      load1: 0,
      nproc: 32,
      memTotalKb: 256 * 1024 * 1024,
      memAvailKb: 240 * 1024 * 1024,
      hasDocker: true,
      diskAvailGb: 500,
      activeContainers: 0,
    })
    const measured: string[] = []
    const lease = {
      power: null,
      leaseOpts: { path: join(state, 'pool-leases.json'), env },
      probe: async () => ({
        nodes: [node('box-rootful', 'box-rootful'), node('box-verified', 'w3.lan')],
      }),
      measurePeakRss: async (n: string, app: string) => (
        measured.push(`${n}:${app}`),
        2 * 1024 ** 3
      ),
    }
    const remoteReport = {
      schema: 'kovo.rolling-app-probe/v1',
      app: 'graphapp-twin',
      mode: 'live',
      host: 'local',
      verdict: 'pass',
      exitCode: 0,
      table: { source: 'scorecard.json', rows: [] },
    }
    const sshTargets: string[] = []
    const r = await run(['--app', 'graphapp-twin', '--mode', 'live', '--host', 'auto', '--json'], {
      env,
      lease,
      exec: async (cmd: string, args: string[]) => {
        assert.equal(cmd, 'ssh')
        sshTargets.push(args[4])
        return ok(JSON.stringify(remoteReport))
      },
    })
    assert.equal(r.code, 0, r.err)
    assert.deepEqual(
      sshTargets,
      ['w3.lan'],
      'ssh goes to the placed verified node, never the rootful one',
    )
    assert.equal(json(r.out).host, 'w3.lan')
    assert.deepEqual(
      measured,
      ['box-verified:graphapp'],
      'the lease carries the app: its peak RSS is observed',
    )
    const ledger = JSON.parse(readFileSync(join(state, 'warm-farm-peak-rss.json'), 'utf8'))
    assert.equal(ledger.apps.graphapp.peakRssBytes, 2 * 1024 ** 3)
    assert.deepEqual(JSON.parse(readFileSync(join(state, 'pool-leases.json'), 'utf8')).leases, [])
  })

  it('the real CLI accepts --host auto for an unpinned app (placement deferred to run time)', () => {
    // KOVO_STATE_DIR: never the runner's ~/.config/kovo topology (the fallback topology pins no app home).
    const env: Record<string, string | undefined> = {
      ...process.env,
      KOVO_TMPDIR: scratch,
      KOVO_STATE_DIR: join(scratch, 'auto-dry-run-state'),
    }
    delete env.KOVO_WARM_FARM_TOPOLOGY
    const r = spawnSync(
      process.execPath,
      [
        'scripts/rolling-app-probe.mjs',
        '--app',
        'graphapp',
        '--mode',
        'live',
        '--host',
        'auto',
        '--dry-run',
        '--json',
      ],
      { encoding: 'utf8', env, timeout: 60_000 },
    )
    assert.equal(r.status, 0, r.stderr)
    const plan = json(r.stdout)
    assert.equal(plan.host, 'auto')
    // The `auto` word is never an ssh target: no ssh step exists until the lease names the node.
    assert.equal(plan.placement, 'anyNode')
    assert.deepEqual(plan.steps, [])
  })
})

/**
 * Real-process `--host auto` (no `--dry-run`): the actual script's power hooks and peak-RSS read go through a
 * `KOVO_SSH_BIN` shim (the loopback boundary) and its default pool probe reads KOVO_POOL_PROBE_FIXTURE; the fallback
 * topology pins no app home, so placement is warm-farm-placement's dynamic `anyNode` path over the
 * `KOVO_COMPUTE_POOL` registry.
 */
describe('rolling-app-probe real process: --host auto dynamic placement over an ssh shim', () => {
  const root = mkdtempSync(join(scratch, 'auto-e2e-'))
  const shim = join(root, 'ssh-shim.sh')
  writeFileSync(
    shim,
    [
      '#!/bin/sh',
      '# The last two argv words are the ssh target and the remote script (both ssh call shapes).',
      'host=; script=; for a; do host=$script; script=$a; done',
      'case "$script" in',
      '  *rolling-app-probe.mjs*) kind=remote ;;',
      '  *memory.peak*) kind=peak ;;',
      '  *) kind=other ;;',
      'esac',
      'printf \'%s %s\\n\' "$kind" "$host" >> "$SHIM_LOG"',
      'case $kind in',
      '  remote) [ -n "$SHIM_REMOTE_EXIT" ] && exit "$SHIM_REMOTE_EXIT"; cat "$SHIM_REPORT" ;;',
      '  peak) echo 2147483648 ;;',
      'esac',
      '',
    ].join('\n'),
  )
  chmodSync(shim, 0o755)
  const report = join(root, 'remote-report.json')
  writeFileSync(
    report,
    JSON.stringify({
      schema: 'kovo.rolling-app-probe/v1',
      app: 'graphapp-twin',
      mode: 'live',
      host: 'local',
      verdict: 'pass',
      exitCode: 0,
      table: { source: 'scorecard.json', rows: [] },
    }),
  )
  const VERIFIED = {
    name: 'box-verified',
    host: 'w3.lan',
    sandboxRuntime: 'podman_rootless_delegated',
  }
  const ROOTFUL = { name: 'box-rootful', host: 'box-rootful', sandboxRuntime: 'docker_rootful' }

  function runAuto(name: string, pool: { name: string }[], extraEnv: Record<string, string> = {}) {
    const state = join(root, name)
    mkdirSync(state, { recursive: true })
    const log = join(state, 'ssh.log')
    const env: Record<string, string | undefined> = {
      ...process.env,
      KOVO_TMPDIR: scratch,
      KOVO_STATE_DIR: state,
      KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
      KOVO_POOL_EVENTS_OFF: '1',
      KOVO_COMPUTE_POOL: JSON.stringify(pool),
      KOVO_POOL_PROBE_FIXTURE: probeFixture(
        Object.fromEntries(pool.map(n => [n.name, '0.1 0.1 32 268435456 251658240 0 1'])),
      ),
      KOVO_SSH_BIN: shim,
      SHIM_LOG: log,
      SHIM_REPORT: report,
      ...extraEnv,
    }
    // A production process: not hermetic under the test runner, no operator topology / node identity.
    for (const k of [
      'NODE_TEST_CONTEXT',
      'KOVO_WARM_FARM_TOPOLOGY',
      'KOVO_POOL_NODE',
      'NODE_OPTIONS',
    ])
      delete env[k]
    seedPassingRuntimeSmoke(env, [VERIFIED.name])
    const r = spawnSync(
      process.execPath,
      [
        'scripts/rolling-app-probe.mjs',
        ...['--app', 'graphapp-twin', '--mode', 'live', '--host', 'auto', '--json'],
      ],
      { encoding: 'utf8', env, timeout: 60_000 },
    )
    const calls = existsSync(log)
      ? readFileSync(log, 'utf8').trim().split('\n').filter(Boolean)
      : []
    const leasesFile = join(state, 'pool-leases.json')
    const leases = existsSync(leasesFile) ? JSON.parse(readFileSync(leasesFile, 'utf8')).leases : []
    return { ...r, calls, leases, state }
  }

  it('leases the verified node, ssh-es to its registry host, records the peak RSS and releases on exit', () => {
    const r = runAuto('placed', [ROOTFUL, VERIFIED])
    assert.equal(r.status, 0, r.stderr)
    const out = json(r.stdout)
    assert.equal(out.host, 'w3.lan')
    assert.equal(out.verdict, 'pass')
    assert.deepEqual(
      r.calls.filter(c => c.startsWith('remote ')),
      ['remote w3.lan'],
      'one remote run, on the placed verified node, never the rootful one or the `auto` word',
    )
    assert.ok(!r.calls.some(c => c.endsWith(' auto')), r.calls.join('; '))
    const peak = JSON.parse(readFileSync(join(r.state, 'warm-farm-peak-rss.json'), 'utf8'))
    assert.equal(peak.apps.graphapp.peakRssBytes, 2147483648)
    assert.deepEqual(r.leases, [], 'the lease is released before the process exits')
  })

  it('an unreachable placed host is infra (exit 3) and still releases the lease', () => {
    const r = runAuto('unreachable', [VERIFIED], { SHIM_REMOTE_EXIT: '255' })
    assert.equal(r.status, 3, r.stderr)
    assert.match(r.stderr, /ssh_unreachable: w3\.lan/)
    assert.deepEqual(r.leases, [])
  })

  it('no sandbox-verified node fails closed as infra (exit 3) without any remote run', () => {
    const r = runAuto('unverified', [ROOTFUL])
    assert.equal(r.status, 3, r.stderr)
    assert.match(r.stderr, /warm_farm_slot_unavailable: sandbox_runtime_unverified/)
    assert.ok(!r.calls.some(c => c.startsWith('remote ')), r.calls.join('; '))
    assert.deepEqual(r.leases, [])
  })
})
