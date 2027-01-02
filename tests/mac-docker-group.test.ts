/**
 * The plain Docker suites of a landing or pre-queue check in the Linux VM of a free Mac (scripts/lib/mac-docker-group.mts),
 * through the real lane, suite runners and scheduler. Stand-ins: helpers/mac-docker-rig.ts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { giveMacAnswer } from '../scripts/lib/mac-docker-answer.mts'
import { plainDockerSuites } from '../scripts/lib/mac-docker-suites.mts'
import { INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from '../scripts/lib/merge-infra-verdict.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'
import { loadPoolConfig, PoolConfigError } from '../scripts/lib/pool-registry.mts'
import { fakeTool } from './helpers/fake-tool.ts'
import {
  FAILS,
  HANGS,
  MAC,
  macRig,
  PASSES,
  ROOT,
  suite,
  until,
  VM,
  WORKER,
} from './helpers/mac-docker-rig.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Decision = { action: string; node?: string; reason?: string; rejected?: unknown[] }
const { pickWithLeases } = (await import('../scripts/pool-scheduler.mjs' as string)) as {
  pickWithLeases: (
    nodes: unknown,
    req: object,
    opts: object,
  ) => { decision: Decision; lease: object | null }
}
const { selectShardFloorNode } = (await import('../scripts/lib/pool-headroom.mjs' as string)) as {
  selectShardFloorNode: (nodes: unknown, inflight: object, opts: object) => Decision
}

const [A, B] = ['tests/a.test.ts', 'tests/b.test.ts'] as const
const tags = (...lines: string[]) =>
  suite(`test('passes', () => {})`, lines.map(l => ` * ${l}`).join('\n'))

describe('a group on a Mac', { concurrency: 6 }, () => {
  test('rule 1: the tags decide what runs there; a tag the branch removed still counts', async t => {
    const kvm = tags('@landing-docker-images x:1', '@landing-requires-kvm')
    const r = macRig(t, {
      [A]: PASSES,
      'tests/kvm.test.ts': kvm,
      'tests/tree.test.ts': tags('@landing-docker-images x:1 kovo-worker:tree'),
      'tests/none.test.ts': suite('', ' * no tag'),
    })
    const plain = (...revs: string[]) => [...plainDockerSuites(r.local, revs)]
    assert.deepEqual(plain(r.main, r.tip()), [[A, ['x:1']]])
    const end = await r.lane('landing').end
    assert.equal(end.status, 0, end.stderr)
    assert.match(end.group[0]!, / suites=1 .* passed=1 /)
    assert.ok(
      end.linuxSuites.includes('tests/kvm.test.ts') &&
        end.linuxSuites.includes('tests/tree.test.ts'),
    )
    assert.ok(!end.linuxSuites.includes(A))
    const before = r.tip()
    const podman = tags('@landing-docker-images x:1', '@landing-requires-podman')
    r.change({ 'tests/kvm.test.ts': PASSES, 'tests/podman.test.ts': podman })
    assert.deepEqual(
      plain(r.tip()).map(([s]) => s),
      [A, 'tests/kvm.test.ts'],
    )
    assert.deepEqual(
      plain(before, r.tip()).map(([s]) => s),
      [A],
    )
  })

  test('rule 1: a tagged `.test.mjs` suite runs there too', async t => {
    const suiteMjs = 'tests/c.test.mjs'
    const r = macRig(t, { [suiteMjs]: PASSES })
    assert.deepEqual([...plainDockerSuites(r.local, [r.tip()])], [[suiteMjs, ['x:1']]])
    const end = await r.lane('landing').end
    assert.deepEqual([end.status, end.onLinux], [0, 0], end.stderr)
    assert.match(end.group[0]!, / suites=1 .* passed=1 /)
  })

  for (const who of ['landing', 'pre-queue'] as const)
    test(`rule 2: a pass there is the pass of a ${who} check, and the log says so in one line`, async t => {
      const r = macRig(t, { [A]: PASSES, [B]: PASSES })
      const { status, stderr, group, onLinux } = await r.lane(who).end
      assert.equal(status, 0, stderr)
      assert.equal(onLinux, 0)
      assert.equal(group.length, 1, stderr)
      assert.match(
        group[0]!,
        /node=mac-a suites=2 waited=0 seconds=\d+ passed=2 failed_to_linux=0 no_result_to_linux=0$/,
      )
      r.assertClean()
      assert.deepEqual(r.leases(), [])
    })

  for (const [linux, status, decides] of [
    ['exit 0', 0, 'host_cleared'],
    ['exit 1', 1, 'failed_again'],
  ] as const)
    test(`rule 3: a failure there runs once on Linux, which decides: ${decides}`, async t => {
      const r = macRig(t, { [A]: FAILS })
      const end = await r.lane('landing', linux).end
      assert.equal(end.status, status, end.stderr)
      assert.equal(end.onLinux, 1)
      const line = `suite=${A} from=${MAC} to=${WORKER} first=failed outcome=${status ? 'failed' : 'passed'} decides=${decides}`
      assert.ok(end.stderr.includes(line), end.stderr)
      assert.match(end.stderr, /mac-a \| .*broken here/)
      assert.match(end.group[0]!, / failed_to_linux=1 /)
    })

  test('rule 3: a suite that ran out of time there runs once on Linux, which decides', t => {
    const r = macRig(t, { [A]: PASSES })
    const answers = mkdtempSync(r.at('answers-'))
    giveMacAnswer(answers, A, { kind: 'timed_out', node: MAC, why: 'slow', output: '' })
    for (const [code, status] of [
      [0, 0],
      [1, 1],
    ] as const) {
      const args = ['--lane', 'landing', '--root', r.local, '--images', 'x:1', '--test', A]
      const mac = ['--mac-answers', answers, '--mac-group', String(process.pid)]
      const got = spawnSync(
        process.execPath,
        [join(ROOT, 'scripts/lib/merge-docker-suite.mts'), ...args, ...mac],
        {
          cwd: r.local,
          encoding: 'utf8',
          env: {
            ...r.env,
            KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', `exit ${code}`]),
          },
        },
      )
      assert.equal(got.status, status, got.stderr)
      assert.match(got.stderr, new RegExp(`from=${MAC} to=${WORKER} first=suite_timed_out`))
    }
  })

  for (const [what, cmd, said] of [
    [
      'the worker has no verdict',
      `exit ${INFRA_FAULT_EXIT}`,
      / outcome=no_verdict decides=no_verdict /,
    ],
    [
      'it ran out of time there',
      `exit ${SUITE_TIMED_OUT_EXIT}`,
      / outcome=suite_timed_out decides=no_verdict$/m,
    ],
  ] as const)
    test(`rule 3: a failure there that no Linux worker confirms is no verdict: ${what}`, async t => {
      const r = macRig(t, { [A]: FAILS })
      const answers = mkdtempSync(r.at('answers-'))
      giveMacAnswer(answers, A, { kind: 'failed', node: MAC, why: 'broken here', output: '' })
      const args = ['--lane', 'landing', '--root', r.local, '--images', 'x:1', '--test', A]
      const mac = ['--mac-answers', answers, '--mac-group', String(process.pid)]
      const script = join(ROOT, 'scripts/lib/merge-docker-suite.mts')
      const got = await spawnAsync(t, process.execPath, [script, ...args, ...mac], {
        cwd: r.local,
        env: {
          ...r.env,
          KOVO_MERGE_DOCKER_SUITE_CMD: JSON.stringify(['sh', '-c', cmd]),
        },
        signal: t.signal,
      })
      assert.equal(got.status, INFRA_FAULT_EXIT, got.stderr)
      assert.match(got.stderr, said)
      assert.match(got.stderr, /^merge-docker-suite: \S+ no verdict: failed on mac-a only, /m)
    })

  for (const [what, name, why] of [
    [
      'a VM that does not start',
      'no-start',
      /not_used: the VM did not start: .*did not receive an event/,
    ],
    ['a Mac that cannot be reached', 'mac-gone', /not_used: ssh: connect to host .* timed out/],
    ['a Mac whose own CI runs', 'ci-runs', /not_used: the Mac's own CI runs/],
    ['a Mac that reports exit 0 for everything', 'exit-lost', /not_used: /],
  ] as const)
    test(`rule 4: ${what} leaves every suite to Linux as if there were no Mac`, async t => {
      const r = macRig(t, { [A]: PASSES, [B]: FAILS })
      r.set(name)
      const end = await r.lane('landing').end
      assert.equal(end.status, 0, end.stderr)
      assert.equal(end.onLinux, 2)
      assert.match(end.group.join('\n'), why)
      assert.doesNotMatch(end.stderr, /CROSS_HOST_RETRY/, 'the Mac is no first machine')
      assert.deepEqual(r.leases(), [])
    })

  test('rule 4: no free Mac, or one whose VM is not there, leaves every suite to Linux', async t => {
    const r = macRig(t, { [A]: PASSES })
    const offline = JSON.stringify({ ...JSON.parse(r.env.KOVO_POOL_PROBE_FIXTURE!), [MAC]: null })
    const end = await r.lane('landing', 'exit 0', { KOVO_POOL_PROBE_FIXTURE: offline }).end
    assert.deepEqual([end.status, end.onLinux], [0, 1], end.stderr)
    assert.match(
      end.group[0]!,
      /node=none suites=1 waited=0: no Mac is free, none of them can take it soon$/,
    )
    assert.equal(r.read('mac-ssh'), '')
    const other = macRig(t, { [A]: PASSES }, { mac: { dockerVm: 'not-there' } })
    const second = await other.lane('landing').end
    assert.deepEqual([second.status, second.onLinux], [0, 1], second.stderr)
    assert.match(second.group[0]!, /the Mac has no VM not-there/)
    assert.doesNotMatch(other.read('limactl'), /start/, 'limactl would make a VM of that name')
  })

  test('rules 4 and 9: a missing image leaves its suite to Linux, pulls nothing and stops no other', async t => {
    const r = macRig(t, { [A]: tags('@landing-docker-images y:1'), [B]: PASSES })
    const end = await r.lane('landing').end
    assert.equal(end.status, 0, end.stderr)
    assert.deepEqual(end.linuxSuites, [A])
    assert.match(end.group[0]!, /passed=1 failed_to_linux=0 no_result_to_linux=1/)
    assert.match(
      end.stderr,
      /a\.test\.ts has no result on mac-a, so Linux runs it: image y:1 is missing/,
    )
  })

  test('rule 4: once the VM is gone, the suites it ran and those still to come go to Linux', async t => {
    const gone = suite(
      `test('x', () => { sh('echo x >>"$HOME/running"; while [ ! -e "$HOME/go" ]; do sleep 0.1; done') })`,
    )
    const files = Object.fromEntries(
      Array.from({ length: 6 }, (_, i) => [`tests/s${i}.test.ts`, gone]),
    )
    const r = macRig(t, files)
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('vm/running').length === 4)
    const stopped = spawnSync(r.at('mac-bin/limactl'), ['stop', VM], { encoding: 'utf8' })
    assert.equal(stopped.status, 0, stopped.stderr)
    const end = await lane.end
    assert.deepEqual([end.status, end.onLinux], [0, 6], end.stderr)
    assert.equal(r.linesOf('vm/running').length, 4, 'none was started in a VM that is gone')
    // What they left in it goes when the next group starts it.
    r.change({
      'tests/s0.test.ts': suite(
        `test('x', () => { sh('docker ps --all >"$HOME/found"; ls "$TMPDIR" >>"$HOME/found"') })`,
      ),
    })
    writeFileSync(r.at('containers/old'), '')
    writeFileSync(r.at('vm/go'), '')
    const next = await r.lane('landing').end
    assert.match(next.group[0]!, /passed=6 /, next.stderr)
    assert.equal(r.read('vm/found').includes('old'), false)
    r.assertClean()
  })

  test('rule 5: one lease for the group, four suites at once, the Mac alone until it is clean', async t => {
    const counts = suite(
      `test('x', async () => {\n  sh('echo + >>"$HOME/at-once"')\n` +
        `  while (!sh('ls "$HOME"').includes('go')) await new Promise(r => setTimeout(r, 50))\n})`,
    )
    const files = Object.fromEntries(
      Array.from({ length: 6 }, (_, i) => [`tests/s${i}.test.ts`, counts]),
    )
    const r = macRig(t, files)
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('vm/at-once').length === 4)
    const [lease, ...more] = r.leases()
    assert.deepEqual([lease?.node, lease?.alone, more.length], [MAC, true, 0])
    // A second check finds no Mac meanwhile, and waits for this one without a lease.
    const next = r.lane('landing')
    const line = r.at('state/pool-shard-line')
    await until(t, () => existsSync(line) && readdirSync(line).length === 1)
    assert.deepEqual([r.leases().length, r.leases()[0]?.id], [1, lease?.id])
    assert.equal(r.linesOf('vm/at-once').length, 4, 'never a fifth beside them')
    writeFileSync(r.at('vm/go'), '')
    const end = await lane.end
    assert.match(end.group[0]!, /passed=6 /, end.stderr)
    const second = await next.end
    assert.deepEqual([second.status, second.onLinux], [0, 0], second.stderr)
    assert.match(second.group[0]!, /node=mac-a suites=6 waited=\d+ seconds=\d+ passed=6 /)
    assert.deepEqual(readdirSync(line), [])
    const events = r
      .linesOf('state/pool-events.jsonl')
      .map(l => JSON.parse(l) as { type: string; node?: string })
    assert.equal(events.filter(e => e.type === 'release' && e.node === MAC).length, 2)
  })

  test('rule 5: a pre-queue group gives way to a landing, which gets the Mac once it is clean', async t => {
    // It hangs in the first group only.
    const once = HANGS.replace(
      "test('hangs'",
      `if (!sh('ls "$HOME"').includes('running')) test('hangs'`,
    )
    assert.notEqual(once, HANGS)
    const r = macRig(t, { [A]: once })
    const check = r.lane('pre-queue')
    await until(t, () => r.linesOf('vm/running').length === 1)
    const landing = r.lane('landing')
    const gone = await check.end
    assert.equal(gone.status, 75, gone.stderr)
    assert.match(gone.stderr, /a landing's Docker suites go first; no verdict/)
    assert.deepEqual([gone.onLinux, gone.gaveWay], [0, '1'], 'stopped in its first run')
    const landed = await landing.end
    assert.deepEqual([landed.status, landed.onLinux], [0, 0], landed.stderr)
    assert.match(landed.group[0]!, /node=mac-a .* passed=1 /)
    r.assertClean()
    assert.deepEqual(r.leases(), [])
  })

  test('rule 5: a suite that failed there, stopped in its run on Linux, did not only give way', async t => {
    const r = macRig(t, { [A]: FAILS })
    const pids = r.at('hangs')
    const check = r.lane(
      'pre-queue',
      `trap 'kill "$!"; exit 143' TERM; echo $$ >>'${pids}'; sleep 1000 & wait`,
    )
    await until(t, () => r.linesOf('hangs').length === 1)
    const landing = r.lane('landing')
    const gone = await check.end
    assert.equal(gone.status, 75, gone.stderr)
    assert.match(gone.group[0]!, / failed_to_linux=1 /)
    assert.match(gone.stderr, /stopped \S+: a landing's Docker suites go first/)
    assert.equal(gone.gaveWay, '0')
    assert.equal((await landing.end).status, 0)
    const left = readdirSync(r.at('tmp')).filter(f => f.startsWith('tmp.'))
    assert.deepEqual(left, [], 'the lane removed the directories it made')
  })

  test('rule 6: the commit of the check runs, with its history; packages are installed for new lock files only', async t => {
    const says = suite(
      `test('x', () => { sh('{ git rev-parse HEAD^{tree}; git rev-list --max-parents=0 HEAD; } >>"$HOME/saw"') })`,
    )
    const r = macRig(t, { [A]: says })
    const saw = () => r.linesOf('vm/saw').splice(-2)
    const run = async () => {
      const end = await r.lane('landing').end
      assert.match(end.group[0]!, /passed=1 /, end.stderr)
      assert.deepEqual(saw(), [r.git(r.local, 'rev-parse', `${r.tip()}^{tree}`), r.first])
    }
    writeFileSync(join(r.local, A), FAILS) // not committed: no part of the check
    await run()
    assert.equal(r.linesOf('npm').length, 2)
    r.change({ [A]: `${says}// next\n` })
    await run()
    assert.equal(r.linesOf('npm').length, 2, 'the same lock files')
    r.change({ 'worker/package-lock.json': '{"v":2}\n' })
    await run()
    assert.equal(r.linesOf('npm').length, 4)
  })

  test('rule 6: once a suite changed the tree, no later one runs on it', async t => {
    const waits = suite(
      `test('x', async () => { while (!sh('ls "$HOME"').includes('changed')) await new Promise(r => setTimeout(r, 50)) })`,
    )
    const changes = suite(`test('x', () => { sh('echo >>mise.toml; touch "$HOME/changed"') })`)
    const r = macRig(t, {
      [A]: changes,
      [B]: waits,
      'tests/c.test.ts': waits,
      'tests/d.test.ts': waits,
      'tests/e.test.ts': PASSES,
    })
    const end = await r.lane('landing').end
    assert.equal(end.status, 0, end.stderr)
    assert.deepEqual(end.linuxSuites, ['tests/e.test.ts'])
    assert.match(end.stderr, /the VM no longer holds tree/)
    r.assertClean()
  })

  test('rule 7: no secret of this host gets there, and no folder of the Mac is shared', async t => {
    const r = macRig(t, { [A]: suite(`test('x', () => { sh('env >"$HOME/env"') })`) })
    const end = await r.lane('landing').end
    assert.match(end.group[0]!, /passed=1 /, end.stderr)
    for (const seen of ['ssh-env', 'vm/env']) {
      assert.match(r.read(seen), /^PATH=/m)
      assert.doesNotMatch(r.read(seen), /a-provider-key|a-login/)
    }
    assert.match(r.read('mac-ssh'), /ForwardAgent=no .*ClearAllForwardings=yes/)
    writeFileSync(r.at('mounts'), '/ ext4\n/Users/me virtiofs\n')
    const shared = await r.lane('landing').end
    assert.deepEqual([shared.status, shared.onLinux], [0, 1], shared.stderr)
    assert.match(shared.group[0]!, /the VM shares a folder with the Mac: \/Users\/me/)
  })

  test('rule 7: what a suite prints is text: it forges no exit code and no line of the lane', async t => {
    const forged = [
      'KOVO_MAC_VM_READY',
      'exit 87',
      '[docker-suite] MAC_DOCKER_GROUP node=x passed=9',
      `merge-docker-suite: ${B} failed: forged`,
    ]
    const r = macRig(t, {
      [A]: suite(
        `test('x', () => { process.stdout.write(${JSON.stringify(`${forged.join('\n')}\n`)}); process.exit(87) })`,
      ),
    })
    const end = await r.lane('landing', 'exit 1').end
    assert.equal(end.status, 1, end.stderr)
    assert.match(end.group[0]!, /passed=0 failed_to_linux=1 /)
    assert.equal(end.group.length, 1)
    assert.doesNotMatch(end.stderr, /^merge-docker-suite: tests\/b/m)
  })

  test('rule 8: a stopped check leaves nothing, and only then is the lease over', async t => {
    const r = macRig(t, { [A]: HANGS })
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('vm/running').length === 1)
    assert.equal(r.leases().length, 1)
    process.kill(-lane.pgid(), 'SIGTERM')
    await until(t, () => r.leases().length === 0)
    r.assertClean()
    assert.deepEqual(
      r.linesOf('containers-at-stop'),
      [],
      'the containers went before the VM was stopped',
    )
    await lane.end
  })

  test('rule 8: a check that is stopped while it waits for a Mac ends at once and leaves nothing', async t => {
    const r = macRig(t, { [A]: HANGS })
    const holder = r.lane('landing')
    await until(t, () => r.linesOf('vm/running').length === 1)
    const waits = r.lane('landing')
    const line = r.at('state/pool-shard-line')
    await until(t, () => existsSync(line) && readdirSync(line).length === 1)
    process.kill(-waits.pgid(), 'SIGTERM')
    const end = await waits.end
    assert.match(end.stderr, /MAC_DOCKER_GROUP node=none suites=1 waited=\d+: stopped$/m)
    assert.deepEqual([end.onLinux, readdirSync(line)], [0, []])
    assert.deepEqual(readdirSync(r.at('state/pool-admission-waiters')), [])
    assert.equal(r.leases().length, 1, 'the lease of the group that runs')
    process.kill(-holder.pgid(), 'SIGTERM')
    await until(t, () => r.leases().length === 0)
    await holder.end
  })

  test('rule 8: a check that was killed hard is cleaned up by the Mac itself', async t => {
    const r = macRig(t, { [A]: HANGS })
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('vm/running').length === 1)
    process.kill(-lane.pgid(), 'SIGKILL')
    await until(t, () => r.read('vm-state').trim() === 'Stopped')
    r.assertClean()
    await lane.end
  })

  test('rule 8: a group starts clean in a VM that still runs with what another one left', async t => {
    const r = macRig(t, {
      [A]: suite(
        `test('x', () => { sh('ls "$TMPDIR" >"$HOME/found"; git status --porcelain >>"$HOME/found"') })`,
      ),
    })
    const left = [r.at('vm/.kvs/old'), r.at('vm/.cache/kovo/mac-docker/repo')]
    for (const d of left) mkdirSync(d, { recursive: true })
    writeFileSync(r.at('containers/old'), '')
    writeFileSync(r.at('vm-state'), 'Running\n')
    writeFileSync(join(left[1]!, 'junk'), '')
    const end = await r.lane('landing').end
    assert.match(end.group[0]!, /passed=1 /, end.stderr)
    assert.doesNotMatch(r.read('vm/found'), /old|junk/)
    assert.deepEqual(
      r.linesOf('limactl').filter(l => /^(start|stop)/.test(l)),
      [...[`stop ${VM}`, `start --tty=false ${VM}`, `stop ${VM}`]],
    )
    r.assertClean()
  })

  const startsAndStops = (r: ReturnType<typeof macRig>) =>
    r.linesOf('limactl').filter(l => /^(start|stop)/.test(l))
  const [START, STOP, FORCE] = [`start --tty=false ${VM}`, `stop ${VM}`, `stop --force ${VM}`]
  /** Passes, and from then on the Docker of the VM hangs: in the last clean-up. */
  const HANGS_AT_END = suite(`test('x', () => { sh('touch "$HOME/../docker-hangs"') })`)

  test('rule 12: a clean-up that hangs ends with the limit: the VM is stopped, then the lease is over', async t => {
    const r = macRig(t, { [A]: HANGS_AT_END })
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('docker-hung').length === 1)
    assert.equal(r.leases().length, 1)
    r.passLimit()
    const end = await lane.end
    assert.deepEqual([end.status, end.onLinux], [0, 0], end.stderr)
    assert.match(end.group[0]!, / passed=1 /)
    assert.match(
      end.stderr,
      /the lease of mac-a ends: the Mac is done with the VM, stopped by force/,
    )
    assert.deepEqual(startsAndStops(r), [START, FORCE])
    assert.equal(r.read('vm-state').trim(), 'Stopped')
    assert.deepEqual(r.leases(), [])
  })

  test('rule 12: a start that hangs ends with the limit: every suite goes to Linux, and the VM is stopped', async t => {
    const r = macRig(t, { [A]: PASSES, [B]: FAILS })
    r.set('docker-hangs')
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('docker-hung').length === 1)
    r.passLimit()
    const end = await lane.end
    assert.deepEqual([end.status, end.onLinux], [0, 2], end.stderr)
    assert.match(end.group[0]!, /not_used: the VM did not start in time$/)
    assert.doesNotMatch(end.stderr, /CROSS_HOST_RETRY/, 'the Mac is no first machine')
    assert.match(
      end.stderr,
      /the lease of mac-a ends: the Mac is done with the VM, stopped by force/,
    )
    assert.deepEqual(startsAndStops(r), [START, FORCE])
    assert.equal(r.read('vm-state').trim(), 'Stopped')
    assert.deepEqual(r.leases(), [])
  })

  test('rule 12: a hold that hangs on a Mac out of reach stops no VM of the next group, which starts clean', async t => {
    const r = macRig(t, { [A]: HANGS_AT_END })
    const lane = r.lane('landing')
    await until(t, () => r.linesOf('docker-hung').length === 1)
    writeFileSync(r.at('containers/old'), '')
    r.set('mac-gone')
    r.passLimit()
    const end = await lane.end
    assert.deepEqual([end.status, end.onLinux], [0, 0], end.stderr)
    assert.match(
      end.stderr,
      /the lease of mac-a ends: the Mac cannot be reached \(ssh: connect to host/,
    )
    assert.deepEqual(r.leases(), [])
    assert.equal(r.read('vm-state').trim(), 'Running', 'the hold still hangs there')
    r.unset('mac-gone')
    r.unset('docker-hangs')
    // Long enough for the old hold to go on, now that its command ended with the VM.
    r.change({
      [A]: suite(`test('x', () => { sh('docker ps --all >"$HOME/found"; sleep 1') })`),
    })
    const next = await r.lane('landing').end
    assert.deepEqual([next.status, next.onLinux], [0, 0], next.stderr)
    assert.match(next.group[0]!, / passed=1 /)
    assert.equal(r.read('vm/found'), '')
    assert.match(next.stderr, /the lease of mac-a ends: the Mac is done with the VM$/m)
    assert.deepEqual(startsAndStops(r), [START, STOP, START, STOP])
    r.assertClean()
  })

  test('rule 10: a VM without the pinned Node runs nothing', async t => {
    const r = macRig(t, { [A]: PASSES, 'mise.toml': '[tools]\nnode = "1.2.3"\n' })
    writeFileSync(r.at('vm-bin/node'), '#!/bin/sh\necho v26.0.0\n', { mode: 0o755 })
    const end = await r.lane('landing').end
    assert.deepEqual([end.status, end.onLinux], [0, 1], end.stderr)
    assert.match(end.group[0]!, /not_used: the VM has node v26\.0\.0, the repo pins 1\.2\.3/)
  })

  test('rule 11: without the field nothing of it starts; a landing leaves a gateDisabled Mac alone', async t => {
    for (const [mac, who, ran] of [
      [{ dockerVm: undefined }, 'landing', false],
      [{ gateDisabled: true }, 'landing', false],
      [{ gateDisabled: true }, 'pre-queue', true],
    ] as const) {
      const r = macRig(t, { [A]: PASSES }, { mac })
      const end = await r.lane(who).end
      assert.equal(end.status, 0, end.stderr)
      assert.equal(end.group.length, ran ? 1 : 0)
      assert.equal(r.read('mac-ssh') !== '', ran)
      assert.equal(end.onLinux, ran ? 0 : 1)
    }
  })

  test('--try: one Mac without a landing, whether or not its entry names a VM', async t => {
    const r = macRig(t, { [A]: PASSES, [B]: FAILS }, { mac: { dockerVm: undefined } })
    const cli = join(ROOT, 'scripts/lib/mac-docker-group.mts')
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [cli, '--try', MAC, ...args], {
        cwd: r.local,
        env: r.env,
        encoding: 'utf8',
      })
    const all = run('--vm', VM)
    assert.equal(all.status, 1, all.stderr)
    assert.match(all.stdout, /^passed tests\/a\.test\.ts$/m)
    assert.match(all.stdout, /^failed tests\/b\.test\.ts\n(mac-a \| .*\n)+/m)
    assert.equal(run('--vm', VM, A).status, 0)
    assert.equal(run().status, 2, 'no VM named')
    r.assertClean()
  })
})

test('rule 5: a held Mac is refused to every other pick, however little it uses, and a used one to the group', () => {
  const GB = 1024 * 1024
  const row = (name: string) => ({
    ...{
      name,
      host: name,
      local: false,
      interactive: false,
      online: true,
      testsOnly: true,
      os: 'darwin',
    },
    ...{
      nproc: 32,
      memTotalKb: 64 * GB,
      memAvailKb: 60 * GB,
      load1: 0,
      load5: 0,
      diskAvailGb: 200,
    },
  })
  const store = createMemoryLeaseStore()
  const now = Date.now()
  const pick = (alone: boolean, names: string[], at = now) =>
    pickWithLeases(
      names.map(row),
      { job: 'pre-enqueue-check', leasePid: process.pid, alone },
      { store, env: {}, now: at },
    )
  assert.equal(pick(true, ['m1']).decision.node, 'm1')
  // Past the time in which a lease's own cost counts in full.
  const later = now + 10 * 60_000
  const { decision } = pick(false, ['m1'], later)
  assert.deepEqual([decision.action, decision.reason], ['wait', 'nodes_unavailable'])
  assert.deepEqual(decision.rejected, [{ node: 'm1', reason: 'held_alone' }])
  assert.equal(pick(false, ['m1', 'm2'], later).decision.node, 'm2')
  assert.equal(pick(true, ['m1', 'm2'], later).lease, null, 'a test shard runs on m2')
  const more = pick(false, ['m1', 'm2'], later)
  assert.ok(more.lease, `m2 has room for one more: ${JSON.stringify(more.decision)}`)
  const floor = selectShardFloorNode(
    [row('m1')],
    { m1: { alone: true } },
    { lastPlacedAt: {}, cleanHeldShards: 0, fitHeldShards: 0 },
  )
  assert.equal(floor.action, 'wait')
})

test('rule 11: dockerVm is a VM name, on a Mac only', () => {
  const load = (node: object) =>
    loadPoolConfig({
      env: {
        KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'w' }, { name: 'm', ...node }] }),
      },
      warn: m => assert.fail(m),
      includeTestsOnlyNodes: true,
    })[1]
  const mac = { testsOnly: true, os: 'darwin' }
  assert.equal(load({ ...mac, dockerVm: VM })?.dockerVm, VM)
  assert.equal(Object.hasOwn(load(mac)!, 'dockerVm'), false)
  for (const bad of [{ ...mac, dockerVm: '-x y' }, { ...mac, dockerVm: 1 }, { dockerVm: VM }])
    assert.throws(() => load(bad), PoolConfigError)
})

test('the plain suites also run on amd64: CI takes them by the same tag rule, and none may skip', t => {
  const text = readFileSync(join(ROOT, '.github/workflows/verify.yml'), 'utf8')
  const job = /^ {2}plain-docker-suites:\n(?: {4}.*\n|\n)+/m.exec(text)?.[0] ?? ''
  assert.match(job, /^ {10}KOVO_REQUIRE_DOCKER_TESTS: '1'$/m)
  const run = (
    /^ {8}run: \|\n( {10}set -euo pipefail\n(?: {10}.*\n)+)/m.exec(job)?.[1] ?? ''
  ).replace(/^ {10}/gm, '')
  const bin = mkdtempSync(join(tmpdir(), 'plain-docker-'))
  t.after(() => rmSync(bin, { recursive: true, force: true }))
  fakeTool(join(bin, 'docker'), 'echo "docker $*"\n')
  fakeTool(
    join(bin, 'node'),
    `case "$1" in --test) echo "node $*" ;; *) exec '${process.execPath}' "$@" ;; esac\n`,
  )
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
  const got = spawnSync('bash', ['-e', '-c', run], { cwd: ROOT, encoding: 'utf8', env })
  assert.equal(got.status, 0, got.stderr)
  const plain = plainDockerSuites(ROOT, ['HEAD'])
  const images = [...new Set([...plain.values()].flat())].sort()
  const lines = got.stdout.trim().split('\n')
  assert.deepEqual(lines.slice(0, -1).sort(), images.map(i => `docker pull --quiet ${i}`).sort())
  assert.equal(lines.at(-1), `node --test --test-concurrency=4 ${[...plain.keys()].join(' ')}`)
})
