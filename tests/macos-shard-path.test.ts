/**
 * The path of a pre-queue test shard on a macOS pool node: the ssh probe and its exit-code proof, the shard receipt, the
 * worktree and temp-folder clean-up, the priority lane, the CPU readers, the merge queue's process readers and the
 * babysitter's sweep. No Mac is needed: `ps`, `sysctl`, `vm_stat`,
 * `df` and `uname` answer with output in the form macOS prints, and `lsof` tells the real folders of this host's
 * processes in lsof's own format, so the clean-up works on real processes. The scripts under test are the shipped ones.
 */
import assert from 'node:assert/strict'
import { type ChildProcess, execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { type Metrology, metrology } from '../scripts/lib/gate-unit-metrology.mts'
import {
  hostSystem,
  macCpuTimes,
  parseMacCommands,
  parseMacEnviron,
  reapedChildCpuMs,
} from '../scripts/lib/host-counters.mts'
import {
  liveDispatchOwners,
  liveDispatchOwns,
  macEnvironMayServe,
  type ProcessRow,
} from '../scripts/lib/merge-train-dispatch-owners.mts'
import { BOOT_ID_SH, REMOTE_OWNER_FILE } from '../scripts/lib/node-boot-identity.mts'
import { classifyRemoteExecEnd } from '../scripts/lib/pool-exec-exit.mts'
import { probeRemote, REMOTE_PROBE_SCRIPT, type SshExec } from '../scripts/lib/pool-node-probe.mts'
import { remoteWorktreeLifecycle } from '../scripts/lib/pool-remote-run.mts'
import { shardVerdict } from '../scripts/lib/pre-enqueue-tree-result.mts'
import { procTreeTicks } from '../scripts/lib/proc-tree-cpu.mts'
import { REMOTE_TMP_GC_JS } from '../scripts/lib/remote-tmp-gc.mts'
import { startForTest } from './helpers/spawn-async.ts'

const ROOT = new URL('..', import.meta.url).pathname
/** A Mac says so instead of passing: a file with a skipped case runs again on Linux. */
const ONLY_LINUX = 'the last checks need the /proc of Linux'
const lib = (name: string) => pathToFileURL(join(ROOT, 'scripts/lib', name)).href

const VM_STAT = `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               12345.
Pages active:                            303094.
Pages inactive:                          301325.
Pages speculative:                          966.
Pages throttled:                              0.
Pages wired down:                        137302.
Pages purgeable:                           4480.
"Translation faults":                 468213221.
Pages copy-on-write:                   11222333.
File-backed pages:                       120000.
`
const AVAIL_KB = ((12345 + 301325 + 966 + 4480) * 16384) / 1024
const BOOT_UUID = '5C2D7A10-93B4-4E0E-9C1A-0F6E4B7D2A11'
const SYSCTL: Readonly<Record<string, string>> = {
  'vm.loadavg': '{ 2.31 2.10 1.98 }',
  'hw.ncpu': '10',
  'hw.memsize': '17179869184',
  'kern.bootsessionuuid': BOOT_UUID,
  'kern.boottime': '{ sec = 1767000000, usec = 123456 } Mon Dec 29 09:20:00 2025',
}
/** `ps -o pid= -o ppid= -o pgid= -o stat= -o etime= -o args=`: a fresh gate, a settled tsc, a login shell, a zombie. */
const PS_PROBE = `    1     0     1 Ss   12-03:04:05 /sbin/launchd
  501     1   501 S          00:09 bash scripts/worker-gate.sh
  777     1   777 R+   01-02:03:04 node /opt/x/tsc -p .
  800     1   800 Ss      02:03:04 -bash
  900   800   900 Z              - (node)
`
const DF = `Filesystem   1024-blocks      Used Available Capacity  Mounted on
/dev/disk3s5   482797652 201234567 250000000    45%    /System/Volumes/Data
`

type Shims = Readonly<Record<string, string>>
const cat = (text: string) => `cat <<'__EOF__'\n${text.trimEnd()}\n__EOF__`
const sysctlShim = (over: Shims = {}) =>
  `[ "$1" = -n ] || exit 64\ncase "$2" in\n${Object.entries({ ...SYSCTL, ...over })
    .map(([k, v]) => `${k}) ${v === '' ? 'exit 1' : `echo '${v}'`};;`)
    .join('\n')}\n*) exit 1;; esac`
const MAC: Shims = {
  uname: 'case "$1" in -m) echo arm64;; *) echo Darwin;; esac',
  sysctl: sysctlShim(),
  vm_stat: cat(VM_STAT),
  ps: cat(PS_PROBE),
  df: cat(DF),
}

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-mac-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}
/** A PATH with `shims` first. */
function shimPath(t: TestContext, shims: Shims): string {
  const bin = join(scratch(t), 'bin')
  mkdirSync(bin)
  for (const [name, body] of Object.entries(shims)) {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  return `${bin}:${process.env.PATH}`
}
/** Module that makes a node process take the macOS side. */
function darwinPreload(t: TestContext): string {
  const file = join(scratch(t), 'darwin.cjs')
  writeFileSync(file, `Object.defineProperty(process, 'platform', { value: 'darwin' })\n`)
  return file
}

/** Probe a node whose ssh runs the real script here; `exit` rewrites the code ssh reports. */
async function probe(t: TestContext, shims: Shims, exit = (code: number | null) => code) {
  const env = { HOME: scratch(t), PATH: shimPath(t, shims) }
  const exec: SshExec = async (_host, script) => {
    const r = spawnSync('sh', ['-c', script], { encoding: 'utf8', env })
    const code = exit(r.status)
    return { code, stdout: r.stdout, ...(code === 0 ? {} : { error: `exit_${code}` }) }
  }
  return probeRemote({ name: 'mac-1', host: 'mac-1' } as never, { exec })
}
const offline = async (t: TestContext, shims: Shims, exit?: (code: number | null) => number) => {
  const n = await probe(t, shims, exit)
  return n.online ? 'online' : n.offlineReason
}

test('a Mac probe reads load, cores, memory, disk and processes', async t => {
  const n = await probe(t, MAC)
  assert.ok(n.online, JSON.stringify(n))
  assert.deepEqual([n.load1, n.load5, n.nproc], [2.31, 2.1, 10])
  assert.deepEqual([n.memTotalKb, n.memAvailKb], [16 * 1024 * 1024, AVAIL_KB])
  assert.equal(n.diskAvailGb, Math.round((250000000 / 1024 / 1024) * 10) / 10)
  assert.equal(n.hasKvm, false)
  assert.ok(n.heavyProcs && 'gate' in n.heavyProcs, JSON.stringify(n.heavyProcs))
  const heavy = n.heavyProcs as unknown as {
    total: number
    kindCores: { gate: number; tsc: number }
  }
  assert.equal(heavy.total, 2)
  // 9 s into the 45 s ramp from 8 to 2 cores; the day-old tsc is settled. An unread age would give the gate 2.
  assert.deepEqual([heavy.kindCores.gate, heavy.kindCores.tsc], [6.8, 2])
})

test('a Mac whose ssh turns every exit code into 0, or into another one, is offline', async t => {
  assert.equal(await offline(t, MAC, () => 0), 'ssh_exit_code_lost')
  assert.equal(await offline(t, MAC, () => 1), 'exit_1')
  // A failed read under the same ssh is still the lost code: that is what makes the node unusable.
  assert.equal(await offline(t, { ...MAC, ps: 'exit 1' }, () => 0), 'ssh_exit_code_lost')
})

test('a Mac value that is missing or odd is an error, never a zero', async t => {
  const cases: readonly (readonly [string, Shims])[] = [
    ['mac_loadavg', { sysctl: sysctlShim({ 'vm.loadavg': '' }) }],
    ['mac_loadavg', { sysctl: sysctlShim({ 'vm.loadavg': '{ 2,31 2,10 1,98 }' }) }],
    ['mac_ncpu', { sysctl: sysctlShim({ 'hw.ncpu': '' }) }],
    ['mac_memsize', { sysctl: sysctlShim({ 'hw.memsize': 'unknown' }) }],
    ['mac_vm_stat', { vm_stat: 'exit 1' }],
    ['mac_vm_stat', { vm_stat: cat(VM_STAT.replace(/Pages purgeable.*\n/, '')) }],
    ['mac_vm_stat', { vm_stat: cat(VM_STAT.replace('page size of 16384 bytes', '')) }],
    ['mac_vm_stat', { vm_stat: cat(VM_STAT.replace('301325', '301325000')) }],
    ['mac_df', { df: 'exit 1' }],
    ['ps_failed', { ps: 'exit 1' }],
    ['ps_unreadable', { ps: 'exit 0' }],
    ['ps_unreadable', { ps: cat(PS_PROBE.replace('00:09', 'soon')) }],
  ]
  for (const [reason, over] of cases)
    assert.equal(await offline(t, { ...MAC, ...over }), reason, JSON.stringify(over))
})

test('a system that is neither is named, and a Linux probe keeps its line and exit 0', async t => {
  assert.equal(
    await offline(t, { ...MAC, uname: 'echo FreeBSD' }, c => c ?? 1),
    'unsupported_system_FreeBSD',
  )
  assert.throws(() => hostSystem('freebsd'), /unsupported_system_freebsd/)
  if (process.platform !== 'linux') return t.skip(ONLY_LINUX)
  const r = spawnSync('sh', ['-c', REMOTE_PROBE_SCRIPT], { encoding: 'utf8' })
  assert.deepEqual([r.status, r.stdout.trim().split('\n').length], [0, 1], r.stdout)
  assert.equal(await offline(t, {}), 'online')
  assert.equal(await offline(t, { ps: 'exit 1' }), 'ps_failed')
})

test('a shard passes only on a receipt that agrees with the exit code', () => {
  const files = ['tests/a.test.ts']
  const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 's' }
  const line = (o: object) => `PRE_ENQUEUE_RESULT ${JSON.stringify({ ...o, ...stats })}\n`
  const pass = line({ ok: true, tsc: 'skipped:shard', ran: files })
  const failure = { reason: 'fast-test', detail: 'd', failedFiles: files, firstError: 'e' }
  const red = line({ ok: false, ...failure })
  const kind = (status: number, out: string) => {
    const v = shardVerdict(status, out, 'mac-1', files, true)
    return v.kind === 'conclusive' ? v.value.ok : v.kind
  }
  assert.deepEqual([kind(0, pass), kind(1, red)], [true, false])
  // The Tailscale fault: a red shard, or one that died before its receipt, behind exit 0.
  assert.deepEqual([kind(0, red), kind(0, '')], ['inconclusive', 'inconclusive'])
  // pool-exec: the read-back code decides, a contradicting ssh code is a transport fault.
  assert.equal(classifyRemoteExecEnd(0, 1).kind, 'transport')
  assert.equal(classifyRemoteExecEnd(0, null).kind, 'transport')
})

// --- clean-up on real processes -------------------------------------------------------------------------------

/** lsof's `-F pn` answer for this user's real processes; `KOVO_HIDE_PID` is a process whose folder it cannot read. */
const LSOF_JS = `
const fs = require('node:fs')
for (const pid of fs.readdirSync('/proc').filter(p => /^[0-9]+$/.test(p))) {
  try {
    if (fs.statSync('/proc/' + pid).uid !== process.getuid()) continue
    const cwd = fs.readlinkSync('/proc/' + pid + '/cwd')
    if (pid !== process.env.KOVO_HIDE_PID) console.log('p' + pid + '\\nfcwd\\nn' + cwd)
  } catch {}
}
process.exitCode = 1`
function cleanupShims(t: TestContext): Shims {
  const node = `exec '${process.execPath}'`
  const real = existsSync('/proc/self/cwd')
  return {
    node: `${node} -r '${darwinPreload(t)}' "$@"`,
    sysctl: sysctlShim(),
    ...(real ? { lsof: `${node} -e '${LSOF_JS.replaceAll("'", `'\\''`)}'` } : {}),
  }
}
function sleeper(t: TestContext, cwd: string, script = 'exec sleep 300'): ChildProcess {
  return startForTest(t, 'sh', ['-c', script], { cwd, env: process.env }).child
}
const ended = (c: ChildProcess) =>
  c.signalCode !== null ? c.signalCode : new Promise(r => c.once('exit', (_, sig) => r(sig)))
/** State letter of a live process (`T` = stopped), or '' when it is gone. */
const state = (c: ChildProcess) =>
  spawnSync('ps', ['-o', 'stat=', '-p', String(c.pid)], { encoding: 'utf8' }).stdout.trim()[0] ?? ''

function dispose(t: TestContext, wt: string, shims: Shims) {
  const script = `REMOTE_REPO=/nonexistent\n${remoteWorktreeLifecycle(75)}\nremote_worktree_dispose "$1" 1 0`
  return spawnSync('sh', ['-c', script, 'sh', wt], {
    encoding: 'utf8',
    cwd: '/',
    env: { ...process.env, PATH: shimPath(t, shims) },
  })
}

test('the worktree clean-up kills strays in the worktree and leaves a sibling worktree alone', async t => {
  const root = scratch(t)
  const [wt, sibling] = [join(root, 'wt'), join(root, 'wt2')]
  for (const d of [join(wt, 'sub'), sibling]) mkdirSync(d, { recursive: true })
  const stray = sleeper(t, wt)
  const deep = sleeper(t, join(wt, 'sub'))
  const other = sleeper(t, sibling)
  // One group with a member in each worktree: only the member inside may go.
  const mixed = sleeper(t, sibling, `(cd '${wt}' && exec sleep 300) & echo $! > '${root}/in'; wait`)
  while (!existsSync(join(root, 'in')) || readFileSync(join(root, 'in'), 'utf8') === '')
    await new Promise(r => setTimeout(r, 5))
  const r = dispose(t, wt, cleanupShims(t))
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /SIGKILLed 3 process\(es\)/)
  assert.deepEqual(await Promise.all([ended(stray), ended(deep)]), ['SIGKILL', 'SIGKILL'])
  assert.equal(state(other), 'S')
  // The shell in the sibling saw its child die and ended by itself, not by a signal.
  assert.equal(await ended(mixed), null)
})

test('a clean-up that cannot read the processes fails, and kills or stops nothing', async t => {
  const wt = join(scratch(t), 'wt')
  mkdirSync(wt)
  const stray = sleeper(t, wt)
  const shims = cleanupShims(t)
  const answers: readonly (readonly [Shims, RegExp])[] = [
    [{ lsof: 'exit 2' }, /lsof failed \(exit 2\)/],
    [{ lsof: 'exit 1' }, /did not list this process/],
    [{ lsof: 'echo lsof: odd' }, /unparseable lsof line/],
    [{ ps: 'exit 1' }, /ps failed \(exit 1\)/],
  ]
  for (const [over, why] of answers) {
    const r = dispose(t, wt, { ...shims, ...over })
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, why)
    assert.equal(state(stray), 'S')
  }
})

test('the temp-folder clean-up on a Mac removes only folders it can prove dead', t => {
  // Only the processes of this test: the host may run others whose folder nobody can read.
  const ps = `shift; exec '${execFileSync('sh', ['-c', 'command -v ps'], { encoding: 'utf8' }).trim()}' "$@" -p "$PPID,$KOVO_PIDS"`
  const shims = { ...cleanupShims(t), ps }
  const root = scratch(t)
  const boot = BOOT_UUID.toLowerCase()
  const gone = spawnSync('true').pid
  const make = (id: string, owner: string | null, mtimeSec = Date.now() / 1000 - 9000) => {
    const dir = join(root, `kovo-remote-${id}`)
    mkdirSync(dir)
    if (owner !== null) writeFileSync(join(dir, 'kovo-owner'), `${owner}\n`)
    utimesSync(dir, mtimeSec, mtimeSec)
    return dir
  }
  const reset = () => {
    for (const id of ['aaaaaa', 'bbbbbb', 'cccccc', 'dddddd', 'eeeeee', 'ffffff'])
      rmSync(join(root, `kovo-remote-${id}`), { recursive: true, force: true })
    return {
      deadOwner: make('aaaaaa', `${boot} ${gone}`),
      priorBoot: make('bbbbbb', `00000000-1111-2222-3333-444444444444 ${process.pid}`),
      beforeBoot: make('cccccc', null, 1766000000),
      liveOwner: make('dddddd', `${boot} ${process.pid}`),
      noBootRead: make('eeeeee', `none ${gone}`),
      inUse: make('ffffff', `${boot} ${gone}`),
    }
  }
  const gc = (over: Shims = {}, env: NodeJS.ProcessEnv = {}) =>
    spawnSync(
      process.execPath,
      ['-r', darwinPreload(t), '-e', REMOTE_TMP_GC_JS, '--', root, '7200000', '-'],
      {
        encoding: 'utf8',
        env: { ...process.env, ...pids, ...env, PATH: shimPath(t, { ...shims, ...over }) },
      },
    )
  const kept = (dirs: Readonly<Record<string, string>>) =>
    Object.keys(dirs).filter(k => existsSync(dirs[k]!))

  const dirs = reset()
  const worker = sleeper(t, dirs.inUse)
  const pids = { KOVO_PIDS: `${process.pid},${worker.pid}` }
  const all = Object.keys(dirs)
  // One process of this user without a readable folder: nobody can say what it uses.
  if (process.platform === 'linux') {
    const blind = gc({}, { KOVO_HIDE_PID: String(worker.pid) })
    assert.equal(blind.status, 0, blind.stderr)
    assert.match(blind.stdout, new RegExp(`every dir kept: .* pid ${worker.pid}\\n`))
    assert.deepEqual(kept(dirs), all)
  }
  for (const tool of ['lsof', 'sysctl', 'ps']) {
    assert.notEqual(gc({ [tool]: 'exit 2' }).status, 0)
    assert.deepEqual(kept(dirs), all, tool)
  }
  const r = gc()
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(kept(dirs), ['liveOwner', 'noBootRead', 'inUse'], r.stdout)
  // Last, so that a failure above is never reported as a skip.
  if (process.platform !== 'linux') t.skip(ONLY_LINUX)
})

test('the boot id of a Mac is its boot session, `none` when unreadable', t => {
  // This host has a /proc boot id, so the read of it is pointed at a missing file.
  const sh = BOOT_ID_SH.replace('/proc/sys', '/nonexistent')
  const read = (sysctl: string) =>
    execFileSync('sh', ['-c', `echo "${sh}"`], {
      encoding: 'utf8',
      env: { PATH: shimPath(t, { sysctl }) },
    }).trim()
  assert.deepEqual([read(sysctlShim()), read('exit 1')], [BOOT_UUID.toLowerCase(), 'none'])
})

// --- priority and CPU -----------------------------------------------------------------------------------------

test('the lane on a Mac sets an absolute nice level and says what is unavailable', t => {
  const log = join(scratch(t), 'renice.log')
  const shims = { ps: 'echo " 5"', renice: `echo "$*" >> '${log}'` }
  const path = shimPath(t, shims)
  const dir = path.slice(0, path.indexOf(':'))
  // Only what a Mac has: no ionice, no systemd-run.
  const run = `PATH='${dir}'; . '${join(ROOT, 'scripts/lib/gate-priority-lane.sh')}'
    gate_priority_nice_of 77; gate_priority_apply advisory 77; echo "$GATE_PRIORITY_LINE"
    unset NODE_TEST_CONTEXT; gate_priority_scope_probe advisory; echo "$GATE_PRIORITY_CGROUP_LINE"`
  // The `env` of the renice call is all the lane needs besides the shims.
  writeFileSync(join(dir, 'env'), '#!/bin/sh\nshift 2\nexec "$@"\n')
  chmodSync(join(dir, 'env'), 0o755)
  const r = spawnSync('bash', ['-c', run], {
    encoding: 'utf8',
    env: { ...process.env, OSTYPE: 'darwin24' },
  })
  assert.deepEqual(r.stdout.trim().split('\n'), [
    '5',
    'GATE_PRIORITY lane=advisory nice=10 ionice=unchanged(ionice unavailable)',
    'GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=systemd-run-missing',
  ])
  assert.equal(readFileSync(log, 'utf8'), '10 -p 77\n')
})

test('CPU times of a Mac come from os.cpus(), in the ticks /proc counts in', () => {
  const core = (user: number, idle: number) => ({
    model: 'Apple M4',
    speed: 2400,
    times: { user, nice: 0, sys: 500, idle, irq: 0 },
  })
  assert.deepEqual(macCpuTimes([core(1500, 8000), core(500, 9000)]), { busy: 300, total: 2000 })
  assert.throws(() => macCpuTimes([]), /no CPU times/)
})

// CPU of ended children: real processes of the system this runs on, and both systems' odd answers.

const BURN_MS = 300
const BURN = `while (process.cpuUsage().user + process.cpuUsage().system < ${BURN_MS * 1000});`
const PARENT = `const r = require('node:child_process').spawnSync(process.execPath, ['-e', ${JSON.stringify(BURN)}])
process.exitCode = r.status ?? 1`

for (const [who, code] of [
  ['a child', BURN],
  ['the child of a child', PARENT],
] as const)
  test(`the CPU time of ${who} is counted`, () => {
    const before = reapedChildCpuMs(metrology())
    assert.equal(spawnSync(process.execPath, ['-e', code]).status, 0)
    const ms = reapedChildCpuMs(metrology()) - before
    // Two readings of whole 10 ms ticks, for user and for system time. A wrong unit is off by a factor of 10 or more.
    assert.ok(ms >= BURN_MS - 40 && ms < BURN_MS * 10, `${ms}ms`)
  })

/** A host that answers with these texts; `null` is a read or a command that fails. */
function host(answers: Readonly<Record<string, string | null>>): Metrology {
  const answer = (name: string) => {
    const text = answers[name]
    if (typeof text !== 'string') throw new Error(`${name} failed`)
    return text
  }
  return {
    existsSync: () => false,
    readFileSync: ((path: string) => answer(path)) as unknown as Metrology['readFileSync'],
    execFileSync: ((bin: string) => answer(bin)) as unknown as Metrology['execFileSync'],
  }
}
const linux = (stat: string | null) => reapedChildCpuMs(host({ '/proc/self/stat': stat }), 'linux')
const mac = (rusage: string | null, hz: string | null = '24000000\n') =>
  reapedChildCpuMs(host({ '/usr/sbin/sysctl': hz, '/usr/bin/perl': rusage }), 'darwin')

const STAT = '7 (a) b (c) S 1 7 7 0 -1 4194304 100 200 0 0 11 12 25 5 20 0 11 0 300 1 2'

test('both answers are read in their own unit', () => {
  assert.equal(linux(STAT), 300)
  assert.equal(mac('480000 4800000 2400000\n'), 300)
  assert.equal(mac('20000000 200000000 100000000\n', '1000000000\n'), 300)
  // No child has ended yet: a real zero.
  assert.equal(mac('480000 0 0\n'), 0)
})

test('an unreadable answer throws, and is never a zero', () => {
  assert.throws(() => linux(null), /stat failed/)
  for (const stat of ['', '7 (a) S 1 7', STAT.replace(' 25 5 ', ' x 5 '), STAT.replace('25', '')])
    assert.throws(() => linux(stat), /unreadable child CPU times/, stat)
  assert.throws(() => mac(null), /perl failed/)
  for (const rusage of ['', '480000 1\n', '480000 1 -2\n', '480000 1e20 1\n', 'odd'])
    assert.throws(() => mac(rusage), /unreadable proc_pid_rusage/, rusage)
  assert.throws(() => mac('0 0 0\n'), /empty CPU answer/)
  assert.throws(() => mac('480000 1 1\n', null), /sysctl failed/)
  for (const hz of ['', 'unknown\n']) assert.throws(() => mac('480000 1 1\n', hz), /hw\.tbfreq/)
  assert.throws(() => mac('480000 1 1\n', '0\n'), /empty CPU answer/)
  assert.throws(() => reapedChildCpuMs(host({}), 'freebsd'), /unsupported_system_freebsd/)
})

/** Run `code` in a process on the macOS side with `shims` first on its PATH. */
function onMac(t: TestContext, shims: Shims, code: string, env: NodeJS.ProcessEnv = {}) {
  const args = ['-r', darwinPreload(t), '--input-type=module', '-e', code]
  return spawnSync(process.execPath, args, {
    encoding: 'utf8',
    env: { ...process.env, ...env, PATH: shimPath(t, shims) },
  })
}

/** What the process table's perl prints: the clock rate, then `pid ppid pgid` and own and reaped user and system time. */
const MAC_TABLE = (rows: string) => `24000000\n1 0 1 2400000 0 0 0\n${rows}`
/** The reading process: 0.10 s, under launchd. */
const SELF_ROW = 'echo "$PPID 1 $PPID 1200000 1200000 0 0"'

test('process trees on a Mac keep the time of ended children, and an odd answer throws', t => {
  const answers = scratch(t)
  // The runner (10) has used 1 s and its child 11 2 s. 11 burns 7 s more and ends; 12 starts, burns 3 s with a child of its
  // own (1 s) and ends too. No look saw those times in a live process.
  const looks = [
    '10 1 10 20000000 4000000 0 0\n11 10 11 40000000 8000000 0 0\n',
    '10 1 10 30000000 6000000 200000000 16000000\n12 10 12 0 0 0 0\n',
    '10 1 10 30000000 6000000 290000000 22000000\n',
  ]
  for (const [i, rows] of looks.entries()) writeFileSync(join(answers, `${i + 1}`), MAC_TABLE(rows))
  writeFileSync(join(answers, 'n'), '1\n')
  // `ps` is not asked: one process start per look.
  const shims = {
    perl: `read n < '${answers}/n'; echo $((n + 1)) > '${answers}/n'; cat "${answers}/$n"; ${SELF_ROW}`,
    ps: 'echo asked >&2; exit 1',
  }
  const code = `const { procTreeTicks } = await import('${lib('proc-tree-cpu.mts')}')
    console.log([1, 2, 3].map(() => procTreeTicks(new Set([10])).get(10)).join(' '))`
  const r = onMac(t, shims, code)
  assert.equal(r.stdout.trim(), '300 1050 1450', r.stderr)
  assert.equal(readFileSync(join(answers, 'n'), 'utf8'), '4\n', 'one process start per look')
  // A process that moves under a root the last call did not have brings all it burnt, as on Linux.
  writeFileSync(join(answers, 'n'), '1\n')
  const moved = onMac(
    t,
    shims,
    `const { procTreeTicks } = await import('${lib('proc-tree-cpu.mts')}')
    procTreeTicks(new Set([10]))
    console.log(procTreeTicks(new Set([1])).get(1))`,
  )
  // launchd's 10, the runner's 150 and its ended child's 900, and 10 of this process.
  assert.equal(moved.stdout.trim(), '1070', moved.stderr)
  const odd = (perl: string) => onMac(t, { perl }, code).stderr
  assert.match(odd('exit 1'), /Command failed: perl/)
  assert.match(odd('echo odd'), /unreadable hw\.tbfrequency/)
  assert.match(odd('echo 0'), /hw\.tbfrequency 0/)
  for (const row of ['10 1 10 soon 0 0 0', '10 1 10 1 2 3', '10 1 10 1 2 3 -4'])
    assert.match(odd(`${cat(MAC_TABLE(row))}\n${SELF_ROW}`), /unreadable process table row/, row)
  const noSelf = /holds no CPU time of this process/
  assert.match(odd(cat(MAC_TABLE(''))), noSelf)
  assert.match(odd(`${cat(MAC_TABLE(''))}\necho "$PPID 1 $PPID 0 0 0 0"`), noSelf)
})

test('the tree of this process keeps the time of a child that ended between two looks', () => {
  const own = () => procTreeTicks(new Set([process.pid])).get(process.pid) ?? 0
  const before = own()
  assert.equal(spawnSync(process.execPath, ['-e', BURN]).status, 0)
  const ms = (own() - before) * 10
  assert.ok(ms >= BURN_MS - 40 && ms < BURN_MS * 10, `${ms}ms`)
})

test('the live slot count on a Mac is measured, not taken from the load average', t => {
  const script = `process.argv[1] = ''
    const { main } = await import('${lib('dynamic-test-slots.mts')}')
    process.exitCode = await main(['--requested', '4'])`
  const r = onMac(t, {}, script, { KOVO_CACHE_DIR: scratch(t) })
  assert.equal(r.status, 0, r.stderr)
  const { source, hostPool } = JSON.parse(r.stdout)
  assert.deepEqual([source, hostPool.source], ['proc-stat', 'proc-stat'])
})

test('a file on a Mac gets the plain wall limit, and the log says the waits are not known', t => {
  const code = `const { watchStuckFile } = await import('${lib('fast-test-stuck-watch.mts')}')
    watchStuckFile(process.pid, 100, stop => console.log(stop.text))`
  // Neither ps nor lsof is asked: the answer is known without them.
  const r = onMac(t, { ps: 'echo asked >&2; exit 1' }, code)
  assert.equal(r.stdout, '0.1s wall cap\n')
  assert.equal(
    r.stderr,
    'fast-test-stuck-watch: waits for a core not known here (macOS keeps none); counting plain wall time\n',
  )
})

// --- the merge queue's process table ----------------------------------------------------------------------------

/** `ps -axww` with `pid= ppid= uid= stat= etime= args=`, in the form macOS prints it. */
const PS_COMMANDS = `    1     0     0 Ss   12-03:04:05 /sbin/launchd
  501     1   501 S    01-02:03:04 /Users/a b/bin/node /x/scripts/lib/merge-train-queue.mjs consume
  777   501   501 S          00:09 bash -c node x --stream 'app-a'\\012echo done
  800     1   501 Z              - (node)
  801     1   501 Z                (node)
  900     1    -2 Ss      02:03:04 (nobody-tool)
  901     1   501 S+         00:01 -zsh
`

test('the process table of a Mac: ages, joined arguments, zombies and users', () => {
  const procs = parseMacCommands(PS_COMMANDS, 901, 501)
  assert.deepEqual([...procs.keys()], [1, 501, 777, 900, 901])
  assert.deepEqual(procs.get(501), {
    ppid: 1,
    own: true,
    ageSec: ((24 + 2) * 60 + 3) * 60 + 4,
    args: '/Users/a b/bin/node /x/scripts/lib/merge-train-queue.mjs consume',
  })
  assert.equal(procs.get(777)?.args, "bash -c node x --stream 'app-a' echo done")
  assert.deepEqual([procs.get(1)?.own, procs.get(900)?.own], [false, false])
  assert.equal(procs.get(900)?.args, '', 'only the name of the program: no arguments')
})

test('a process table of a Mac that does not list its reader, or does not parse, is an error', () => {
  for (const [text, self] of [
    ['', 901],
    ['\n', 901],
    [PS_COMMANDS, 902],
    [PS_COMMANDS, 800], // a zombie reads nothing
  ] as const)
    assert.throws(() => parseMacCommands(text, self, 501), /did not list this process/)
  assert.throws(() => parseMacCommands(`${PS_COMMANDS}  902 1 501 S soon x\n`, 901, 501), /ps row/)
  assert.throws(() => parseMacCommands(`${PS_COMMANDS}ps: odd\n`, 901, 501), /unparseable ps row/)
})

test('the environment of a Mac dispatcher: which queue it serves, or that it is not shown', () => {
  const args = '/opt/node /x/kovo-dispatch.mjs --dag /a b/d.json'
  assert.equal(parseMacEnviron(`${args} HOME=/h A=1\n`, args), 'HOME=/h A=1')
  for (const hidden of [args, `${args}\n`, '', '(node)', '/opt/node /x/other.mjs HOME=/h'])
    assert.equal(parseMacEnviron(hidden, args), null, hidden)

  const cases: readonly (readonly [string, string, boolean])[] = [
    ['A=1 KOVO_STATE_DIR=/q HOME=/h', '/q', true],
    ['A=1 KOVO_STATE_DIR=/q HOME=/h', '/other', false],
    ['A=1 KOVO_STATE_DIR=/q HOME=/h', '/h/.config/kovo', false],
    ['HOME=/h KOVO_GATE_STATE_DIR=/g A=1', '/g', true],
    ['KOVO_STATE_DIR=/q KOVO_GATE_STATE_DIR=/g HOME=/h', '/g', false],
    ['KOVO_STATE_DIR= HOME=/h', '/h/.config/kovo', true],
    ['HOME=/h A=1', '/h/.config/kovo', true],
    ['HOME=/h A=1', '/q', false],
    // Values with spaces: every reading that gives our queue counts.
    ['KOVO_STATE_DIR=/my q/s HOME=/h', '/my q/s', true],
    ['KOVO_STATE_DIR=/my q=1/s HOME=/h', '/my q=1/s', true],
    ['HOME=/my home A=1', '/my home/.config/kovo', true],
    ['HOME=/my home A=1', '/other/.config/kovo', false],
    // The name inside another variable's value: the real one may be unset, or be the other one.
    ['HOME=/h SCRIPT=env KOVO_STATE_DIR=/q node x A=1', '/h/.config/kovo', true],
    ['SCRIPT=env KOVO_STATE_DIR=/q node x KOVO_STATE_DIR=/r A=1', '/r', true],
    // ps prints such a folder as escapes: no text can rule it out.
    ['KOVO_STATE_DIR=/q HOME=/h', '/café', true],
  ]
  for (const [environ, queue, serves] of cases)
    assert.equal(macEnvironMayServe(environ, queue), serves, `${environ} -> ${queue}`)
})

/** What `ps -E -p <pid> -o command=` prints on a Mac; `KOVO_HIDE_ENV` is a process whose environment it does not show. */
const PS_ENV_JS = `
const fs = require('node:fs')
const pid = process.argv[1]
const words = name => fs.readFileSync('/proc/' + pid + '/' + name, 'utf8').split('\\0').filter(Boolean)
try {
  console.log([...words('cmdline'), ...(pid === process.env.KOVO_HIDE_ENV ? [] : words('environ'))].join(' '))
} catch { process.exitCode = 1 }`

/** On a Mac only the system's own tools answer; elsewhere they are stood in for by this host's real processes. */
function queueShims(t: TestContext): Shims {
  if (!existsSync('/proc/self/cwd')) return {}
  const ps = execFileSync('sh', ['-c', 'command -v ps'], { encoding: 'utf8' }).trim()
  const js = PS_ENV_JS.replaceAll("'", `'\\''`)
  return {
    lsof: cleanupShims(t).lsof!,
    ps: `case "$1" in -Eww) exec '${process.execPath}' -e '${js}' "$3";; esac\nexec '${ps}' "$@"`,
  }
}

test("the merge queue's readers find real processes the way a Mac shows them", async t => {
  const root = scratch(t)
  const dir = join(root, 'with space')
  mkdirSync(dir)
  const queue = join(root, 'queue')
  // Every script waits; the dispatcher first starts a worker that names the stream it works.
  const wait = 'setInterval(() => {}, 1e6)\n'
  const worker = join(dir, 'worker.mjs')
  writeFileSync(worker, wait)
  for (const name of ['merge-train-queue.mjs', 'merge-batch.mjs'])
    writeFileSync(join(dir, name), wait)
  writeFileSync(
    join(dir, 'kovo-dispatch.mjs'),
    `import { spawn } from 'node:child_process'
    const c = spawn(process.execPath, [${JSON.stringify(worker)}, '--stream', 'app-a'], { stdio: ['ignore', 'pipe', 'inherit'] })
    c.once('spawn', () => console.log(c.pid))\n${wait}`,
  )
  writeFileSync(join(dir, 'dag.json'), JSON.stringify([{ stream: 'app-a' }]))
  const start = (script: string, args: string[], stateDir = queue) =>
    startForTest(t, process.execPath, [join(dir, script), ...args], {
      cwd: dir,
      env: { ...process.env, KOVO_STATE_DIR: stateDir },
    }).child
  const dispatch = async (args: string[], stateDir?: string) => {
    const child = start('kovo-dispatch.mjs', args, stateDir)
    const workerPid = await new Promise<number>(r => child.stdout!.once('data', d => r(Number(d))))
    return { pid: child.pid!, workerPid }
  }
  const ours = await dispatch(['--dag', join(dir, 'dag.json')])
  const other = await dispatch(['--stream', 'app-a'], join(root, 'other-queue'))
  const consumer = start('merge-train-queue.mjs', ['consume']).pid!
  const sha = 'a'.repeat(40)
  start('merge-batch.mjs', ['agents/app-a', '--pin', `agents/app-a=${sha}`])

  const shims = queueShims(t)
  const read = (over: Shims = {}, env: NodeJS.ProcessEnv = {}) => {
    const code = `
      const { readProcessTable } = await import('${lib('merge-train-dispatch-owners.mts')}')
      const { readConsumerTable } = await import('${lib('merge-queue-silent-failures.mts')}')
      const { pinnedGateRuns } = await import('${lib('merge-train-red-revert-landing.mts')}')
      const { classifyHolder, readProcCmdline } = await import('${lib('merge-train-stall.mts')}')
      const attempt = f => { try { return f() } catch (err) { return String(err) } }
      console.log(JSON.stringify({
        table: attempt(() => readProcessTable()),
        consumers: attempt(() => readConsumerTable()),
        pins: attempt(() => ['${sha}', '${'b'.repeat(40)}'].map(s => pinnedGateRuns('agents/app-a', s))),
        holder: attempt(() => classifyHolder(readProcCmdline(${consumer}))),
        gone: attempt(() => readProcCmdline(2 ** 30)),
      }))`
    const r = onMac(t, { ...shims, ...over }, code, { KOVO_STATE_DIR: queue, ...env })
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout)
  }

  const seen = read()
  const table = seen.table as ProcessRow[]
  assert.deepEqual(
    table.map(p => [p.pid, p.cwd]),
    [
      [ours.pid, dir],
      [ours.workerPid, dir],
    ],
    JSON.stringify(seen),
  )
  // The path of the job list is cut at its space: it reads as unreadable, and the worked ticket stays owned.
  const live = liveDispatchOwners(table)
  assert.deepEqual(
    live.unreadable.map(u => u.pid),
    [ours.pid],
  )
  const ticket = { stream: 'app-a', branch: 'agents/app-a', state: 'failed' }
  assert.equal(liveDispatchOwns(live, ticket), true)
  const row = seen.consumers.find((p: { pid: number }) => p.pid === consumer)
  assert.equal(row?.ppid, process.pid, JSON.stringify(seen.consumers))
  assert.ok(row.ageMs >= 0 && row.args.endsWith('merge-train-queue.mjs consume'))
  assert.deepEqual([seen.pins, seen.holder, seen.gone], [[true, false], 'consumer', null])

  // A failed or empty answer is an error of every reader, never "no process".
  for (const ps of ['exit 1', 'exit 0']) {
    const bad = read({ ps })
    for (const [what, value] of Object.entries(bad)) assert.match(String(value), /^Error: /, what)
    assert.match(bad.consumers, /strayConsumers: ps failed/)
  }
  assert.match(read({ lsof: 'exit 1' }).table, /lsof did not list this process/)
  if (process.platform !== 'linux') return t.skip(ONLY_LINUX)
  const hidden = (env: NodeJS.ProcessEnv) => read({}, env).table
  const noEnv = new RegExp(`no environment of dispatcher ${other.pid}:`)
  assert.match(hidden({ KOVO_HIDE_ENV: String(other.pid) }), noEnv)
  const noCwd = new RegExp(`no working folder of live process ${ours.workerPid}$`)
  assert.match(hidden({ KOVO_HIDE_PID: String(ours.workerPid) }), noCwd)
})

test('the scripts that ask who works in a folder, or which supervisor lives, ask ps and lsof on a Mac', t => {
  const root = scratch(t)
  const dir = join(root, 'with space')
  const state = join(root, 'state dir')
  for (const d of [dir, state]) mkdirSync(d)
  const idle = ['-e', 'setInterval(() => {}, 1e6)', '--']
  const start = (args: string[]) =>
    startForTest(t, process.execPath, [...idle, ...args], { cwd: dir, env: process.env }).child.pid!
  const named = start(['--stream', 'app-a'])
  const widen = join(ROOT, 'scripts/lib/post-merge-p0-widen.mts')
  const supervisor = start([widen, '--id', 'pmr-1', '--state-dir', state, '--', 'x'])
  const code = `
    const { scanProcesses } = await import('${pathToFileURL(join(ROOT, 'scripts/fleet-gc.mts')).href}')
    const { liveCwds } = await import('${lib('merge-infra-temp-worktree.mts')}')
    const { adoptLiveP0Supervisor } = await import('${lib('post-merge-p0-claim.mts')}')
    const attempt = f => { try { return f() } catch (err) { return String(err) } }
    const paths = { stateDir: ${JSON.stringify(root)}, pidFile: ${JSON.stringify(join(root, 'none.pid'))} }
    const probe = (id, stateDir) => adoptLiveP0Supervisor(paths, { id, stateDir, dead: 1 })
    console.log(JSON.stringify({
      scan: attempt(() => scanProcesses().processes.find(p => p.pid === ${named}) ?? null),
      cwds: attempt(() => liveCwds()?.includes(${JSON.stringify(dir)}) ?? null),
      found: probe('pmr-1', ${JSON.stringify(state)}),
      others: [probe('pmr-2', ${JSON.stringify(state)}), probe('pmr-1', ${JSON.stringify(root)})],
      odd: probe('pmr-1', '/tmp/\u00e9').kind,
    }))`
  const read = (over: Shims = {}) => {
    const r = onMac(t, { ...queueShims(t), ...over }, code)
    assert.equal(r.status, 0, r.stderr)
    return { ...JSON.parse(r.stdout), stderr: r.stderr }
  }
  const seen = read()
  assert.equal(seen.scan.cwd, dir)
  assert.ok(seen.scan.argv.includes('app-a'), JSON.stringify(seen.scan))
  assert.equal(seen.cwds, true)
  assert.deepEqual(seen.found, { kind: 'live', pid: supervisor })
  assert.deepEqual(seen.others, [{ kind: 'none' }, { kind: 'none' }])
  assert.equal(seen.odd, 'unreadable')

  // No answer is never "nobody": the scan throws, the folders are unknown, the supervisor is unread.
  const noPs = read({ ps: 'exit 1' })
  assert.match(noPs.scan, /^Error: /)
  assert.deepEqual([noPs.found.kind, noPs.others[0].kind], ['unreadable', 'unreadable'])
  const noLsof = read({ lsof: 'exit 1' })
  assert.match(noLsof.scan, /lsof did not list this process/)
  assert.equal(noLsof.cwds, null)
  assert.match(noLsof.stderr, /unowned worktrees kept/)
})

/** What `ps -axEww -o pid= -o pgid= -o command=` (or without `pgid`) prints on a Mac. */
const PS_ALL_ENV_JS = `
const fs = require('node:fs')
const words = (pid, name) => fs.readFileSync('/proc/' + pid + '/' + name, 'utf8').split('\\0').filter(Boolean)
for (const pid of fs.readdirSync('/proc').filter(p => /^[0-9]+$/.test(p))) {
  try {
    const stat = fs.readFileSync('/proc/' + pid + '/stat', 'utf8')
    const group = process.argv.includes('pgid=') ? [stat.slice(stat.lastIndexOf(')') + 2).split(' ')[2]] : []
    const line = [pid, ...group, ...words(pid, 'cmdline'), ...words(pid, 'environ')].join(' ')
    console.log(line.replaceAll('\\n', '\\\\012').replaceAll('\\t', '\\\\011'))
  } catch {}
}`

test("the babysitter's sweep of a Mac ends the run's orphans, here and on a node, and no one else", async t => {
  const real = !existsSync('/proc/self/cwd')
  const ps = execFileSync('sh', ['-c', 'command -v ps'], { encoding: 'utf8' }).trim()
  const js = PS_ALL_ENV_JS.replaceAll("'", `'\\''`)
  const shims: Shims = real
    ? {}
    : {
        uname: 'echo Darwin',
        ps: `case "$1" in -axEww) exec '${process.execPath}' -e '${js}' -- "$@";; esac\nexec '${ps}' "$@"`,
      }
  const tag = `mac-sweep-${process.pid}`
  // Like a real orphan: deaf to SIGTERM and in a group of its own.
  const deaf = `process.on('SIGTERM', () => {}); setInterval(() => {}, 1e6); console.log('armed')`
  const start = async (runTag: string, ...args: string[]) => {
    const env = { ...process.env, KOVO_RUN_TAG: runTag }
    const { child } = startForTest(t, process.execPath, ['-e', deaf, ...args], { env, cwd: '/' })
    await new Promise(r => child.stdout!.once('data', r))
    return child
  }
  const sweep = (nodes: readonly string[], group: number | null, over: Shims = {}) => {
    const code = `
      const { spawnSync } = await import('node:child_process')
      const { abortRun } = await import('${lib('run-babysitter-abort.mts')}')
      const kill = process.kill.bind(process)
      process.kill = (pid, sig) => {
        if (pid < 0) throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
        return kill(pid, sig)
      }
      // The node is swept before this host is: what it reports, it found itself.
      const sshExec = async (_host, script) => {
        const r = spawnSync('sh', ['-c', script], { encoding: 'utf8' })
        return { code: r.status, stdout: r.stdout }
      }
      const sweepNodes = ${JSON.stringify(nodes)}.map(node => ({ node, host: node }))
      const target = { runTag: '${tag}', runDir: '', groupPid: ${group}, graceMs: 200, sweepNodes, sshExec }
      console.log(JSON.stringify(await abortRun(target)))`
    const r = onMac(t, { ...shims, ...over }, code)
    assert.equal(r.status, 0, r.stderr)
    return { ...JSON.parse(r.stdout), stderr: r.stderr }
  }
  const other = await start(`${tag}-other`)
  const worker = await start(tag, 'claude')

  const onNode = await start(tag)
  const remote = sweep(['n1'], null)
  assert.deepEqual([remote.nodes[0].exitCode, remote.nodes[0].killed], [0, [onNode.pid]])
  assert.deepEqual(remote.localSwept, [], 'the node had ended it')
  assert.equal(await ended(onNode), 'SIGKILL')

  const here = await start(tag)
  // The group of `other` still runs and refuses the signal; the group of an ended process does too on a Mac.
  const local = sweep([], other.pid!)
  assert.deepEqual([local.localSwept, local.denied], [[here.pid], [-other.pid!]])
  assert.equal(await ended(here), 'SIGKILL')
  assert.deepEqual(sweep([], here.pid!).denied, [])

  const unread = sweep([], null, { ps: 'exit 1' })
  assert.match(
    unread.stderr,
    /cannot list processes: Command failed: ps .*orphans of the run may be left/s,
  )
  assert.deepEqual([state(other), state(worker)], ['S', 'S'])
})

/** A repository with one file whose checkout notes whether the lock is free, and a shell with `rm` doing the same. */
function lockRig(t: TestContext) {
  const dir = scratch(t)
  const [repo, bin, notes] = [join(dir, 'repo'), join(dir, 'bin'), join(dir, 'notes')]
  const lock = join(repo, '.git/kovo-worktree.lock')
  const note = (what: string) =>
    `if flock -n '${lock}' true; then echo '${what} free' >> '${notes}'; else echo '${what} locked' >> '${notes}'; fi`
  const executable = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  for (const d of [repo, bin]) mkdirSync(d)
  executable('smudge', `${note('write')}\ncat`)
  executable('rm', `case "$*" in *"/wt"*) ${note('delete')} ;; esac\nexec /bin/rm "$@"`)
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'test')
  git('config', 'user.email', 'test@example.invalid')
  git('config', 'filter.note.smudge', join(bin, 'smudge'))
  writeFileSync(join(repo, '.gitattributes'), 'noted.txt filter=note\n')
  writeFileSync(join(repo, 'noted.txt'), 'content\n')
  git('add', '.')
  git('commit', '-qm', 'one file')
  const run = (wt: string, command: string) =>
    spawnSync(
      'sh',
      ['-euc', `REMOTE_REPO=$1 WT=$2\n${remoteWorktreeLifecycle(75)}\n${command}`, 'sh', repo, wt],
      { encoding: 'utf8', env },
    )
  return { dir, git, run, notes: () => (existsSync(notes) ? readFileSync(notes, 'utf8') : '') }
}

test('a checkout is complete, and its files are written and deleted while others can take the lock', t => {
  const { dir, git, run, notes } = lockRig(t)
  const wt = join(dir, 'wt')
  const added = run(wt, 'remote_worktree add --quiet -B job "$WT" main')
  assert.equal(added.status, 0, added.stderr)
  assert.equal(readFileSync(join(wt, 'noted.txt'), 'utf8'), 'content\n')
  assert.equal(git('-C', wt, 'status', '--porcelain'), '')
  assert.equal(git('-C', wt, 'symbolic-ref', '--short', 'HEAD'), 'job')
  assert.equal(notes(), 'write free\n')

  const removed = run(wt, 'remote_worktree remove "$WT"')
  assert.equal(removed.status, 0, removed.stderr)
  assert.equal(existsSync(wt), false)
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
  assert.equal(notes(), 'write free\ndelete free\n')
})

test('a checkout that cannot be made fails the job instead of starting it without files', t => {
  const { dir, run } = lockRig(t)
  const r = run(
    join(dir, 'wt'),
    'remote_worktree add --quiet --detach "$WT" no-such-commit; echo started',
  )
  assert.notEqual(r.status, 0)
  assert.doesNotMatch(r.stdout, /started/)
})

test('the sweep of dead job folders takes its checkout off the list', t => {
  const { dir, git, run } = lockRig(t)
  const root = join(dir, 'tmp')
  const job = join(root, 'kovo-remote-AbC123')
  mkdirSync(job, { recursive: true })
  const added = run(join(job, 'wt'), 'remote_worktree add --quiet --detach "$WT" main')
  assert.equal(added.status, 0, added.stderr)
  git('worktree', 'lock', join(job, 'wt'))
  writeFileSync(join(job, REMOTE_OWNER_FILE), 'an-earlier-boot 1\n')
  const r = spawnSync(process.execPath, ['-e', REMOTE_TMP_GC_JS, '--', root, '0', '-'], {
    encoding: 'utf8',
  })
  assert.match(r.stdout, /removed=1/, r.stdout + r.stderr)
  assert.equal(existsSync(job), false)
  assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
})
