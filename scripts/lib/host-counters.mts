/**
 * The macOS side of every host counter a pool test shard reads (processes, CPU, memory, load, folders in use). Linux
 * reads `/proc` where it always did (only `reapedChildCpuMs` holds both sides); a reader asks `hostSystem()` once and
 * takes one of the two. An unknown system, a command that fails and a value that does not parse are errors that name
 * themselves, never a zero or a guess.
 *
 * Three forms, because the readers run in three places:
 *   - TypeScript (`macCpuTimes`, `readMacProcessTable`, `readMacCommands`, `readMacRunProcesses`, `reapedChildCpuMs`): the
 *     test runner, the merge queue's scripts and the babysitter's sweep;
 *   - POSIX sh (`MAC_PROBE_READ_SH`, `MAC_PROBE_PS_SH`): the ssh probe, on a Mac with no checkout needed;
 *   - CommonJS text (`MAC_PROCS_JS`): the clean-up scripts that ship to the node as `node -e`.
 * The system folders are appended to PATH: `sysctl` and `lsof` live in /usr/sbin, which an ssh command may lack.
 */
import { execFileSync } from 'node:child_process'
import { cpus } from 'node:os'
import type { Metrology } from './gate-unit-metrology.mts'

export type HostSystem = 'linux' | 'darwin'

/** The system whose counters to read; any other one throws. */
export function hostSystem(platform: string = process.platform): HostSystem {
  if (platform === 'linux' || platform === 'darwin') return platform
  throw new Error(`unsupported_system_${platform}: host counters are known on linux and darwin`)
}

const MAC_SYSTEM_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
/** Clock ticks a second in every CPU time here: what Linux `/proc` counts in (USER_HZ). */
export const TICKS_PER_SEC = 100

/** Cumulative CPU ticks of all cores from `os.cpus()` (ms per core and state); macOS has no iowait or steal. */
export function macCpuTimes(cores: ReturnType<typeof cpus> = cpus()): {
  busy: number
  total: number
} {
  let busy = 0
  let idle = 0
  for (const { times: t } of cores) {
    busy += t.user + t.nice + t.sys + t.irq
    idle += t.idle
  }
  const total = busy + idle
  if (!Number.isFinite(total) || total <= 0)
    throw new Error(`os.cpus() holds no CPU times (${cores.length} cores)`)
  const ticks = (ms: number) => (ms * TICKS_PER_SEC) / 1000
  return { busy: ticks(busy), total: ticks(total) }
}

/**
 * `proc_pid_rusage(pid, RUSAGE_INFO_V4)` as the raw system call behind it (`proc_info`, call 9), which needs no compiled
 * helper: perl is on every Mac, and `ps` cannot show the time of ended children. After the 16-byte uuid the answer is a
 * row of 64-bit numbers: 0 = own user time, 10 and 11 = user and system time of the reaped children.
 */
const MAC_REAPED_CPU_PERL = [
  'my $b = "\\0" x 512;',
  'syscall(336, 9, $ARGV[0] + 0, 4, 0, $b, 0) == 0 or die "proc_pid_rusage: $!\\n";',
  'my @q = unpack("x16 Q12", $b);',
  'print "$q[0] $q[10] $q[11]\\n";',
].join(' ')

/** The whole numbers `text` consists of, exactly `count` of them; anything else throws. */
function wholeNumbers(what: string, text: string, count: number): number[] {
  const words = text.trim().split(/\s+/)
  if (words.length !== count || !words.every(w => /^\d+$/.test(w)))
    throw new Error(`unreadable ${what}: ${JSON.stringify(text)}`)
  return words.map(Number)
}

/**
 * User + system CPU, in ms, of every child this process has reaped so far, each with the children it reaped itself.
 * `io` is the caller's `metrology()`, so the meter's own reads are no input of the test it runs in. On macOS the two
 * commands of a reading are children too: a difference of two readings holds the few ms of one such pair.
 */
export function reapedChildCpuMs(io: Metrology, platform: string = process.platform): number {
  if (hostSystem(platform) === 'linux') {
    const stat = io.readFileSync('/proc/self/stat', 'utf8')
    // The name (field 2) may hold spaces and parens: count from its last `)`. 16 and 17 are cutime and cstime.
    const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
    const times = fields.slice(16 - 3, 18 - 3).join(' ')
    const [user, system] = wholeNumbers('child CPU times in /proc/self/stat', times, 2)
    return ((user! + system!) * 1000) / TICKS_PER_SEC
  }
  const read = (bin: string, args: string[]) =>
    io.execFileSync(bin, args, { encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' } })
  // 24 MHz on Apple silicon, 1 GHz on Intel.
  const [hz] = wholeNumbers('hw.tbfrequency', read('/usr/sbin/sysctl', ['-n', 'hw.tbfrequency']), 1)
  const rusage = read('/usr/bin/perl', ['-e', MAC_REAPED_CPU_PERL, String(process.pid)])
  const [own, user, system] = wholeNumbers('proc_pid_rusage answer', rusage, 3)
  // A running process has used CPU itself: a zero there is a buffer nobody filled.
  if (hz === 0 || own === 0)
    throw new Error(`empty CPU answer: hw.tbfrequency ${hz}, proc_pid_rusage ${rusage.trim()}`)
  return ((user! + system!) * 1000) / hz!
}

export interface MacProcess {
  readonly ppid: number
  readonly pgrp: number
  /** CPU of the process and of the children it reaped, as Linux utime + stime + cutime + cstime. */
  readonly ticks: number
}

/**
 * The clock rate of the times, then `pid ppid pgid` and four times per process: own user and system, then those of its
 * reaped children. Raw system calls as in `MAC_REAPED_CPU_PERL`, all in one process: `sysctlbyname` (274) and `proc_info`
 * (336) with call 1 (all pids, zombies too; a full buffer may be cut short, so it doubles), call 9 (`proc_pid_rusage`) and
 * call 2 flavor 13 (`proc_bsdshortinfo`, 64 bytes, starts with pid, ppid and pgid). EPERM (1, another user's process) and
 * ESRCH (3, it ended) leave a process out; any other error ends the script.
 */
const MAC_PROCESS_TABLE_PERL = [
  'my ($name, $hz, $len) = ("hw.tbfrequency", "\\0" x 8, pack("Q", 8));',
  'syscall(274, $name, length($name), $hz, $len, 0, 0) == 0 or die "hw.tbfrequency: $!\\n";',
  'print unpack("Q", $hz), "\\n";',
  'my ($size, $got, $list) = (4096);',
  'do { $size *= 2; $list = "\\0" x $size; $got = syscall(336, 1, 1, 0, 0, $list, $size);',
  '$got > 0 or die "proc_listpids: $!\\n" } while $got >= $size;',
  'for my $pid (unpack("L" . int($got / 4), $list)) {',
  'my ($b, $i) = ("\\0" x 512, "\\0" x 64);',
  'if (syscall(336, 9, $pid, 4, 0, $b, 0) != 0) {',
  'next if $! == 1 || $! == 3; die "proc_pid_rusage $pid: $!\\n" }',
  'if (syscall(336, 2, $pid, 13, 0, $i, 64) != 64) {',
  'next if $! == 1 || $! == 3; die "proc_pidinfo $pid: $!\\n" }',
  'my @q = unpack("x16 Q12", $b);',
  'print join(" ", unpack("L3", $i), @q[0, 1, 10, 11]), "\\n" }',
].join(' ')

/** `ps` ELAPSED: `[[dd-]hh:]mm:ss[.cc]`. */
const PS_TIME_RE = /^(?:(?:(\d+)-)?(\d+):)?(\d+):(\d\d)(?:\.(\d\d))?$/

/** Hundredths of a second of a `ps` ELAPSED, or null. */
function psTicks(text: string): number | null {
  const t = PS_TIME_RE.exec(text)
  if (!t) return null
  const [days, hours, minutes, seconds, hundredths] = t.slice(1).map(v => Number(v ?? 0))
  const sec = ((days! * 24 + hours!) * 60 + minutes!) * 60 + seconds!
  return sec * TICKS_PER_SEC + hundredths!
}

/**
 * Stdout of a macOS tool that ended with one of `okCodes`; any other end throws with its stderr. Locale and time zone are
 * fixed, so the same fact always prints the same text.
 */
export function macRun(
  bin: string,
  args: readonly string[],
  okCodes: readonly number[] = [0],
): string {
  try {
    return execFileSync(bin, args, {
      encoding: 'utf8',
      env: {
        ...process.env,
        ...{ LC_ALL: 'C', TZ: 'UTC', PATH: `${process.env.PATH ?? ''}:${MAC_SYSTEM_PATH}` },
      },
      cwd: '/',
      stdio: ['ignore', 'pipe', 'pipe'],
      maxBuffer: Infinity,
    })
  } catch (err) {
    const { status, stdout } = err as { status?: number | null; stdout?: string }
    if (typeof status === 'number' && okCodes.includes(status)) return stdout ?? ''
    throw err
  }
}

/** Every process this user may read, from one `perl` call. */
export function readMacProcessTable(): Map<number, MacProcess> {
  const [clock = '', ...rows] = macRun('perl', ['-e', MAC_PROCESS_TABLE_PERL]).trimEnd().split('\n')
  const [hz] = wholeNumbers('hw.tbfrequency', clock, 1)
  if (hz === 0) throw new Error('empty CPU answer: hw.tbfrequency 0')
  const procs = new Map<number, MacProcess>()
  for (const row of rows) {
    const [pid, ppid, pgrp, ...times] = wholeNumbers('process table row', row, 7)
    const ticks = (times.reduce((a, b) => a + b, 0) * TICKS_PER_SEC) / hz!
    procs.set(pid!, { ppid: ppid!, pgrp: pgrp!, ticks })
  }
  // This process has used CPU itself: a zero there is a buffer nobody filled.
  if (!procs.get(process.pid)?.ticks)
    throw new Error('the process table holds no CPU time of this process')
  return procs
}

export interface MacCommand {
  readonly ppid: number
  /** A process of the reading user; only these are the reader's business, the others just carry the tree. */
  readonly own: boolean
  readonly ageSec: number
  /**
   * The arguments joined by spaces: an argument with a space reads as two words, so a search by word finds every process
   * the real arguments would, and maybe more. '' when ps has only the program's name (`(node)`: the process is just
   * starting or ending), which is what Linux shows as an empty `cmdline`.
   */
  readonly args: string
}

const MAC_COMMAND_ARGS = [
  '-axww',
  ...['pid', 'ppid', 'uid', 'stat', 'etime', 'args'].flatMap(c => ['-o', `${c}=`]),
]
const MAC_COMMAND_RE = /^\s*(\d+)\s+(\d+)\s+(-?\d+)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/s
/** `ps` prints a tab or a line break inside an argument as an octal escape; it separates words like a space. */
const macJoined = (text: string) => text.replace(/\\01[0-5]/g, ' ').trim()

/**
 * The `MAC_COMMAND_ARGS` answer by pid. Zombies run nothing and are left out. A row that does not parse throws, and so
 * does an answer without the reading process `self`: it is no list of the processes.
 */
export function parseMacCommands(text: string, self: number, uid: number): Map<number, MacCommand> {
  const procs = new Map<number, MacCommand>()
  for (const row of text.split('\n')) {
    if (!row.trim()) continue
    const m = MAC_COMMAND_RE.exec(row)
    if (m?.[4]!.startsWith('Z')) continue
    const ticks = m && psTicks(m[5]!)
    if (!m || ticks === null) throw new Error(`unparseable ps row: ${JSON.stringify(row)}`)
    const args = macJoined(m[6] ?? '')
    procs.set(Number(m[1]), {
      ppid: Number(m[2]),
      own: Number(m[3]) === uid,
      ageSec: Math.floor(ticks / TICKS_PER_SEC),
      args: /^\(.*\)$/s.test(args) ? '' : args,
    })
  }
  if (!procs.has(self)) throw new Error('ps did not list this process')
  return procs
}

/** Every process with its joined arguments. */
export const readMacCommands = (): Map<number, MacCommand> =>
  parseMacCommands(macRun('ps', MAC_COMMAND_ARGS), process.pid, process.getuid!())

/** The words of joined arguments (`MacCommand.args`). */
export const macWords = (args: string): string[] => args.split(' ').filter(Boolean)

/**
 * The environment part of `ps -E` output for a process whose joined arguments are `args`: `NAME=value` entries joined by
 * spaces. Null when there is none: the process ended, runs another program now, or macOS does not show it.
 */
export function parseMacEnviron(text: string, args: string): string | null {
  const all = macJoined(text)
  return all.startsWith(`${args} `) ? all.slice(args.length + 1) : null
}

interface MacRunProcess extends MacCommand {
  readonly pgrp: number
  /** The `NAME=value` entries joined by spaces; null where macOS shows none (another user's process, an Apple binary). */
  readonly environ: string | null
}

/** Every process with its group and its environment, from two `ps` calls. One that started or ended in between is left out. */
export function readMacRunProcesses(): Map<number, MacRunProcess> {
  const text = macRun('ps', ['-axEww', '-o', 'pid=', '-o', 'pgid=', '-o', 'command='])
  const commands = readMacCommands()
  const procs = new Map<number, MacRunProcess>()
  for (const row of text.split('\n')) {
    if (!row.trim()) continue
    const m = /^\s*(\d+)\s+(\d+)(?:\s+(.*))?$/s.exec(row)
    if (!m) throw new Error(`unparseable ps row: ${JSON.stringify(row)}`)
    const command = commands.get(Number(m[1]))
    if (command === undefined) continue
    const environ = command.args === '' ? null : parseMacEnviron(m[3] ?? '', command.args)
    procs.set(Number(m[1]), { ...command, pgrp: Number(m[2]), environ })
  }
  if (!procs.has(process.pid)) throw new Error('ps did not list this process')
  return procs
}

/** `parseMacEnviron` of a live process; ps exits 1 when the process is gone. */
export const readMacEnviron = (pid: number, args: string): string | null =>
  parseMacEnviron(macRun('ps', ['-Eww', '-p', String(pid), '-o', 'command='], [0, 1]), args)

/** lsof's answer to `MAC_CWD_ARGS`: pid -> working folder. Its source, types stripped, also ships in `MAC_PROCS_JS`. */
function parseMacCwds(text: string, self: number): Map<number, string> {
  const cwds = new Map<number, string>()
  let pid: number | null = null
  for (const line of text.split('\n')) {
    if (/^p\d+$/.test(line)) pid = Number(line.slice(1))
    else if (line[0] === 'n' && pid !== null) {
      // lsof prints an unprintable byte as an escape: such a path is not the real one, so the folder stays unknown.
      if (line[1] === '/' && !line.includes('\\')) cwds.set(pid, line.slice(1))
    } else if (line !== '' && line !== 'fcwd')
      throw new Error('unparseable lsof line: ' + JSON.stringify(line))
  }
  if (!cwds.has(self))
    throw new Error('lsof did not list this process: its answer cannot be trusted')
  return cwds
}
const MAC_CWD_ARGS = ['-n', '-P', '-w', '-a', '-d', 'cwd', '-F', 'pn', '-u']

/** `macCwds()` of `MAC_PROCS_JS` for a script that has the checkout. */
export const readMacCwds = (): Map<number, string> =>
  parseMacCwds(macRun('lsof', [...MAC_CWD_ARGS, String(process.getuid!())], [0, 1]), process.pid)

/** `vm_stat` -> KB that can be had without swapping: free, inactive, speculative and purgeable pages. */
const VM_STAT_AWK = [
  '/page size of [0-9]+ bytes/{for(i=1;i<NF;i++)if($i=="of")z=$(i+1)}',
  '/^Pages (free|inactive|speculative|purgeable):/{v=$NF;sub(/[.]$/,"",v);if(v!~/^[0-9]+$/)bad=1;s+=v;k++}',
  'END{if(bad||k!=4||z+0<=0)exit 1;printf "%.0f\\n",s*z/1024}',
].join(' ')

/**
 * `pid ppid pgid stat etime args` rows of `ps` with `etime` (`[[dd-]hh:]mm:ss`) rewritten to seconds. Zombies have no
 * age and count nowhere: left out.
 */
export const PS_ETIME_AWK = [
  '$4~/^Z/{next}',
  '{c=$5;d=0;if(split(c,q,"-")==2){d=q[1];c=q[2]}m=split(c,q,":");',
  'if($1$2$3!~/^[0-9]+$/||d!~/^[0-9]+$/||c!~/^[0-9]+(:[0-9][0-9])+$/||m>3){bad=1;exit}',
  's=0;for(i=1;i<=m;i++)s=s*60+q[i];$5=s+d*86400;print;k++}',
  'END{if(bad||!k)exit 1}',
].join(' ')

/** Sets `l1 l5 n t a` like the Linux probe; needs the probe's `fault <reason>` function, which ends the script. */
export const MAC_PROBE_READ_SH = [
  `PATH="$PATH:${MAC_SYSTEM_PATH}"; LC_ALL=C; export PATH LC_ALL`,
  'num() { case "$2" in ""|.|*[!0-9.]*|*.*.*) fault "mac_$1";; esac; }',
  'set -- $(sysctl -n vm.loadavg 2>/dev/null); l1=${2:-}; l5=${3:-}; num loadavg "$l1"; num loadavg "$l5"',
  'n=$(sysctl -n hw.ncpu 2>/dev/null); num ncpu "$n"',
  't=$(sysctl -n hw.memsize 2>/dev/null); num memsize "$t"; t=$((t / 1024))',
  `a=$(vm_stat 2>/dev/null | awk '${VM_STAT_AWK}') || fault mac_vm_stat; num vm_stat "$a"`,
  '[ "$a" -le "$t" ] || fault mac_vm_stat',
].join('; ')

/** Sets `ps_tree` (`pid ppid pgid stat age args`) and `ps_groups` (`pgid stat age args`), ages in seconds. */
export const MAC_PROBE_PS_SH = [
  'ps_tree=$(ps -ax -o pid= -o ppid= -o pgid= -o stat= -o etime= -o args= 2>/dev/null) || fault ps_failed',
  `ps_tree=$(printf '%s\\n' "$ps_tree" | awk '${PS_ETIME_AWK}') || fault ps_unreadable`,
  `ps_groups=$(printf '%s\\n' "$ps_tree" | awk '{sub(/^[0-9]+ [0-9]+ /,"");print}')`,
].join('; ')

/**
 * CommonJS helpers for a script that runs on a Mac without a checkout:
 *   - `macRead(bin, args, okCodes)`: stdout, or a throw;
 *   - `macProcs()`: pid -> `{ pgid, uid, stat, start }`;
 *   - `macCwds()`: pid -> working folder, of this user's processes. lsof exits 1 when it could not read some of them,
 *     so a pid may be missing; an answer without this very process is no answer and throws.
 */
export const MAC_PROCS_JS = String.raw`
const macEnv = { ...process.env, LC_ALL: 'C', PATH: (process.env.PATH || '') + ':${MAC_SYSTEM_PATH}' };
function macRead(bin, args, okCodes) {
  const r = require('node:child_process').spawnSync(bin, args, { encoding: 'utf8', env: macEnv, cwd: '/', maxBuffer: Infinity });
  if (r.error || !okCodes.includes(r.status))
    throw new Error('macOS ' + bin + ' failed (' + (r.error ? r.error.code : 'exit ' + r.status) + '): ' + String(r.stderr || '').trim());
  return r.stdout;
}
function macProcs() {
  const procs = new Map();
  const cols = ['pid', 'pgid', 'uid', 'stat', 'lstart'].flatMap((c) => ['-o', c + '=']);
  for (const line of macRead('ps', ['-ax', ...cols], [0]).split('\n')) {
    if (!line.trim()) continue;
    const m = /^\s*(\d+)\s+(\d+)\s+(-?\d+)\s+(\S+)\s+(\S.*\S)\s*$/.exec(line);
    if (!m) throw new Error('unparseable ps row: ' + JSON.stringify(line));
    procs.set(Number(m[1]), { pgid: Number(m[2]), uid: Number(m[3]), stat: m[4], start: m[5] });
  }
  if (!procs.has(process.pid)) throw new Error('ps did not list this process');
  return procs;
}
${parseMacCwds}
function macCwds() {
  const args = ${JSON.stringify(MAC_CWD_ARGS)}.concat(String(process.getuid()));
  return parseMacCwds(macRead('lsof', args, [0, 1]), process.pid);
}
`
