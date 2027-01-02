/**
 * Fleet-wide orphan test-child reaper (FIX-LOCAL-CPU-SATURATION e). A leaked `node --test` stub (a process whose
 * command line points into a test runner's sandbox `kr-XXXXXX/{kf,kw,ks,ko}-*` (`test-run-dir.mts`, under any root), a
 * `/tmp/kf-*` or `~/.cache/kovo/tmp/kf-*` one of a branch from before run dirs, or a `kovo-dispatch-test-*` fixture dir)
 * that outlives its suite keeps burning a core for hours. pool-scheduler `probePool` claims the nodes whose reap is due
 * (`claimOrphanReaps`: at most once per ORPHAN_KF_REAP_INTERVAL_SEC per node, a per-node stamp in the dispatcher's
 * state dir) and runs ORPHAN_KF_REAP_SCRIPT on each: `local` via /bin/sh beside `probeLocal` (`reapLocalOrphans`),
 * `kovo-worker-N` inside its existing probe ssh call (`withOrphanReap`: a subshell before the probe, so no extra round
 * trip; `reportOrphanReap` reads its line back). It adds ~0ms. The script only signals the CURRENT user's processes:
 *   - older than ORPHAN_KF_MIN_AGE_SEC (`ps etimes`, or `etime` on macOS, strictly greater): SIGTERM;
 *   - older than ORPHAN_KF_KILL_AGE_SEC (already TERMed by an earlier round, or wedged): SIGKILL (stateless escalation);
 *   - command line contains a sandbox path as above or `/kovo-dispatch-test-`;
 *   - never a real CLI room (argv[0] basename claude / codex / agy / gemini), never a `kovo-dispatch.m[jt]s` or
 *     `merge-train` process, never the reaper itself (ORPHAN_KF_REAPER_MARKER).
 * It then removes the user's `/tmp/kf-XXXXXX` sandboxes older than ORPHAN_KF_KILL_AGE_SEC: those of older branches, which
 * name no owner. Run dirs are never removed here: the next runner's sweep does it, by owner.
 * It prints ONE `ORPHAN_KF_REAPED <count>` line; a reaped count > 0 logs `ORPHAN_KF_REAPED node=<node> count=<n>`. A
 * process list it cannot read is `ORPHAN_KF_REAP_FAULT <reason>` instead, logged as ORPHAN_KF_REAP_FAILED, never 0.
 */

import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { PS_ETIME_AWK } from './host-counters.mts'
import { TEST_RUN_DIR_PREFIX, TEST_SANDBOX_PREFIXES } from './test-run-dir.mts'

/** Operator-approved orphan age (FIX-LOCAL-CPU-SATURATION e): younger processes are never touched. */
const ORPHAN_KF_MIN_AGE_SEC = 1800
/** An orphan still alive one full reap age later ignored SIGTERM: SIGKILL. */
const ORPHAN_KF_KILL_AGE_SEC = 2 * ORPHAN_KF_MIN_AGE_SEC
/** Per-node reap cadence (the stamp), so the reaper costs one stamp read on almost every probe. */
const ORPHAN_KF_REAP_INTERVAL_SEC = 600
const ORPHAN_KF_REAP_TIMEOUT_MS = 10_000
const ORPHAN_KF_REAPER_MARKER = 'KOVO_ORPHAN_KF_REAPER'
const REAPED_LINE = 'ORPHAN_KF_REAPED'
const REAP_FAULT_LINE = 'ORPHAN_KF_REAP_FAULT'

/** `/kr-XXXXXX/<sandbox prefix>` as an awk regex: six classes, not `{6}`, which older mawk reads literally. */
const SANDBOX_AWK_RE = `\\/${TEST_RUN_DIR_PREFIX}${'[A-Za-z0-9]'.repeat(6)}\\/(${TEST_SANDBOX_PREFIXES.join('|')})`

/**
 * awk over `<pid> <age in seconds> <args>` rows: prints `TERM <pid>` / `KILL <pid>` per orphan. The program text never
 * contains a literal sandbox path (its regex escapes the slashes) and carries the marker, so the reaper's own awk / sh
 * never matches itself.
 */
const ORPHAN_KF_AWK = [
  `$1 != me && $2 + 0 > ${ORPHAN_KF_MIN_AGE_SEC} {`,
  ' pid = $1; age = $2 + 0; $1 = ""; $2 = ""; a = $0; sub(/^ +/, "", a)',
  ` if (a !~ /${SANDBOX_AWK_RE}|\\/tmp\\/kf-|\\/kovo-dispatch-test-/) next`,
  ` if (index(a, "${ORPHAN_KF_REAPER_MARKER}") > 0) next`,
  ' split(a, w, " "); b = w[1]; sub(/.*\\//, "", b)',
  ' if (b ~ /^(claude|codex|agy|gemini)$/) next',
  ' if (a ~ /kovo-dispatch\\.m?[jt]s|merge-train/) next',
  ` print (age > ${ORPHAN_KF_KILL_AGE_SEC} ? "KILL" : "TERM"), pid`,
  '}',
].join('\n')

/** Sets `rows` to this user's `<pid> <age in seconds> <args>`. macOS `ps` has no `etimes`, and one `-o` per column. */
const LINUX_ROWS_SH =
  'rows=$(ps -u "$(id -u)" -o pid=,etimes=,args= 2>/dev/null) || fault ps_failed'
const MAC_ROWS_SH = [
  'LC_ALL=C; export LC_ALL',
  'rows=$(ps -ww -u "$(id -u)" -o pid= -o ppid= -o pgid= -o stat= -o etime= -o args= 2>/dev/null) || fault ps_failed',
  `rows=$(printf '%s\\n' "$rows" | awk '${PS_ETIME_AWK}') || fault ps_unreadable`,
  `rows=$(printf '%s\\n' "$rows" | awk '{p=$1;s=$5;sub(/^[0-9]+ [0-9]+ [0-9]+ [^ ]+ [0-9]+ /,"");print p,s,$0}')`,
].join('; ')

/** POSIX sh, run identically on `local` and on every remote node. */
const ORPHAN_KF_REAP_SCRIPT = [
  `${ORPHAN_KF_REAPER_MARKER}=1`,
  'me=$$',
  `fault() { echo "${REAP_FAULT_LINE} $1"; exit 1; }`,
  `os=$(uname -s); case "$os" in Linux) ${LINUX_ROWS_SH};; Darwin) ${MAC_ROWS_SH};; *) fault "unsupported_system_$os";; esac`,
  `out=$(printf '%s\\n' "$rows" | awk -v me="$me" '${ORPHAN_KF_AWK}')`,
  'c=0',
  'set -- $out',
  'while [ "$#" -ge 2 ]; do kill "-$1" "$2" 2>/dev/null && c=$((c + 1)); shift 2; done',
  `find /tmp -maxdepth 1 -type d -user "$(id -u)" -name 'kf-??????' -mmin +${ORPHAN_KF_KILL_AGE_SEC / 60} -exec rm -rf {} +`,
  `echo "${REAPED_LINE} $c"`,
].join('\n')

/** The reaped count of an ORPHAN_KF_REAP_SCRIPT run's stdout, else null (unparseable). */
function parseOrphanReapCount(stdout: unknown): number | null {
  const m = /^ORPHAN_KF_REAPED (\d+)$/m.exec(String(stdout ?? ''))
  return m ? Number(m[1]) : null
}

interface PoolNodeRef {
  readonly name: string
}
type Say = (line: string) => void

function readStamps(file: string): Record<string, number> {
  let raw: string
  try {
    raw = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as { code?: unknown }).code === 'ENOENT') return {}
    throw err
  }
  const v: unknown = JSON.parse(raw)
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, number>) : {}
}

function writeStamps(file: string, stamps: Record<string, number>): void {
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(stamps)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}

/**
 * The names of `nodes` whose last reap (the `stampFile` JSON `{ node: epochMs }`) is older than
 * ORPHAN_KF_REAP_INTERVAL_SEC, stamped `now` BEFORE the runs so concurrent schedulers do not double-reap. An unreadable
 * or unwritable stamp is logged (`ORPHAN_KF_REAP_FAILED`) and never fails the probe.
 */
export function claimOrphanReaps(
  nodes: readonly PoolNodeRef[],
  o: { readonly stampFile: string; readonly now: number; readonly say: Say },
): Set<string> {
  let stamps: Record<string, number> = {}
  try {
    stamps = readStamps(o.stampFile)
  } catch (err) {
    o.say(`[pool-scheduler] ORPHAN_KF_REAP_FAILED stamp=${o.stampFile} reason=${String(err)}`)
  }
  const fresh = (n: PoolNodeRef) => {
    const last = stamps[n.name]
    return typeof last === 'number' && o.now - last < ORPHAN_KF_REAP_INTERVAL_SEC * 1000
  }
  const due = nodes.filter(n => !fresh(n)).map(n => n.name)
  if (due.length === 0) return new Set()
  try {
    writeStamps(o.stampFile, { ...stamps, ...Object.fromEntries(due.map(n => [n, o.now])) })
  } catch (err) {
    o.say(`[pool-scheduler] ORPHAN_KF_REAP_FAILED stamp=${o.stampFile} reason=${String(err)}`)
  }
  return new Set(due)
}

/** `script` preceded by the reaper in a subshell (no variable leaks; its one line precedes the probe's last line). */
export function withOrphanReap(script: string): string {
  return `(\n${ORPHAN_KF_REAP_SCRIPT}\n)\n${script}`
}

/** Log one node's reap result from its run's stdout: `ORPHAN_KF_REAPED` when > 0, `ORPHAN_KF_REAP_FAILED` if absent. */
export function reportOrphanReap(
  node: string,
  stdout: unknown,
  why: string | null,
  say: Say,
): void {
  const count = parseOrphanReapCount(stdout)
  const fault = /^ORPHAN_KF_REAP_FAULT (\S+)$/m.exec(String(stdout ?? ''))?.[1]
  if (count === null)
    say(
      `[pool-scheduler] ORPHAN_KF_REAP_FAILED node=${node} reason=${fault ?? why ?? 'no_reap_line'}`,
    )
  else if (count > 0) say(`[pool-scheduler] ${REAPED_LINE} node=${node} count=${count}`)
}

type LocalRun = (
  script: string,
  o: { timeoutMs: number },
) => Promise<{ stdout: string; error?: string }>

/** Run the reaper on this host (`run` = /bin/sh -c) and log its result as node `node`. Never rejects. */
export async function reapLocalOrphans(node: string, run: LocalRun, say: Say): Promise<void> {
  const res = await run(ORPHAN_KF_REAP_SCRIPT, { timeoutMs: ORPHAN_KF_REAP_TIMEOUT_MS }).catch(
    (err: unknown) => ({ stdout: '', error: String(err) }),
  )
  reportOrphanReap(node, res.stdout, res.error ?? null, say)
}
