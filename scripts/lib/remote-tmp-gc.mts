/**
 * Remote `kovo-remote-*` temp dir GC (pool-scheduler remote preflight).
 *
 * Every remote job / gate allocates `<KOVO_TMPDIR>/kovo-remote-XXXXXX` at preflight and its EXIT trap removes it.
 * A power cut, reboot or SIGKILL skips the trap: the dir and its git worktree (`wt`) survive forever, because
 * `git worktree prune` keeps admin entries whose dir still exists and the stale `kovo-job-*` ref sweep skips
 * checked-out branches. The GC removes such a dir only when it is PROVABLY dead:
 *   - older than `REMOTE_TMP_GC_MIN_AGE_MS` (a grace margin; age alone never condemns a dir), AND
 *   - its `kovo-owner` record (node-boot-identity.mts) names another boot, or this boot and an owner pid (plus the
 *     job's `cmd.pid`, when recorded) that no longer exists; a dir without a record (written before records existed)
 *     only when it was last modified before the current boot started (`/proc/stat` btime), AND
 *   - no live process has its cwd inside it, AND
 *   - its result state is `none`. `resultState` types what a finished job left behind:
 *       `bundle`: `out.bundle` (a finished result awaiting pull-back: remote-job-result.mts collects it);
 *       `kept`: `REMOTE_OUT_KEPT_FILE` (KEEP_OUT=1, REMOTE_JOB_KEPT: the bundle step failed, so the worktree and its
 *         `kovo-job-<runId>` branch are the only copy of the finished commits; the marker names that branch and
 *         `prune_stale_job_refs` keeps it too, pool-stale-job-refs.mts);
 *       `none`: no unconsumed result (never had one, or the host consumed it and removed the dir / marker).
 *     Only `none` is ever collected.
 * A record of this boot with no owner pid (`-`: preflight allocated it, the coordinator still holds it) is kept.
 *
 * macOS (no `/proc`): boot id and time from `sysctl`, live pids from a null signal, folders in use from `lsof`. Where it
 * cannot tell whether someone works in a dir (a process of this user whose folder lsof did not name) every dir is kept, and
 * so is a dir whose record names no boot. A command that fails ends the run before anything is removed.
 *
 * Removal takes the per-repo worktree flock that every pool worktree add / remove / prune holds
 * (pool-remote-run `remoteWorktreeLifecycle`, `<git common dir>/kovo-worktree.lock`) once PER DIR: it deletes the `wt`
 * before, runs `git worktree remove --force --force` on it under the lock, deletes the dir, and finally `git worktree prune`s each repo it
 * touched under the same lock. It never holds the lock across the scan, so a concurrent job's 60s
 * `remote_worktree add` wait is never starved by a large backlog.
 *
 * The preflight launches it detached (`remoteTmpGcLaunchSh`): its own non-blocking flock keeps one GC per node, its
 * report lands in `<KOVO_TMPDIR>/.kovo-remote-gc.log` (crashes in `.kovo-remote-gc.err`), and the preflight's ssh
 * round trip never waits for it.
 */
import { MAC_PROCS_JS } from './host-counters.mts'
import { BOOT_ID_PATH, REMOTE_OWNER_FILE } from './node-boot-identity.mts'
import { shellQuote } from './pool-remote-run.mts'

/**
 * Grace margin before a dead-looking `kovo-remote-*` dir is collected (power-cut recovery audit G6: 2 h). Liveness
 * is proved by boot id / owner pid / cwd scan; this only keeps the GC away from a dir a coordinator just allocated.
 */
export const REMOTE_TMP_GC_MIN_AGE_MS = 2 * 60 * 60 * 1000

/** Report (atomically replaced per run) and crash log of the detached GC, inside the node's KOVO_TMPDIR. */
export const REMOTE_TMP_GC_LOG = '.kovo-remote-gc.log'
const REMOTE_TMP_GC_ERR = '.kovo-remote-gc.err'
const REMOTE_TMP_GC_LOCK = '.kovo-remote-gc.lock'

/**
 * KEEP_OUT=1 marker inside a `kovo-remote-*` dir (pool-scheduler `buildRemoteJobScript`): holds the job branch's full
 * ref (`refs/heads/kovo-job-<runId>`) while the finished commits exist only there; removed once out.bundle carries them.
 */
export const REMOTE_OUT_KEPT_FILE = 'out.kept'

/**
 * The GC itself (`node -e <this> -- <tmpRoot> <minAgeMs> <reportPath|->`), CommonJS so it runs on a bare remote node.
 * Prints / writes one `remote-tmp-gc:` summary line plus one `remote-tmp-gc: removed <dir> (<why>)` line per removal.
 */
export const REMOTE_TMP_GC_JS = String.raw`
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');
const [root, minAgeArg, report] = process.argv.slice(1);
const minAgeMs = Number(minAgeArg);
if (!root || !Number.isFinite(minAgeMs) || minAgeMs < 0) throw new Error('usage: <tmpRoot> <minAgeMs> <report|->');
function read(fn) {
  try { return fn(); } catch (err) {
    if (!['ENOENT', 'ESRCH', 'EACCES', 'EPERM', 'ENOTDIR'].includes(err.code)) throw err;
  }
}
const lines = [];
// { boot, bootStartMs, exists(pid), cwds, unknown }: cwds = every live process cwd, once: a dir someone still works in
// is never collected; unknown = why no dir can be proven unused, else null.
function linuxHost() {
  const boot = String(fs.readFileSync(${JSON.stringify(BOOT_ID_PATH)}, 'utf8')).trim();
  const btime = /^btime (\d+)$/m.exec(fs.readFileSync('/proc/stat', 'utf8'));
  if (!boot || !btime) throw new Error('cannot read boot id / boot time');
  const cwds = [];
  for (const entry of fs.readdirSync('/proc')) {
    if (!/^\d+$/.test(entry)) continue;
    const cwd = read(() => fs.readlinkSync('/proc/' + entry + '/cwd'));
    if (cwd) cwds.push(cwd.replace(/ \(deleted\)$/, ''));
  }
  const exists = (pid) => Boolean(read(() => fs.statSync('/proc/' + pid)));
  return { boot, bootStartMs: Number(btime[1]) * 1000, exists, cwds, unknown: null };
}
${MAC_PROCS_JS}
function macHost() {
  const boot = macRead('sysctl', ['-n', 'kern.bootsessionuuid'], [0]).trim().toLowerCase();
  const btime = /^\{ sec = (\d+), usec = \d+ \}/.exec(macRead('sysctl', ['-n', 'kern.boottime'], [0]).trim());
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(boot) || !btime) throw new Error('cannot read boot id / boot time');
  const before = macProcs();
  const cwds = macCwds();
  const after = macProcs();
  const nameless = [...after].filter(([pid, p]) => p.uid === process.getuid() && !p.stat.startsWith('Z') &&
    before.has(pid) && !cwds.has(pid)).map(([pid]) => pid);
  const unknown = nameless.length ? 'lsof names no folder for pid ' + nameless.join(' ') : null;
  const exists = (pid) => {
    try { return process.kill(Number(pid), 0); } catch (err) {
      if (err.code !== 'ESRCH' && err.code !== 'EPERM') throw err;
      return err.code === 'EPERM';
    }
  };
  return { boot, bootStartMs: Number(btime[1]) * 1000, exists, cwds: [...cwds.values()], unknown };
}
const HOSTS = { linux: linuxHost, darwin: macHost };
if (!Object.hasOwn(HOSTS, process.platform)) throw new Error('unsupported_system_' + process.platform);
const { boot, bootStartMs, exists, cwds, unknown } = HOSTS[process.platform]();
if (unknown) lines.push('remote-tmp-gc: every dir kept: ' + unknown);
const alive = (pid) => /^\d+$/.test(pid || '') && exists(pid);
const counts = { scanned: 0, removed: 0, young: 0, live: 0, kept: 0, stranded: 0, failed: 0 };
const commons = new Set();
// 'bundle' | 'kept' | 'none': the unconsumed result a finished job left in dir (see the module doc).
function resultState(dir) {
  if (read(() => fs.lstatSync(path.join(dir, 'out.bundle')))) return 'bundle';
  if (read(() => fs.lstatSync(path.join(dir, ${JSON.stringify(REMOTE_OUT_KEPT_FILE)})))) return 'kept';
  return 'none';
}
function verdict(dir, st) {
  if (Date.now() - st.mtimeMs < minAgeMs) return ['young'];
  const state = resultState(dir);
  switch (state) {
    case 'bundle': return ['stranded'];
    case 'kept': return ['kept'];
    case 'none': break;
    default: throw new Error('unknown result state ' + state);
  }
  const real = read(() => fs.realpathSync(dir)) || dir;
  if (unknown || cwds.some((c) => c === real || c.startsWith(real + '/'))) return ['live'];
  const rec = read(() => fs.readFileSync(path.join(dir, ${JSON.stringify(REMOTE_OWNER_FILE)}), 'utf8'));
  if (rec === undefined) return st.mtimeMs < bootStartMs ? ['dead', 'no owner record, last modified before this boot'] : ['live'];
  const [recBoot, pid] = rec.trim().split(' ');
  if (process.platform === 'darwin' && recBoot === 'none') return ['live'];
  if (recBoot !== boot) return ['dead', 'prior boot ' + recBoot];
  if (!/^\d+$/.test(pid || '')) return ['live'];
  const cmdPid = (read(() => fs.readFileSync(path.join(dir, 'cmd.pid'), 'utf8')) || '').trim();
  if (alive(pid) || alive(cmdPid)) return ['live'];
  return ['dead', 'owner pid ' + pid + ' dead'];
}
function commonDirOf(wt) {
  const dotGit = read(() => fs.readFileSync(path.join(wt, '.git'), 'utf8'));
  const m = dotGit && /^gitdir: (.+)$/m.exec(dotGit);
  if (!m) return null;
  const admin = path.resolve(wt, m[1].trim());
  const common = (read(() => fs.readFileSync(path.join(admin, 'commondir'), 'utf8')) || '').trim();
  return common ? path.resolve(admin, common) : null;
}
function locked(common, args) {
  const r = cp.spawnSync('flock', ['-w', '60', path.join(common, 'kovo-worktree.lock'), 'git', '--git-dir=' + common, ...args], { encoding: 'utf8' });
  if (r.status !== 0) lines.push('remote-tmp-gc: git ' + args.join(' ') + ' failed (' + (r.error ? r.error.code : 'exit ' + r.status) + '): ' + String(r.stderr || '').trim());
  return r.status === 0;
}
for (const name of fs.readdirSync(root)) {
  if (!/^kovo-remote-[A-Za-z0-9]{6}$/.test(name)) continue;
  const dir = path.join(root, name);
  const st = read(() => fs.lstatSync(dir));
  if (!st || !st.isDirectory() || st.uid !== process.getuid()) continue;
  counts.scanned++;
  const [kind, why] = verdict(dir, st);
  if (kind !== 'dead') { counts[kind]++; continue; }
  const wt = path.join(dir, 'wt');
  const wst = read(() => fs.lstatSync(wt));
  if (wst && wst.isDirectory()) {
    const common = commonDirOf(wt);
    if (common) {
      commons.add(common);
      try { fs.rmSync(wt, { recursive: true, force: true }); } catch {}
      locked(common, ['worktree', 'remove', '--force', '--force', wt]);
    }
  }
  try {
    fs.rmSync(dir, { recursive: true, force: true });
    counts.removed++;
    lines.push('remote-tmp-gc: removed ' + dir + ' (' + why + ')');
  } catch (err) {
    counts.failed++;
    lines.push('remote-tmp-gc: cannot remove ' + dir + ': ' + err.message);
  }
}
for (const common of commons) locked(common, ['worktree', 'prune']);
const summary = 'remote-tmp-gc: ' + Object.entries(counts).map(([k, v]) => k + '=' + v).join(' ') + ' boot=' + boot;
const text = [summary, ...lines].join('\n') + '\n';
if (report === '-') process.stdout.write(text);
else {
  fs.writeFileSync(report + '.tmp', text);
  fs.renameSync(report + '.tmp', report);
}
`

/**
 * Preflight fragment (one `;`-joinable `{ ... & }` group; needs "$kt", the node's KOVO_TMPDIR): start the GC detached with
 * every fd redirected, so the preflight's ssh session closes without waiting. `flock -n` keeps one GC per node; a
 * busy lock means one is already running.
 */
export function remoteTmpGcLaunchSh(): string {
  const age = REMOTE_TMP_GC_MIN_AGE_MS
  const gc = `env NODE_OPTIONS= node -e ${shellQuote(REMOTE_TMP_GC_JS)} -- "$kt" ${age} "$kt/${REMOTE_TMP_GC_LOG}"`
  const launch = `(exec setsid flock -n "$kt/${REMOTE_TMP_GC_LOCK}" ${gc}) </dev/null >/dev/null 2>>"$kt/${REMOTE_TMP_GC_ERR}"`
  return `{ ${launch} & }`
}
