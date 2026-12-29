// The Docker engine inside Kovo's WSL distro: starting dockerd behind the lab wall, telling whether the distro stopped since,
// and the argv that runs docker and compose in there.
import { dirname, join } from 'node:path'
import { knownAmount } from '../terminal-progress.mjs'
import { labWallScript } from './lab-wall.mjs'
import {
  ASSETS, blocked, DISTRO, distroDisk, exists, kovoDir, listsKovo, run, withoutBugReport, wslFailure, wslText,
} from './windows-host.mjs'

/**
 * @typedef {import('./windows-host.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {import('./windows-host.mjs').Blocked} Blocked
 */

/** The launcher inside the distro: the only thing that starts its dockerd (kovo-dockerd-up.sh says why). */
const DOCKERD_UP = '/usr/local/bin/kovo-dockerd-up'
/** Atomically (re)install the launcher from stdin, then run it: existing distros pick up a fixed script. */
const DOCKERD_UP_INSTALL = `cat > ${DOCKERD_UP}.new && chmod 0755 ${DOCKERD_UP}.new && mv -f ${DOCKERD_UP}.new ${DOCKERD_UP} && exec ${DOCKERD_UP}`
/** The launcher's lock file. It lives on the distro's /run tmpfs, so it is gone once the distro has stopped. */
const DOCKERD_LOCK = '/run/kovo-dockerd-up.lock'
const SETUP_RETRY = 'kovo setup --json'

/** `C:\Users\a\x` -> `/mnt/c/Users/a/x`; non-drive paths are returned unchanged. */
export function toWslPath(winPath) {
  const m = /^([A-Za-z]):[\\/](.*)$/.exec(winPath)
  return m ? `/mnt/${m[1].toLowerCase()}/${m[2].replaceAll('\\', '/')}` : winPath
}

/**
 * Full argv running `docker <args>` inside the `kovo` distro (Windows drive paths, e.g. a temp file, mapped to /mnt).
 * `--exec` runs docker directly: `--` would hand the joined command line to the distro's login shell, which re-parses
 * every argument (inline build scripts break, and `$(...)` in a lab-file value would run).
 */
const wslDockerArgv = args => ['wsl', '-d', DISTRO, '--exec', 'docker', ...args.map(toWslPath)]
export const wslRuntime = () => ({ kind: 'ready', engine: 'wsl-kovo', composeArgv: wslComposeArgv, dockerArgv: wslDockerArgv })

/** Full argv running `docker compose <args>` inside the `kovo` distro (Windows drive paths mapped to /mnt). */
export function wslComposeArgv(args) {
  return wslDockerArgv(['compose', ...args])
}

/**
 * Runs a command with a file as its input and says once a second how far it has read: the kernel keeps that position for every
 * open file (`pos:` in proc_pid_fdinfo(5)), so nothing sits between the command and its file, and nothing slows it down.
 */
const FEED_FILE = `file=$1; shift
size=$(stat -c %s "$file") || exit 1
"$@" <"$file" &
command=$!
{ while read -r _ at <"/proc/$command/fdinfo/0"; do echo "KOVO_READ $at $size"; sleep 1 >/dev/null; done; } 2>/dev/null &
watch=$!
wait "$command"
code=$?
kill "$watch" 2>/dev/null
exit "$code"
`

/**
 * Run `argv` as root in the distro with the file at `path` (a path of the distro) as its input.
 * @param {Pick<RuntimeCtx, 'exec'>} ctx @param {string} path @param {string[]} argv @param {(bytes: number, size: number) => void} onRead
 *   hears how much of the file the command has read
 */
export const feedFile = (ctx, path, argv, onRead) =>
  run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-s', path, ...argv], {
    input: FEED_FILE,
    onLine: line => {
      const read = /^KOVO_READ (\d+) (\d+)$/.exec(line.trim())
      if (read !== null) onRead(Number(read[1]), Number(read[2]))
    },
  })

/**
 * {@link feedFile} for work that ends with its file.
 * @param {Pick<RuntimeCtx, 'exec'>} ctx @param {string} path @param {string[]} argv
 * @param {(amount: import('./windows-host.mjs').Amount | null) => void} onAmount
 */
export const feedWhole = (ctx, path, argv, onAmount) =>
  feedFile(ctx, path, argv, (bytes, size) => onAmount(knownAmount(bytes, size, 'bytes')))

/**
 * True when the kovo distro has stopped since the CLI last started its engine: it is not running now, or it runs again
 * without the launcher's lock file (any `wsl -d kovo` command, such as a failed docker one, wakes a stopped distro).
 * A check that fails is logged and reads as "not known to have stopped".
 * @param {Pick<RuntimeCtx, 'exec' | 'log'>} ctx @returns {Promise<boolean>}
 */
export async function distroStopped(ctx) {
  const listed = await run(ctx, 'wsl', ['--list', '--running', '--quiet'])
  if (listed.code !== 0) {
    ctx.log(`windows: could not list the running distros: ${wslFailure(listed)}`)
    return false
  }
  if (!listsKovo(listed)) return true
  const lock = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'test', '-e', DOCKERD_LOCK])
  if (lock.code !== 0 && lock.code !== 1) ctx.log(`windows: could not look into the kovo distro: ${wslFailure(lock)}`)
  return lock.code === 1
}

/** Present while the last kovo-dockerd-up failed: a second failure in a row is a repeated, diagnosed one. */
export const dockerdFailedMarker = ctx => join(kovoDir(ctx), 'run', 'dockerd-up-failed')

/**
 * wsl.exe's own notices (`wsl: Nested virtualization is not supported on this machine.`) share stderr with the
 * launcher's output. They say nothing about dockerd, so the user message leaves them out (the log keeps them).
 * @param {string} text @returns {string}
 */
function withoutWslNotices(text) {
  const kept = text.split(/\r?\n/).filter(line => !line.startsWith('wsl: '))
  return withoutBugReport(kept.join('\n'))
}

/** Longest dockerd log tail a failure message carries (the full stderr is in the setup log). */
const ENGINE_LOG_TAIL = 600

/**
 * The dockerd log as its own sentence, `" Engine log: ...<tail>."`: a tail cut mid-text starts with "...", and the
 * log always ends with a period so the next sentence never runs into it ('' when there is no log).
 * @param {string} log @returns {string}
 */
function engineLogTail(log) {
  if (!log) return ''
  const tail = log.length > ENGINE_LOG_TAIL ? `...${log.slice(-ENGINE_LOG_TAIL).trimStart()}` : log
  return ` Engine log: ${tail}${/[.!?]$/.test(tail) ? '' : '.'}`
}

/**
 * Rewrite the distro's kovo-dockerd-up launcher from kovo-dockerd-up.sh, then run it: start dockerd idempotently
 * and wait for its unix socket. It also moves an older install over: the wsl.conf boot command goes, and a dockerd
 * the distro's init owns is replaced by one this WSL session owns, with its containers started again. A failure is a
 * retry (dockerd often starts on the next try); remediation commands stay safe retries. Only a second failure in a row
 * also names removing Kovo, in the message, as the user's last resort (never as a command an agent would run).
 * Before that it closes WSL to connections from the labs (`lab-wall.mjs`); without that dockerd does not start.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'up' } | Blocked>}
 */
export async function ensureDistroDockerd(ctx) {
  const launcher = await ctx.fs.readFile(join(ASSETS, 'kovo-dockerd-up.sh'), 'utf8')
  // The wall first: its rules go when WSL stops, and only the launcher starts dockerd, so no lab ever runs without them.
  const wall = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh'], { input: labWallScript('labs') })
  const r = wall.code === 0
    ? await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', DOCKERD_UP_INSTALL], { input: launcher })
    : wall
  const marker = dockerdFailedMarker(ctx)
  if (r.code === 0) {
    const notes = withoutWslNotices(wslText(r.stderr))
    if (notes) ctx.log(`windows: kovo-dockerd-up: ${notes}`)
    await ctx.fs.rm(marker, { recursive: true, force: true })
    return { kind: 'up' }
  }
  const stderr = wslText(r.stderr).trim()
  ctx.log(`windows: kovo-dockerd-up failed (code ${r.code}): ${stderr}`)
  const repeated = await exists(ctx, marker)
  await ctx.fs.mkdir(dirname(marker), { recursive: true })
  await ctx.fs.writeFile(marker, `${r.code}\n`)
  const again = repeated ? ' again' : ''
  const lastResort = repeated
    ? ' If it keeps failing after a retry, uninstalling Kovo (kovo uninstall --purge) and installing it again resets the engine, '
      + `but deletes Kovo's data in it (${distroDisk(ctx)}).`
    : ''
  return blocked(`The Docker engine in the Kovo WSL distro did not start${again}.${engineLogTail(withoutWslNotices(stderr))}${lastResort}`, [
    { title: 'Retry Kovo setup; the Docker engine usually starts on the next try', command: SETUP_RETRY },
  ])
}

/**
 * Ends dockerd as a shutdown would, and puts what it wrote on the disk. A launcher that is starting it goes first: it has the lock.
 * dockerd gives the containers their own stop times, so there is no limit here.
 */
const DOCKERD_STOP = `exec 9>${DOCKERD_LOCK}
flock 9
pid=$(cat /run/docker.pid 2>/dev/null) && kill "$pid" 2>/dev/null && while kill -0 "$pid" 2>/dev/null; do sleep 0.2; done
sync
`

/** Stop the distro's Docker, before the distro stops. A failure is logged: ending the distro ends it too. @param {RuntimeCtx} ctx */
export async function stopDistroDockerd(ctx) {
  const r = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh'], { input: DOCKERD_STOP })
  if (r.code !== 0) ctx.log(`windows: dockerd did not stop in order (code ${r.code}): ${wslFailure(r)}`)
}

/**
 * A distro provisioned before Kovo installed buildx gets Alpine's signed `docker-cli-buildx` package (compose builds
 * through buildx; without it compose falls back to the classic builder). A failure is logged, never fatal.
 */
export async function ensureDistroBuildx(ctx) {
  const script = 'docker buildx version >/dev/null 2>&1 || apk add --no-cache docker-cli-buildx'
  const r = await run(ctx, 'wsl', ['-d', DISTRO, '-u', 'root', '--exec', 'sh', '-c', script])
  if (r.code !== 0) ctx.log(`windows: adding docker buildx failed (code ${r.code}): ${wslText(r.stderr).trim()}`)
}
