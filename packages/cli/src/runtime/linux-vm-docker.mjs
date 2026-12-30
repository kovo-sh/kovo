// Docker in the Kovo VM's guest (`linux-vm.mjs`): the wait until it answers, and the ssh forward that brings its socket to the
// host as `~/.kovo/run/docker.sock`.
import { ENGINE_VERSION_ARGS, engineAnswer } from './docker-answer.mjs'
import { shQuote } from './linux-host.mjs'
import { exists } from './linux-vm-disk.mjs'
import { assertNever, livePid } from './linux-vm-qemu.mjs'
import { commandFailure, GUEST_USER, ssh, SSH_TIMEOUT_MS, sshOptions } from './linux-vm-ssh.mjs'

const GUEST_DOCKER_SOCKET = '/var/run/docker.sock'
/** Docker only: compose runs on the host, and a guest without it is no reason to restart the VM. */
const READY_CHECK = `docker ${ENGINE_VERSION_ARGS.map(shQuote).join(' ')}`

const LOGIN_CHECK = 'true'
const READY_POLL_MS = 2_000
const PING_TIMEOUT_MS = 5_000

/**
 * @typedef {{ kind: 'ready' }
 *   | { kind: 'died', reason: string }
 *   | { kind: 'no_login' | 'no_docker', attempts: number, reason: string }} Readiness
 */

/**
 * Wait for Kovo's ssh login (`login` attempts), then for Docker (`docker` attempts). `reason` is the last failed
 * command's exit code and output; it is never empty.
 * @param {{ login: number, docker: number }} budget
 * @returns {Promise<Readiness>}
 */
export async function waitForDocker(ctx, p, sshPort, budget) {
  let reason = 'no ssh attempt yet'
  for (const [phase, remote, attempts] of /** @type {const} */ ([
    ['no_login', LOGIN_CHECK, budget.login],
    ['no_docker', READY_CHECK, budget.docker],
  ])) {
    let passed = false
    for (let i = 0; i < attempts && !passed; i++) {
      if ((await livePid(ctx, p)) === null) return { kind: 'died', reason }
      const r = await ssh(ctx, p, sshPort, [remote])
      passed = remote === READY_CHECK ? engineAnswer(r).kind === 'answers' : r.code === 0
      if (!passed) {
        reason = commandFailure(r)
        await ctx.sleep(READY_POLL_MS)
      }
    }
    if (!passed) return { kind: phase, attempts, reason }
  }
  return { kind: 'ready' }
}

/** @param {Exclude<Readiness, { kind: 'ready' }>} ready */
export function notReadyText(ready) {
  switch (ready.kind) {
    case 'died':
      return `The Kovo VM exited during boot (last ssh error: ${ready.reason})`
    case 'no_login':
      return `The Kovo VM did not accept Kovo's ssh login after ${ready.attempts} attempts (last ssh error: ${ready.reason})`
    case 'no_docker':
      return `Docker in the Kovo VM did not come up after ${ready.attempts} attempts (last error: ${ready.reason})`
    default:
      return assertNever(ready)
  }
}

/** The ssh ControlMaster carrying `~/.kovo/run/docker.sock` -> guest Docker socket (mode 0600). */
export async function ensureDockerForward(ctx, p, sshPort) {
  const dest = `${GUEST_USER}@127.0.0.1`
  const check = await ctx.exec('ssh', ['-S', p.sshControl, '-O', 'check', dest], { timeoutMs: SSH_TIMEOUT_MS })
  if (check.code === 0 && (await exists(ctx, p.dockerSocket))) return { kind: 'ok' }
  await stopDockerForward(ctx, p)
  // `-f` forks after the forward is listening; stdio goes to /dev/null + a log so the awaited exec can return.
  const started = await ctx.exec(
    'sh',
    [
      '-c',
      'exec "$@" </dev/null >/dev/null 2>>"$KOVO_VM_SSH_LOG"',
      'sh',
      'ssh',
      ...sshOptions(p, sshPort),
      '-f', '-N', '-M',
      '-S', p.sshControl,
      '-o', 'ExitOnForwardFailure=yes',
      '-o', 'StreamLocalBindUnlink=yes',
      '-o', 'StreamLocalBindMask=0177',
      '-L', `${p.dockerSocket}:${GUEST_DOCKER_SOCKET}`,
      dest,
    ],
    { env: { KOVO_VM_SSH_LOG: p.sshLog }, timeoutMs: SSH_TIMEOUT_MS },
  )
  if (started.code !== 0) {
    return { kind: 'failed', reason: `the Docker socket forward did not start (see ${p.sshLog})` }
  }
  await ctx.fs.chmod(p.dockerSocket, 0o600)
  return { kind: 'ok' }
}

/** Does Docker answer through the forward an earlier command made? That connection can outlive the ssh server's new logins. */
export async function socketAnswers(ctx, p) {
  let stream
  try {
    stream = await ctx.net.connectUnix(p.dockerSocket)
  } catch {
    return false
  }
  let timer
  try {
    return await new Promise(resolve => {
      let text = ''
      timer = setTimeout(() => resolve(false), PING_TIMEOUT_MS)
      stream.on('error', () => resolve(false))
      stream.on('close', () => resolve(false))
      stream.on('data', chunk => {
        text += chunk
        if (text.includes('\n')) resolve(/^HTTP\/1\.[01] 200 /.test(text))
      })
      stream.write('GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n')
    })
  } finally {
    clearTimeout(timer)
    stream.destroy()
  }
}

export async function stopDockerForward(ctx, p) {
  if (await exists(ctx, p.sshControl)) {
    const exit = await ctx.exec('ssh', ['-S', p.sshControl, '-O', 'exit', `${GUEST_USER}@127.0.0.1`], {
      timeoutMs: SSH_TIMEOUT_MS,
    })
    if (exit.code !== 0) ctx.log(`kovo vm: ssh -O exit: ${exit.stderr.trim()}`)
  }
  for (const file of [p.sshControl, p.dockerSocket]) await ctx.fs.rm(file, { recursive: true, force: true })
}
