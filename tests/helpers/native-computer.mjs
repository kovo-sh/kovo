/**
 * A Linux computer of `kovo-machines.mjs` whose Kovo runs in its own Docker without a machine, a service of systemd. `world.on`: that
 * Docker runs; `world.mute`: it runs and does not answer until systemd has started it or was asked to; `world.stopping`: its stop, which
 * an earlier command began, goes on; `world.users`: a Docker of the user's, which answers while `on`. No Docker, systemd or file of the real computer.
 */
import { mkdirSync } from 'node:fs'
import fsp from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { join } from 'node:path'
import { linuxPaths, SERVICE_NAME } from '../../packages/cli/src/runtime/linux.mjs'
import { initialSetupState, saveSetupState } from '../../packages/cli/src/setup-state.mjs'
import { computer, dockerIn, failed, ok, put } from './kovo-machines.mjs'

const RUN_DIR = '/run/user/1000'
const SESSION = '/sys/fs/cgroup/user.slice/user-1000.slice'
const FILES = {
  '/run/systemd/system': '',
  '/dev/net/tun': '',
  '/etc/subuid': 'ana:100000:65536\n',
  '/etc/subgid': 'ana:100000:65536\n',
  '/sys/fs/cgroup/cgroup.controllers': 'cpu memory pids\n',
  [SESSION]: '',
  [`${SESSION}/user@1000.service/cgroup.controllers`]: 'cpu memory pids\n',
  [RUN_DIR]: '',
  [`${RUN_DIR}/bus`]: '',
}

/** The files of the system are those above and those of the engine's process, whatever the real computer has. */
function ownSystem(t, engine) {
  const real = { readFile: fsp.readFile, readdir: fsp.readdir, access: fsp.access, open: fsp.open }
  const isSystems = path => /^\/(proc|run|dev|etc|sys)(\/|$)/.test(String(path))
  const read = path => {
    const files = { ...FILES, ...engine() }
    if (path in files) return files[path]
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const or =
    (system, name) =>
    async (path, ...rest) =>
      isSystems(path) ? system(path) : real[name](path, ...rest)
  Object.assign(fsp, {
    readFile: or(read, 'readFile'),
    access: or(path => void read(path), 'access'),
    readdir: or(
      path => (path === '/proc' && '/proc/77/cmdline' in engine() ? ['77'] : []),
      'readdir',
    ),
    open: or(read, 'open'),
  })
  syncBuiltinESMExports()
  t.after(() => {
    Object.assign(fsp, real)
    syncBuiltinESMExports()
  })
}

/** What an engine says of itself. @param {string[]} args @param {string} folder its data @param {string[]} security */
function about(args, folder, security, limited) {
  const asked = args.join(' ')
  if (asked.includes('.CgroupDriver')) {
    const limits = { version: '29.0.0', cpu: limited, memory: true, pids: true }
    return ok(JSON.stringify({ driver: 'systemd', security, limits }))
  }
  if (asked.includes('.DockerRootDir')) return ok(`${folder}\n`)
  return args.includes('buildx') ? ok('github.com/docker/buildx v0.30.0 abc\n') : null
}

export function native(t) {
  let [pc, process] = [null, {}]
  ownSystem(t, () => (pc?.world.on ? process : {}))
  pc = computer(t, 'linux', (world, homedir) => {
    const p = linuxPaths(homedir, {})
    const { docker, compose, buildx, dockerd, dockerdRootless, rootlesskit } = p
    put(p.manifest, '{}\n')
    for (const file of [docker, compose, buildx, dockerd, dockerdRootless, rootlesskit]) put(file)
    put(p.unit, `"--data-root" "${p.dataRoot}"\n`)
    mkdirSync(p.dataRoot, { recursive: true })
    Object.assign(world, { users: { on: false }, limited: true, mute: false, stopping: false })
    process = { '/proc/77/cmdline': `${dockerdRootless}\0--data-root\0${p.dataRoot}\0` }
    const inOwn = dockerIn(world)
    const inUsers = dockerIn({ ...world, containers: new Map(), did: [] })
    return (cmd, argv, options) => {
      if (cmd === 'id') return ok(argv[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === 'loginctl') return ok('yes\n')
      if (cmd === 'busctl') return ok('s "0123abcd"\n')
      if (cmd === 'sh') return ok('/usr/bin/x\n')
      if (cmd === 'systemctl') {
        if (!argv.includes(SERVICE_NAME)) return ok()
        if (argv.includes('is-active')) {
          if (world.stopping) return { ...failed(), stdout: 'deactivating\n' }
          return world.on ? ok('active\n') : failed()
        }
        if (argv.includes('stop') || argv.includes('disable')) {
          if (world.stops !== true) return failed('Job for the service canceled.')
          world.stopping = false
          if (world.on) world.did.push('the machine stopped')
          world.on = false
        } else if (argv.includes('start') || argv.includes('enable')) {
          if (!world.on) world.did.push('the machine started')
          Object.assign(world, { on: true, mute: false })
        }
        return ok()
      }
      const args = cmd === 'env' ? argv.slice(argv.indexOf(docker)) : [cmd, ...argv]
      const client = args.shift()
      if (client !== 'docker' && client !== docker) return failed('not here', 127)
      if (args[0] === '--version') return ok('Docker version 29.0.0\n')
      if (['compose', 'buildx'].includes(args[0]) && args[1] === 'version') return ok('v2.40.0\n')
      const host = String(options?.env?.DOCKER_HOST ?? '')
      if (host.includes(RUN_DIR))
        return world.on && !world.mute
          ? (about(args, p.dataRoot, ['name=rootless'], world.limited) ?? inOwn(args))
          : failed('Cannot connect to the Docker daemon')
      return world.users.on
        ? (about(args, '/var/lib/docker', [], true) ?? inUsers(args))
        : failed('Cannot connect to the Docker daemon')
    }
  })
  const engine = 'kovo-rootless-docker'
  const state = initialSetupState(0)
  const done = { status: 'done', at: '2026-12-29T10:00:00.000Z', details: { engine } }
  const steps = { ...state.steps, preflight: done, runtime: done, start: done }
  saveSetupState(pc.home, { ...state, steps, runtime: { setting: 'native', engine: 'native' } })
  const host = `unix://${RUN_DIR}/docker.sock`
  put(
    join(pc.home, 'run', 'stack-started.json'),
    JSON.stringify({ fingerprint: null, engine, host }),
  )
  return pc
}
