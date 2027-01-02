/** A stand-in for the part of Docker that has labs: their containers, volumes, restart policies and networks, and its restarts. */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { linuxPaths } from '../../packages/cli/src/runtime/linux-host.mjs'
import { defaultRunner } from '../../packages/cli/src/util.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const no = stderr => ({ code: 1, stdout: '', stderr })
const PROJECT = 'com.docker.compose.project'
export const LOCK = 'kovo:start-this-lab-with-kovo-lab-boot'
/** A service per restart policy. */
export const POLICIES = {
  always: 'always',
  stopped: 'unless-stopped',
  failing: 'on-failure:3',
  plain: 'no',
}
export const NONE = Object.fromEntries(Object.keys(POLICIES).map(name => [name, 'no']))

/**
 * A Docker with labs of one container per policy, and the start list of Kovo's own Docker on Linux. `mark`: before each id, for a
 * second Docker with the same labs.
 */
export function dockerOf(homedir, mark = '') {
  /** @type {Map<string, any>} by id */
  const containers = new Map()
  /** Every command that is no question, and every question about a lab. */
  const [changes, asked] = [[], []]
  /**
   * How `docker update` goes wrong, for the lab `only` or every one.
   * @type {{ update: 'refuses' | 'does nothing' | null, only: string | null }}
   */
  const world = { update: null, only: null }
  let seconds = 0
  const start = one =>
    LOCK in one.networks ||
    one.swap === 1 ||
    Object.assign(one.state, {
      ...{ Status: 'running', ExitCode: 0 },
      StartedAt: new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString(),
    })
  const end = one => Object.assign(one.state, { Status: 'exited', ExitCode: 137 })
  const isOn = one => one.state.Status === 'running'
  const list = linuxPaths(homedir, {}).labsToStart
  mkdirSync(dirname(list), { recursive: true })
  const of = project => [...containers.values()].filter(one => one.project === project)
  const docker = async args => {
    const cmd = args.join(' ')
    const label = new RegExp(`label=${PROJECT}=(kovo-lab-\\S+)`).exec(cmd)?.[1]
    if (cmd.includes('kovo-lab-')) asked.push(cmd)
    if (args[0] === 'ps') {
      if (cmd.includes(`{{.Label "${PROJECT}"}} {{.Names}}`)) {
        const one = containers.get(/ id=(\S+)/.exec(cmd)[1])
        return ok(one ? `${one.project} ${one.project}-${one.name}-1\n` : '')
      }
      if (cmd.endsWith(`--filter label=${PROJECT} --format {{.Label "${PROJECT}"}}`))
        return ok(
          [...containers.values()]
            .flatMap(one => (isOn(one) || args.includes('-a') ? [one.project] : []))
            .join('\n'),
        )
      const listed = label === undefined ? [] : of(label)
      return ok(
        listed
          .filter(one => args[1].includes('a') || isOn(one))
          .map(({ id, name }) =>
            cmd.includes('compose.service"}}') ? `${id} ${name}\n` : `${id}\n`,
          )
          .join(''),
      )
    }
    const named = args.flatMap(arg => containers.get(arg) ?? [])
    if (cmd.startsWith('container inspect'))
      return ok(
        named
          .map(({ id, policy, state, networks, memory, swap }) => {
            const [Name, retries = '0'] = policy.split(':')
            const policyOf = { Name, MaximumRetryCount: Number(retries) }
            return `${JSON.stringify({ id, policy: policyOf, state, memory, swap, mode: 'default', networks })}\n`
          })
          .join(''),
      )
    if (named.length > 0) changes.push(cmd)
    if (args[0] === 'update') {
      const isMeant = world.only === null || named.some(one => one.project === world.only)
      if (world.update === 'refuses' && isMeant)
        return no('Error response from daemon: no space left')
      const field = { '--restart': 'policy', '--memory-swap': 'swap' }[args[1]]
      const value = field === 'swap' ? Number(args[2]) : args[2]
      if (world.update === null || !isMeant) for (const one of named) one[field] = value
    }
    if (args[0] === 'network')
      for (const one of named)
        if (args[1] === 'connect') one.networks[LOCK] = { NetworkID: '' }
        else delete one.networks[LOCK]
    if (args[0] === 'stop') named.forEach(end)
    if (args[0] === 'rm') for (const { id } of named) containers.delete(id)
    return ok()
  }
  const compose = async args => {
    const project = args[args.indexOf('-p') + 1]
    if (args.includes('stop')) {
      changes.push(`compose stop ${project}`)
      of(project).filter(isOn).forEach(end)
    }
    const rows = of(project).map(({ id, name, state }) =>
      JSON.stringify({ ID: id, Service: name, State: state.Status, ExitCode: 0, Health: '' }),
    )
    return ok(args.includes('ps') ? rows.join('\n') : '')
  }
  const clock = { now: () => 0, sleep: async () => {} }
  // The script that takes a lab off the start list runs for real.
  const runner = async (cmd, args, options) =>
    cmd === 'sh' ? defaultRunner(cmd, args, options) : ok()
  const env = { PATH: process.env.PATH }
  const engine = {
    ...{ kovoProject: 'kovo', docker, compose },
    sandbox: { ...clock, homedir, env, err: () => {}, runner },
  }
  /** What Kovo adds to a lab, by its project: none has a restart policy. */
  const helpers = new Map()
  /** What Docker, or Kovo's start list, starts again with the next start of Docker. */
  let listed = []
  const shutdown = () => {
    const all = [...containers.values()]
    listed = all.filter(one => isOn(one) && one.policy === 'unless-stopped')
    all.filter(isOn).forEach(end)
  }
  const boot = () => {
    for (const one of containers.values()) if (/^(always|on-failure)/.test(one.policy)) start(one)
    listed.forEach(start)
  }
  return {
    ...{ engine, changes, asked, world, helpers },
    /** `memory`: the limit that the lab file has. */
    up: (project, memory = 0) => {
      const added = (helpers.get(project) ?? []).map(name => [name, 'no'])
      for (const [name, policy] of [...Object.entries(POLICIES), ...added]) {
        const id = `${mark}${name}-of-${project}`
        const fresh = {
          id,
          project,
          name,
          policy,
          ...{ memory, swap: memory > 0 ? 2 * memory : -1 },
          networks: { lab: { NetworkID: 'n1' } },
          state: {},
        }
        if (!containers.has(id)) containers.set(id, fresh)
        if (!isOn(containers.get(id))) start(containers.get(id))
      }
    },
    remove: project => of(project).forEach(({ id }) => containers.delete(id)),
    /** `docker stop`, as an older Kovo did it: the policies stay. */
    stop: project => of(project).forEach(end),
    runs: project => of(project).some(isOn),
    look: project => structuredClone(of(project)),
    policies: project => Object.fromEntries(of(project).map(({ name, policy }) => [name, policy])),
    list: () => (existsSync(list) ? readFileSync(list, 'utf8').split('\n').filter(Boolean) : []),
    addToList: project => writeFileSync(list, `stopped-of-${project}\nstopped-of-other\n`),
    /** One that Docker starts again: an older Kovo stopped it, or never looked at it. */
    asOlderKovoLeftIt: project => {
      for (const one of of(project)) {
        delete one.networks[LOCK]
        Object.assign(one, {
          policy: POLICIES[one.name],
          swap: one.memory > 0 ? 2 * one.memory : -1,
        })
      }
    },
    shutdown,
    boot,
    /** The computer restarts: Kovo's scripts at the stop and the start of its Docker, and the policies. */
    restart: () => {
      shutdown()
      boot()
    },
  }
}
