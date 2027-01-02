/**
 * A lab with a database, a one-time seed and an app, booted and restarted for real on a fake engine that keeps container states
 * and times and what each container has on disk. Docker Compose 5.6 was seen to do two things when `up --wait` runs on a stopped
 * lab, which it copies: it starts every finished one-time container again, and it exits 1 when one nobody waits on exits 0. No
 * Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { ONE_SHOT_LABEL } from '../../packages/cli/src/lab-oneshot.mjs'
import { labLive, labRestore } from '../../packages/cli/src/lab-restore.mjs'
import { noProjects, withEgressFakes } from './lab-egress-engine.ts'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const fail = stderr => ({ code: 1, stdout: '', stderr })
export const NET = { networks: { default: null } }
export const DB = { image: 'postgres:16', ...NET }
export const WEB = { image: 'app-a', expose: ['3000'], ...NET }
export const needs = (service, condition) => ({
  depends_on: { [service]: { condition, required: true } },
})
/** The app waits for the seed. */
export const WAITED_ON = {
  db: DB,
  seed: { image: 'app-a', ...NET, ...needs('db', 'service_healthy') },
  web: { ...WEB, ...needs('seed', 'service_completed_successfully') },
}
/** Nobody waits for the seed: it carries Kovo's label. */
export const LABELLED = {
  db: DB,
  seed: {
    image: 'app-a',
    ...NET,
    ...needs('web', 'service_started'),
    labels: { [ONE_SHOT_LABEL]: 'true' },
  },
  web: { ...WEB, ...needs('db', 'service_healthy') },
}

/** A folder of the engine's own, as an image with a `VOLUME` gets one. */
export const VOLUME = { Type: 'volume', RW: true, Destination: '/data' }

/**
 * A booted lab of `services`; `state.seedExits`: what each later run of the seed exits with; `disk`: what a container has beside its
 * image (`Mounts`, and the lines of `docker diff`), a volume when it is not named; `state.made`: when it was made (epoch ms);
 * `state.slow`: services whose health check has not passed when `up` runs out of the time it was given.
 */
export async function bootedLab(t, services, disk = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-restore-one-time-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  web:\n    image: app-a\n')
  const project = labProjectName(repo)
  const model = {
    name: project,
    services: { ...services },
    networks: { default: { name: `${project}_default` } },
  }
  const state = {
    rows: new Map(),
    runs: [],
    ups: [],
    seedExits: 0,
    slowSeed: false,
    psFails: false,
    inspectFails: false,
    refuses: null,
    slow: [],
    now: 0,
    removed: [],
    disk,
    made: {},
    diffFails: false,
  }
  const mountsOf = name =>
    state.disk[name]?.Mounts ?? (state.disk[name] === undefined ? [VOLUME] : [])
  // The engine's clock: every start and stop is a second after the one before.
  let seconds = 0
  const tick = () => new Date(Date.UTC(2026, 0, 1) + ++seconds * 1000).toISOString()
  const NEVER = '0001-01-01T00:00:00Z'
  const starts = name => {
    const FinishedAt = state.rows.get(name)?.FinishedAt ?? NEVER
    state.rows.set(name, { State: 'running', ExitCode: 0, StartedAt: tick(), FinishedAt })
  }
  const ends = (name, ExitCode) => {
    const StartedAt = state.rows.get(name)?.StartedAt ?? NEVER
    state.rows.set(name, { State: 'exited', ExitCode, StartedAt, FinishedAt: tick() })
  }
  const seedEnds = () => ends('seed', state.seedExits)

  const up = args => {
    state.ups.push(args)
    const outOfTime = () => {
      for (const name of state.slow) state.rows.get(name).Health = 'starting'
      state.now += Number(args[args.indexOf('--wait-timeout') + 1]) * 1000
      return fail('timeout waiting for dependencies')
    }
    const at = args.indexOf('--no-deps')
    const names = at === -1 ? Object.keys(model.services) : args.slice(at + 1)
    if (names.includes(state.refuses)) return fail(`No such image: ${state.refuses}`)
    for (const name of names) {
      if (state.rows.get(name)?.State === 'running') continue
      state.runs.push(name)
      starts(name)
    }
    const inTime = state.slow.length === 0
    if (!names.includes('seed') || state.slowSeed) return inTime ? ok() : outOfTime()
    seedEnds()
    if (!inTime) return outOfTime()
    const waitedOn = model.services.web.depends_on?.seed !== undefined
    if (state.seedExits !== 0 && waitedOn) state.rows.set('web', { State: 'created', ExitCode: 0 })
    if (state.seedExits === 0 && waitedOn) return ok()
    return fail(`container ${project}-seed-1 exited (${state.seedExits})`)
  }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('up')) return up(args.slice(args.indexOf('up')))
      if (args.includes('rm')) {
        const names = args.slice(args.indexOf('-v') + 1)
        for (const name of names) state.rows.delete(name)
        state.removed.push(...names)
        return ok()
      }
      if (args.includes('logs')) return ok(`${args.at(-1)}: its own log\n`)
      if (!args.includes('ps')) return ok()
      if (state.psFails) return fail('ps broke')
      const rows = [...state.rows].map(([Service, row]) =>
        JSON.stringify({ Service, Health: '', ...row }),
      )
      // A slow seed ends after somebody looked at it once.
      if (state.slowSeed && state.rows.get('seed')?.State === 'running') seedEnds()
      return ok(rows.join('\n'))
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -aq --filter')) return ok([...state.rows.keys()].join('\n'))
      if (args[0] === 'inspect' && cmd.includes('.State.StartedAt')) {
        if (state.inspectFails) return fail('inspect broke')
        const lines = [...state.rows].map(([name, row]) =>
          [name, row.State, row.ExitCode, row.StartedAt ?? NEVER, row.FinishedAt ?? NEVER].join(
            ' ',
          ),
        )
        return ok(lines.join('\n'))
      }
      if (args[0] === 'inspect' && cmd.includes('.Mounts')) {
        const workdir = cmd.includes('.Config.WorkingDir')
        const lines = [...state.rows].map(([name, row]) => {
          const made = new Date(state.made[name] ?? Date.UTC(2025, 0, 1)).toISOString()
          const seen = workdir
            ? [name, row.State === 'running', name, '/app', mountsOf(name)]
            : [name, made, name, mountsOf(name)]
          return JSON.stringify(seen)
        })
        return ok(lines.join('\n'))
      }
      if (args[0] === 'diff')
        return state.diffFails
          ? fail('diff broke')
          : ok((state.disk[args[1]]?.diff ?? []).join('\n'))
      if (cmd.startsWith('ps -q --filter')) return ok('kovo0000f00d\n')
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  const clock = { now: () => state.now, sleep: async () => {} }
  const home = join(root, 'home')
  const shared = {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    engine,
    home,
    onProgress: () => {},
  }
  const ctx = {
    cwd: repo,
    ...clock,
    runner: async () => assert.fail('a plain folder never runs git'),
  }
  const boot = () =>
    labBoot(ctx, {
      ...shared,
      composeFile: LAB_COMPOSE_FILE,
      service: 'web',
      port: 3000,
      rpc: async name => {
        if (name === 'createProject') return { id: '00000000-0000-4000-8000-0000000000eb' }
        if (name === 'registerLabVendorRoutes') return { hosts: [] }
        if (name === 'workspaceData') return { projects: [] }
        return assert.fail(name)
      },
      enableLocalLab: async () => assert.fail('consent given'),
      knownProjectId: null,
      learnBuildHosts: false,
      fetch: async () => assert.fail('no network'),
    })
  const ready = await boot()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  /** The computer restarts: what still ran was killed. */
  const reboot = () => {
    for (const [name, row] of state.rows) if (row.State === 'running') ends(name, 137)
    Object.assign(state, { runs: [], ups: [], removed: [] })
  }
  /** Docker stops and starts `names` by itself. */
  const restarted = (...names) => {
    for (const name of names) {
      ends(name, 137)
      starts(name)
    }
    Object.assign(state, { runs: [], ups: [], removed: [] })
  }
  const live = () => labLive(clock, engine, home, repo, async () => true, 0)
  return {
    ready,
    home,
    repo,
    state,
    model,
    reboot,
    restarted,
    live,
    boot,
    restore: () => labRestore(clock, { ...shared, rpc: noProjects }),
  }
}
