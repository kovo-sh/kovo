/** A lab with an Emulate sidecar (GitHub and Stripe), booted and restored for real on a fake engine (no Docker, no network). */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../../packages/cli/src/lab-restore.mjs'
import { KOVO_STARTS_IT } from '../../packages/cli/src/lab-stop.mjs'
import { withEgressFakes } from './lab-egress-engine.ts'

const NEVER = '0001-01-01T00:00:00Z'
/** The sidecar's id as `docker inspect` prints it, and the short form `docker ps -q` prints. */
const FULL_ID = 'e3a1b2c4d5f6'.padEnd(64, '0')
const SHORT_ID = FULL_ID.slice(0, 12)
const ADDRESS = '172.30.0.5'
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const SEED = {
  github: { port: 4001, baseUrl: 'http://emulate:4001', strict_scopes: true },
  stripe: {
    port: 4009,
    baseUrl: 'http://emulate:4009',
    strict_scopes: true,
    api_keys: ['sk_test_app_a'],
  },
}

/**
 * `state.report`: what `report.json` in the sidecar holds (null: no such file); `state.stoppedAt`: when its container last
 * stopped; `state.status`: what each fake answers a made-up credential; `edit(model)` changes the lab file.
 */
export async function standInLab(t, { edit = () => {}, report = null } = {}) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-stand-in-lab-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app-a')
  mkdirSync(join(repo, '.kovo', 'emulate'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  const seedFile = join(repo, '.kovo', 'emulate.config.json')
  writeFileSync(seedFile, JSON.stringify(SEED))
  const project = labProjectName(repo)
  const command = [
    'start',
    '--host',
    '0.0.0.0',
    '--seed',
    '/cfg/seed.json',
    '--service',
    'github,stripe',
  ]
  const model = {
    name: project,
    services: {
      web: { image: 'app-a', expose: ['3000'], networks: { default: null } },
      emulate: {
        build: { context: join(repo, '.kovo', 'emulate') },
        command,
        networks: { default: null },
        volumes: [{ type: 'bind', source: seedFile, target: '/cfg/seed.json', read_only: true }],
      },
    },
    networks: { default: { name: `${project}_default` } },
  }
  edit(model)
  const state = { report, stoppedAt: NEVER, status: 401, overrides: [], joined: [], verbs: [] }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async (args, options) => {
      state.verbs.push(...['up', 'down'].filter(verb => args.includes(verb)))
      if (args.includes('up')) state.overrides.push(options?.input?.toString() ?? '')
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async args => {
      const cmd = args.join(' ')
      if (cmd.startsWith('ps -aq')) return ok(`${SHORT_ID}\n`)
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.endsWith('service=emulate') ? `${SHORT_ID}\n` : 'kovo1\n')
      if (cmd.startsWith('container inspect'))
        return ok(
          JSON.stringify({
            ...{ id: SHORT_ID, policy: { Name: 'no' }, state: { Status: 'running' } },
            ...{ memory: 0, swap: state.swap ?? 0 },
            networks: state.isHeld ? { [KOVO_STARTS_IT]: { NetworkID: '' } } : {},
          }),
        )
      if (args[0] === 'update' && args[1] === '--memory-swap') state.swap = Number(args[2])
      if (args[0] === 'network' && args.includes(KOVO_STARTS_IT))
        state.isHeld = args[1] === 'connect'
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.State.FinishedAt') || cmd.includes('.State.OOMKilled'))
        return ok(`${FULL_ID} emulate false 0 ${state.stoppedAt}\n`)
      if (cmd.includes('.NetworkSettings.Networks'))
        return ok(
          cmd.endsWith(SHORT_ID)
            ? JSON.stringify({ [`${project}_default`]: { IPAddress: ADDRESS } })
            : '{}\n',
        )
      if (args[0] === 'network' && args[1] === 'connect') state.joined.push(args.at(-2))
      if (cmd.startsWith(`exec ${SHORT_ID} cat `))
        return state.report === null
          ? { code: 1, stdout: '', stderr: 'No such file' }
          : ok(state.report)
      if (args[0] === 'exec' && args[2] === 'node' && args[5]?.startsWith(`http://${ADDRESS}:`))
        return ok(`${JSON.stringify({ status: state.status, ok: null, error: null })}\n`)
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  let now = 0
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const input = {
    repo,
    labSource: async () => ({ kind: 'host', path: repo }),
    engine,
    home: join(base, 'home'),
    rpc: async name => {
      if (name === 'createProject') return { id: '00000000-0000-4000-8000-0000000000ec' }
      return name === 'workspaceData' ? { projects: [] } : { hosts: [] }
    },
    onProgress: () => {},
  }
  const boot = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      { ...input, composeFile: LAB_COMPOSE_FILE, service: 'web', port: 3000, env: {} },
    )
  const restore = () => {
    Object.assign(state, { verbs: [], joined: [] })
    return labRestore(clock, input)
  }
  return { state, boot, restore, model }
}
