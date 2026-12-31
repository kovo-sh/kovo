/** A lab with a Supabase stack, booted and restored for real on a fake engine and temp dirs (no Docker, no network). */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../../packages/cli/src/lab-restore.mjs'
import { noProjects, withEgressFakes } from './lab-egress-engine.ts'
import {
  checkAccountDatabase,
  databaseAnswer,
  gatewayStdout,
  keyPairSigning,
} from './lab-supabase-gateway.ts'

const ADA = { email: 'ada@app-a.test', password: 'lab-ada' }
export const MANIFEST = { supabase: { accounts: [ADA] } }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/**
 * A lab booted on a stub engine; `state.tamper(answer, n)` may change the n-th gateway answer since `state.asked` was 0.
 * `boot(tamper)` boots it again from the start. `sourceOf(repo)` answers each `labSource` call of the boot and of a restore; `has(image)`: the engine has it before the boot;
 * `files`: the repo's other files, by path; `state.appAccounts`: those of the app that can sign in. A download takes `state.pullMs`; the app answers `state.startsIn` ms after `compose up`.
 */
export async function booted(
  t,
  manifest,
  sourceOf = path => ({ kind: 'host', path }),
  has = () => true,
  files = {},
) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-supabase-restore-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(repo, path, '..'), { recursive: true })
    writeFileSync(join(repo, path), text)
  }
  const write = value => writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(value))
  write(manifest)
  const labSource = async () => sourceOf(repo)
  const env = join(repo, '.kovo', '.env')
  const secret = name =>
    new RegExp(`^KOVO_SUPABASE_${name}=(.*)$`, 'm').exec(readFileSync(env, 'utf8'))?.[1] ?? ''
  const model = {
    name: labProjectName(repo),
    services: { web: { image: 'app-a', expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: `${labProjectName(repo)}_default` } },
  }
  const state = {
    tamper: a => a,
    asked: 0,
    verbs: [],
    calls: [],
    steps: [],
    pulled: [],
    pullMs: 0,
    startsIn: 0,
    upAt: 0,
    appAccounts: [{ ...ADA, id: '11111111-1111-4111-8111-111111111111' }],
    checkAccount: checkAccountDatabase(),
  }
  let now = 0
  const own = {
    kovoProject: 'kovo',
    compose: async args => {
      state.verbs.push(...['up', 'down'].filter(verb => args.includes(verb)))
      if (state.verbs.at(-1) === 'down') return ok()
      if (args.includes('up')) state.upAt = now
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      state.calls.push(cmd)
      if (cmd.startsWith('image inspect') && !has(args.at(-1)))
        return { code: 1, stdout: '', stderr: 'No such image' }
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.endsWith('=supabase-db') ? 'db0001\n' : 'kovo0001\n')
      if (args[0] === 'exec' && args.includes('db0001'))
        return state.checkAccount.answer(args, options?.input) ?? databaseAnswer(args)
      if (args[1] === '-i' && options?.input?.includes('"requests"')) {
        const lab = {
          jwtSecret: secret('JWT_SECRET'),
          signing: keyPairSigning(secret),
          now,
          s3AccessKeyId: secret('S3_ACCESS_KEY_ID'),
          s3SecretAccessKey: secret('S3_SECRET_ACCESS_KEY'),
          accounts: [...state.appAccounts, ...state.checkAccount.accounts],
          emailSignIn: true,
        }
        const answers = JSON.parse(gatewayStdout(lab, options.input))
        return ok(JSON.stringify(answers.map(a => state.tamper(a, state.asked++))))
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node')
        return now - state.upAt >= state.startsIn
          ? ok('200\n')
          : { code: 1, stdout: '', stderr: 'ECONNREFUSED' }
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  }
  const pull = image => {
    state.pulled.push(image)
    now += state.pullMs
    return ok()
  }
  const engine = withEgressFakes(own, { pull })
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const home = join(base, 'home')
  const bootSteps = []
  const bootLab = () =>
    labBoot(
      { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
      {
        repo,
        labSource,
        composeFile: LAB_COMPOSE_FILE,
        service: 'web',
        port: 3000,
        engine,
        rpc: async name =>
          name === 'createProject'
            ? { id: '00000000-0000-4000-8000-0000000000eb' }
            : name === 'workspaceData'
              ? { projects: [] }
              : { hosts: [] },
        home,
        env: {},
        onProgress: p => bootSteps.push(p),
      },
    )
  const ready = await bootLab()
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  const anew = tamper =>
    Object.assign(state, { tamper, asked: 0, verbs: [], calls: [], steps: [], pulled: [] })
  const boot = (tamper = a => a) => {
    anew(tamper)
    return bootLab()
  }
  const restore = (tamper = a => a) => {
    anew(tamper)
    return labRestore(clock, {
      repo,
      labSource,
      engine,
      rpc: noProjects,
      home,
      onProgress: p => state.steps.push(p),
    })
  }
  return { ready, bootSteps, boot, restore, state, write, env, secret, repo, home }
}
