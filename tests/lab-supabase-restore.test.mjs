/**
 * `kovo lab restore` of a lab with a Supabase stack (`packages/cli/src/lab-restore.mjs`): like a boot, it proves that the
 * stack refuses forged credentials and lists it in the result. A stack that accepts one is stopped, and a lab file that asks
 * for another stack than the recorded one is refused. Fake engine and temp dirs only (no Docker, no network).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { LAB_COMPOSE_FILE, labBoot, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labRestore } from '../packages/cli/src/lab-restore.mjs'
import { PUBLIC_CLI_DEFAULTS } from '../packages/cli/src/lab-supabase-checks.mjs'
import { withEgressFakes } from './helpers/lab-egress-engine.ts'
import { databaseAnswer, gatewayStdout } from './helpers/lab-supabase-gateway.ts'

const ADA = { email: 'ada@app-a.test', password: 'lab-ada' }
const MANIFEST = { supabase: { accounts: [ADA] } }
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/** A lab booted on a stub engine; `state.tamper(answer, n)` may change the n-th gateway answer since `state.asked` was 0. */
async function booted(t, manifest) {
  const base = mkdtempSync(join(tmpdir(), 'kovo-supabase-restore-'))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const repo = join(base, 'app-a')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.compose.yml'), 'services:\n  web:\n    image: app-a\n')
  const write = value => writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(value))
  write(manifest)
  const env = join(repo, '.kovo', '.env')
  const secret = name =>
    new RegExp(`^KOVO_SUPABASE_${name}=(.*)$`, 'm').exec(readFileSync(env, 'utf8'))?.[1] ?? ''
  const model = {
    name: labProjectName(repo),
    services: { web: { image: 'app-a', expose: ['3000'], networks: { default: null } } },
    networks: { default: { name: `${labProjectName(repo)}_default` } },
  }
  const state = { tamper: a => a, asked: 0, verbs: [], calls: [], steps: [] }
  const engine = withEgressFakes({
    kovoProject: 'kovo',
    compose: async args => {
      state.verbs.push(...['up', 'down'].filter(verb => args.includes(verb)))
      if (args.includes('config')) return ok(JSON.stringify(model))
      if (args.includes('ps'))
        return ok(JSON.stringify({ Service: 'web', State: 'running', Health: '' }))
      return ok()
    },
    docker: async (args, options) => {
      const cmd = args.join(' ')
      state.calls.push(cmd)
      if (cmd.startsWith('ps -q --filter'))
        return ok(cmd.endsWith('=supabase-db') ? 'db0001\n' : 'kovo0001\n')
      if (args[0] === 'exec' && args.includes('db0001')) return databaseAnswer(args)
      if (args[1] === '-i' && options?.input?.includes('"requests"')) {
        const lab = {
          jwtSecret: secret('JWT_SECRET'),
          s3AccessKeyId: secret('S3_ACCESS_KEY_ID'),
          s3SecretAccessKey: secret('S3_SECRET_ACCESS_KEY'),
          account: { ...ADA, id: '11111111-1111-4111-8111-111111111111' },
          emailSignIn: true,
        }
        const answers = JSON.parse(gatewayStdout(lab, options.input))
        return ok(JSON.stringify(answers.map(a => state.tamper(a, state.asked++))))
      }
      if (cmd.includes('.Config.Env')) return ok('["KOVO_ALLOW_LOCAL_LAB=1"]\n')
      if (cmd.includes('.NetworkSettings.Networks')) return ok('{}\n')
      if (args[0] === 'exec' && args[2] === 'node') return ok('200\n')
      if (args[0] === 'exec' && args[2] === 'id') return ok('10001\n')
      return ok()
    },
  })
  let now = 0
  const clock = { now: () => now, sleep: async ms => void (now += ms) }
  const home = join(base, 'home')
  const ready = await labBoot(
    { cwd: repo, ...clock, runner: async () => assert.fail('a plain folder never runs git') },
    {
      repo,
      labSource: async () => ({ kind: 'host', path: repo }),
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
      onProgress: () => {},
    },
  )
  assert.equal(ready.kind, 'ready', JSON.stringify(ready))
  const restore = (tamper = a => a) => {
    Object.assign(state, { tamper, asked: 0, verbs: [], calls: [], steps: [] })
    return labRestore(clock, { repo, engine, home, onProgress: p => state.steps.push(p) })
  }
  return { ready, restore, state, write, env, secret }
}

test('a restart reruns the checks of a boot and lists the stack like one', async t => {
  const { ready, restore, state, env } = await booted(t, MANIFEST)
  const secrets = readFileSync(env, 'utf8')
  const again = await restore()
  assert.equal(again.kind, 'ready', JSON.stringify(again))
  assert.deepEqual(again.credentialChecks, ready.credentialChecks)
  assert.ok(again.credentialChecks.length > 0)
  assert.ok(again.credentialChecks.every(c => c.result === 'refused'))
  assert.deepEqual(again.vendors, ready.vendors)
  assert.equal(again.vendors.at(-1).vendor, 'supabase')
  assert.equal(readFileSync(env, 'utf8'), secrets, 'a restart keeps the secrets')
  assert.deepEqual(
    state.steps.map(s => [s.step, s.total]),
    [
      [1, 4],
      [2, 4],
      [3, 4],
      [4, 4],
    ],
  )
  for (const line of secrets.trim().split('\n')) {
    const value = line.slice(line.indexOf('=') + 1)
    assert.ok(!JSON.stringify(again).includes(value), line.split('=')[0])
    assert.ok(!state.calls.join('\n').includes(value), line.split('=')[0])
  }
})

test('any forged credential that gets a 2xx fails the restart, and the lab is stopped', async t => {
  const { restore, state } = await booted(t, MANIFEST)
  const { credentialChecks } = await restore()
  const gateway = credentialChecks.filter(c => c.service !== 'Supabase Postgres')
  const controls = state.asked - gateway.length
  assert.ok(controls > 0 && gateway.length > 0)
  for (const [i, check] of gateway.entries()) {
    const failed = await restore((a, n) => (n === controls + i ? { ...a, status: 200 } : a))
    assert.equal(failed.kind, 'failed', check.tried)
    assert.deepEqual([failed.stage, failed.fixBy], ['health', 'kovo'])
    assert.ok(failed.hint.includes(check.tried), failed.hint)
    assert.match(failed.hint, /`kovo lab boot --json`/)
    assert.deepEqual(
      failed.credentialChecks.filter(c => c.result !== 'refused'),
      [{ ...check, result: 'accepted' }],
    )
    assert.deepEqual(state.verbs, ['up', 'down'])
  }
  const dead = await restore(a => ({ ...a, status: 0 }))
  assert.equal(dead.kind, 'failed', 'a stack that answers nothing proves nothing')
})

test("a public default of the Supabase CLI put into the lab's secrets is replaced before the restart", async t => {
  const { restore, env, secret } = await booted(t, MANIFEST)
  const { jwtSecret } = PUBLIC_CLI_DEFAULTS
  writeFileSync(env, readFileSync(env, 'utf8').replace(secret('JWT_SECRET'), jwtSecret))
  assert.equal((await restore()).kind, 'ready')
  assert.notEqual(secret('JWT_SECRET'), jwtSecret)
})

test('a lab file that asks for another stack than the recorded one is refused before anything starts', async t => {
  const { restore, state, write } = await booted(t, MANIFEST)
  const changed = more => ({ supabase: { ...MANIFEST.supabase, ...more } })
  for (const manifest of [
    {},
    changed({ auth: { enableSignup: false } }),
    changed({ storage: { buckets: { a: { public: true } } } }),
  ]) {
    write(manifest)
    const refused = await restore()
    assert.deepEqual(
      [refused.kind, refused.stage],
      ['failed', 'validate'],
      JSON.stringify(manifest),
    )
    assert.match(
      refused.hint,
      /`supabase` in \.kovo\/lab\.json changed since .* `kovo lab boot --json`/,
    )
    assert.deepEqual(state.verbs, [])
  }
  write(changed({ postgres: 14 }))
  assert.match((await restore()).hint, /set 15 or 17/)
  write(MANIFEST)
  assert.equal((await restore()).kind, 'ready')
})

test('a lab without Supabase restarts as before, and one turned on since is refused', async t => {
  const { restore, state, write } = await booted(t, {})
  const plain = await restore()
  assert.equal(plain.kind, 'ready', JSON.stringify(plain))
  assert.deepEqual([plain.credentialChecks, state.asked], [[], 0])
  assert.equal(state.steps.at(-1).total, 3)
  write(MANIFEST)
  const refused = await restore()
  assert.equal(refused.kind, 'failed')
  assert.match(refused.hint, /changed since this lab was booted/)
})
