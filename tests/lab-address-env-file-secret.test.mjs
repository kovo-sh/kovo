/**
 * `kovo lab address` reads the lab file again after the boot, so `.kovo/.env` may have been edited and no longer parse. Docker
 * Compose quotes the text around such a problem, which is a piece of a secret: the answer must say what to fix without it, as
 * `kovo lab boot` and the restore do. The real CLI runs over a fake engine that answers with the stderr recorded from Docker
 * Compose 5.8.1 (`docker compose --env-file .kovo/.env -f ... config --format json`): no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'
import { labAlias, LAB_COMPOSE_FILE, labProjectName } from '../packages/cli/src/lab-boot.mjs'
import { labEnvProblem } from '../packages/cli/src/lab-repo-config.mjs'

/** Made up, and of no known token shape: only knowing `.kovo/.env` tells that it is a secret. */
const SECRET_PART = 'harbor-lantern-42'

/** A lab that was booted, whose `.kovo/.env` is now `envText`; `compose` answers `config`. */
function bootedLab(t, envText, compose) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-address-env-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  const envFile = join(repo, '.kovo', '.env')
  writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services: {}\n')
  writeFileSync(envFile, envText)
  const project = labProjectName(repo)
  const alias = labAlias(project, 'web')
  const restore = {
    args: ['-p', project, '-f', join(repo, LAB_COMPOSE_FILE), '--env-file', envFile],
    ...{ override: '{"services":{}}', service: 'web', root: repo },
    ...{ network: `${project}_default`, alias, composeFile: LAB_COMPOSE_FILE },
  }
  const record = {
    ...{ projectId: '11111111-1111-4111-8111-111111111111', origin: `http://${alias}:3000` },
    ...{ restore, hostPorts: [] },
  }
  writeFileSync(join(home, 'labs', `${project}.json`), JSON.stringify(record))
  const engine = {
    kovoProject: 'kovo',
    compose: async args => {
      assert.ok(args.includes('config'), `unexpected compose ${args.join(' ')}`)
      return compose(envFile)
    },
    docker: async args => {
      // The command first looks for Kovo's own container, so that an engine that is down is not blamed on the lab file.
      assert.equal(args[0], 'ps', `unexpected docker ${args.join(' ')}`)
      return { code: 0, stdout: 'kovo0000f00d\n', stderr: '' }
    },
  }
  const address = async url => {
    let out = ''
    await runCli(['lab', 'address', url, '--repo', repo, '--json'], {
      env: { KOVO_HOME: home },
      ...{ homedir: root, cwd: repo, platform: 'linux', sleep: async () => {} },
      runner: async () => ({ code: 127, stdout: '', stderr: 'no such program' }),
      stdout: s => (out += s),
      stderr: s => (out += s),
      setup: { labEngine: () => engine, gitTopLevel: async () => null },
    })
    return out
  }
  return { repo, address }
}

const refusedBy = stderr => envFile => ({
  ...{ code: 1, stdout: '' },
  stderr: `failed to read ${envFile}: ${stderr}\n`,
})

const EDITS = [
  {
    name: 'a value that closes its quote early',
    env: `A=1\nAPP_PASSWORD="plum-orchid"${SECRET_PART}"\n`,
    stderr: `line 2: unexpected character "\\"" in variable name "${SECRET_PART}\\""`,
  },
  {
    name: 'a value whose quote is never closed',
    env: `A=1\nAPP_PASSWORD="plum-orchid-${SECRET_PART}\n`,
    stderr: `line 3: unterminated quoted value "plum-orchid-${SECRET_PART}`,
  },
]

for (const { name, env, stderr } of EDITS)
  test(`lab address shows no part of a secret when .kovo/.env has ${name}`, async t => {
    const lab = bootedLab(t, env, refusedBy(stderr))
    // What a boot and a restore say about the same file: the line to fix, without its text.
    const asBoot = labEnvProblem(lab.repo)
    assert.match(asBoot ?? '', /line 2 of \.kovo\/\.env/)
    assert.ok(!asBoot.includes(SECRET_PART))

    const out = await lab.address('http://api:3001')
    assert.equal(JSON.parse(out).status, 'error', out)
    assert.ok(!out.includes(SECRET_PART), 'the output shows a part of the secret')
  })

test('lab address reads a lab whose .kovo/.env is well formed, and still says why compose refuses its lab file', async t => {
  const env = `A=1\nAPP_PASSWORD="plum-orchid-${SECRET_PART}"\n`
  const model = JSON.stringify({ services: { web: {}, api: {} }, networks: {} })
  const read = bootedLab(t, env, () => ({ code: 0, stdout: model, stderr: '' }))
  const outside = JSON.parse(await read.address('http://elsewhere:3001'))
  assert.equal(outside.status, 'usage')
  assert.match(outside.data.message, /its services: api, web/)

  const why = 'service "web" depends on undefined service "db": invalid compose project'
  const broken = bootedLab(t, env, () => ({ code: 1, stdout: '', stderr: `${why}\n` }))
  const refused = JSON.parse(await broken.address('http://api:3001'))
  assert.equal(refused.status, 'error')
  assert.ok(refused.data.message.includes(why), refused.data.message)
})
