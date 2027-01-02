/**
 * QA-9D39-E: (1) merge-batch's `branch_defect` blame never names the synthetic `origin/<base>` carry member
 * (`blameBranchDefect`, wired into merge-batch-group-gate.mts `test()`); (2) Kovo's managed docker client mirrors registry logins
 * from the docker CLI's own config dir (`$DOCKER_CONFIG`, else `~/.docker`), and an empty or malformed `config.json`
 * never throws out of the managed argv build. Hermetic: temp dirs only; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..')
const RUNTIME = join(ROOT, 'packages', 'cli', 'src', 'runtime')
const linux = await import(pathToFileURL(join(RUNTIME, 'linux.mjs')).href)
const macos = await import(pathToFileURL(join(RUNTIME, 'macos.mjs')).href)
const logins = await import(pathToFileURL(join(RUNTIME, 'docker-registry-logins.mjs')).href)

// The helper's carry-skip behaviour is pinned in merge-batch-smart-triage-base-member.test.ts (pure-tooling test);
// here only the wiring: merge-batch-group-gate.mts's blame loop goes through it, never a raw culprit-name match.
test('merge-batch-group-gate.mts routes branch_defect blame through blameBranchDefect', () => {
  const src = readFileSync(join(ROOT, 'scripts', 'lib', 'merge-batch-group-gate.mts'), 'utf8')
  assert.match(src, /blameBranchDefect\(built\.included, built\.generatedReset\.culprits\)/)
  const driver = readFileSync(join(ROOT, 'scripts', 'merge-batch.mjs'), 'utf8')
  for (const text of [src, driver])
    assert.doesNotMatch(text, /if \(culprits\.includes\(b\.name\)\) set\(/)
})

function tempHome(t: test.TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kovo-qa-9d39-e-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

const LOGIN = JSON.stringify({ auths: { 'ghcr.io': { auth: 'dXNlcjp0b2tlbg==' } } })

test('DOCKER_CONFIG overrides ~/.docker on Linux and macOS', t => {
  const home = tempHome(t)
  const custom = join(home, 'custom-docker')
  assert.equal(logins.userDockerConfigDir(home, { DOCKER_CONFIG: custom }), custom)
  assert.equal(logins.userDockerConfigDir(home, { DOCKER_CONFIG: '' }), join(home, '.docker'))
  assert.equal(logins.userDockerConfigDir(home, {}), join(home, '.docker'))
  assert.equal(linux.linuxPaths(home, { DOCKER_CONFIG: custom }).userDockerConfig, custom)
  assert.equal(
    macos.macPaths({ homedir: () => home, env: { DOCKER_CONFIG: custom } }).userDockerConfig,
    custom,
  )
})

test('the managed Linux client mirrors logins from $DOCKER_CONFIG (real process env)', t => {
  const home = tempHome(t)
  const custom = join(home, 'custom-docker')
  mkdirSync(custom, { recursive: true })
  writeFileSync(join(custom, 'config.json'), LOGIN)
  const script = `const l = await import(${JSON.stringify(pathToFileURL(join(RUNTIME, 'linux.mjs')).href)})
l.kovoClientsReady(${JSON.stringify(home)}, 'kovo-vm', 'tcp://127.0.0.1:1')`
  const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: home, DOCKER_CONFIG: custom },
  })
  assert.equal(res.status, 0, res.stderr)
  const mirrored = JSON.parse(
    readFileSync(join(linux.linuxPaths(home, {}).root, 'config.json'), 'utf8'),
  )
  assert.deepEqual(mirrored.auths, { 'ghcr.io': { auth: 'dXNlcjp0b2tlbg==' } })
})

for (const [label, body] of [
  ['empty', ''],
  ['malformed', '{"auths": {"ghcr.io": SECRET-TOKEN'],
] as const) {
  test(`an ${label} user config.json never breaks the managed docker argv`, t => {
    const home = tempHome(t)
    mkdirSync(join(home, '.docker'), { recursive: true })
    writeFileSync(join(home, '.docker', 'config.json'), body)
    const script = `const l = await import(${JSON.stringify(pathToFileURL(join(RUNTIME, 'linux.mjs')).href)})
const c = l.kovoClientsReady(${JSON.stringify(home)}, 'kovo-vm', 'tcp://127.0.0.1:1')
l.kovoClientsReady(${JSON.stringify(home)}, 'kovo-vm', 'tcp://127.0.0.1:1')
console.log(JSON.stringify(c.dockerArgv(['ps'])))`
    const res = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH, HOME: home },
    })
    assert.equal(res.status, 0, res.stderr)
    const root = linux.linuxPaths(home, {}).root
    assert.deepEqual(JSON.parse(res.stdout), [
      'env',
      `DOCKER_CONFIG=${root}`,
      join(root, 'bin', 'docker'),
      'ps',
    ])
    assert.doesNotMatch(res.stderr, /SECRET-TOKEN/)
    if (label === 'malformed') {
      // One warning naming the path, even though the argv was built twice.
      assert.equal(res.stderr.match(/registry logins not mirrored/g)?.length, 1, res.stderr)
    } else assert.equal(res.stderr, '')
  })
}
