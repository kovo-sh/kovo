/** A worker's npm may be on the PATH of a login shell only, while ssh runs the build without one. */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  constants,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { childEnv } from '../tools/run-viewer/deploy/commands.ts'
import { fetchRelease } from '../tools/run-viewer/deploy/remote-build.ts'
import { closureOf } from './helpers/node-only-closure.ts'

const REPO = resolve(import.meta.dirname, '..')
const DEPLOY = 'tools/run-viewer/deploy'
const MISE = '.local/share/mise/shims'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'vis2-build-path-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setEnv(t: TestContext, values: Readonly<Record<string, string>>): void {
  for (const [name, value] of Object.entries(values)) {
    const before = process.env[name]
    process.env[name] = value
    t.after(() => {
      if (before === undefined) delete process.env[name]
      else process.env[name] = before
    })
  }
}

const pathOf = (): string[] => childEnv().PATH!.split(delimiter)

test("PATH gains Node's folder and the user's tool folders that exist, after what it had", t => {
  const home = tempDir(t)
  const node = dirname(process.execPath)
  setEnv(t, { HOME: home, PATH: '/usr/bin:/bin' })
  const base = [...new Set(['/usr/bin', '/bin', node])]
  assert.deepEqual(pathOf(), base, 'no such folder in this home')

  const [mise, local, volta] = [MISE, '.local/bin', '.volta/bin'].map(dir => join(home, dir))
  mkdirSync(mise!, { recursive: true })
  assert.deepEqual(pathOf(), [...base, mise])
  mkdirSync(local!, { recursive: true })
  mkdirSync(volta!, { recursive: true })
  assert.deepEqual(pathOf(), [...base, mise, local, volta])

  setEnv(t, { PATH: [mise, node, '/usr/bin', mise].join(delimiter) })
  assert.deepEqual(pathOf(), [mise, node, '/usr/bin', local, volta], 'nothing is listed twice')
})

/** A devbox whose `ssh` runs the command as sshd does: in a home of its own, a bare PATH and no login shell. */
function buildOverSsh(t: TestContext) {
  const dir = tempDir(t)
  const [app, bin, repo, worker] = ['app', 'bin', 'repo', 'worker'].map(name => {
    mkdirSync(join(dir, name))
    return join(dir, name)
  }) as [string, string, string, string]

  // A copy, as Node takes the folder of a link's target for its own, and that may hold an npm.
  const workerBin = join(worker, 'system')
  mkdirSync(workerBin)
  copyFileSync(process.execPath, join(workerBin, 'node'), constants.COPYFILE_FICLONE)
  for (const name of ['tar', 'gzip']) {
    const real = execFileSync('/bin/sh', ['-c', `command -v ${name}`], { encoding: 'utf8' }).trim()
    symlinkSync(real, join(workerBin, name))
  }
  const ssh = `#!/bin/sh
for command; do :; done
exec /usr/bin/env -i HOME='${worker}' PATH='${workerBin}' /bin/sh -c "$command"
`
  writeFileSync(join(bin, 'ssh'), ssh, { mode: 0o755 })

  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args], {
      ...{ cwd: repo, encoding: 'utf8' },
    }).trim()
  for (const name of ['package.json', 'package-lock.json']) writeFileSync(join(repo, name), '{}')
  git('init', '--quiet')
  git('add', '.')
  git('-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'one')
  const commit = git('rev-parse', 'HEAD')
  setEnv(t, { PATH: `${bin}${delimiter}${process.env.PATH}` })
  const builders = { workers: ['worker-1'], repoOf: () => REPO, dir: join(worker, 'build') }
  return { worker, build: () => fetchRelease(app, repo, commit, builders) }
}

test("a build over ssh runs the npm among the worker user's shims", t => {
  const { worker, build } = buildOverSsh(t)
  assert.throws(build, /npm did not run: spawnSync npm ENOENT/, 'this worker has no npm at all')

  mkdirSync(join(worker, MISE), { recursive: true })
  const npm = '#!/bin/sh\necho "shim npm got: $*"\nexit 7\n'
  writeFileSync(join(worker, MISE, 'npm'), npm, { mode: 0o755 })
  assert.throws(build, /npm ci .* failed \(exit code 7\):\nshim npm got: ci --ignore-scripts /)
})

test('only the program that runs on the worker imports a package', () => {
  const programs = readdirSync(join(REPO, DEPLOY)).filter(name => /\.m?ts$/.test(name))
  assert.ok(programs.includes('remote-build.ts') && programs.includes('commands.ts'))
  const packages = new Set(programs.flatMap(name => closureOf(`${DEPLOY}/${name}`).packages))
  // It has the worker's checkout around it; the devbox never starts it.
  assert.deepEqual([...packages], [`${DEPLOY}/build-release.ts: typescript-v6`])
})
