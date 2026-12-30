/**
 * The owner sweep of the Docker lane (`scripts/lib/docker-owner-sweep.mts`) on a real engine: a process that is killed leaves
 * its container, network and volume behind, and the sweep removes them, but not those of a process that lives.
 *
 * The engine may hold what other gone processes left, which is not this test's to remove: the `docker` the script finds
 * lists only what carries the label of this run.
 *
 * Runs with `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images alpine:3.24.0
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { spawnDisposable } from './helpers/disposable.ts'
import { removeEngineLeftovers } from './helpers/engine-leftovers.ts'

const SCRIPT = resolve(import.meta.dirname, '../scripts/lib/docker-owner-sweep.mts')
const HELPER = resolve(import.meta.dirname, 'helpers/owner-labels.ts')
const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

/** A suite: it creates one thing of each kind under `argv[1]`, says so, and goes on. */
const SUITE = `
import { execFileSync } from 'node:child_process'
import { strangerOwned, kovoOwned } from ${JSON.stringify(HELPER)}
const [name, label] = process.argv.slice(1)
const docker = (...args) => execFileSync('docker', args, { stdio: ['ignore', 'ignore', 'inherit'] })
docker('network', 'create', '--internal', ...kovoOwned, '--label', label, name)
docker('volume', 'create', ...strangerOwned, '--label', label, name)
docker('run', '--detach', ...strangerOwned, '--label', label, '--name', name, '--pull=never', '--network', name,
  '--volume', name + ':/data', '--user', '65534:65534', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
  'alpine:3.24.0', 'sleep', '600')
console.log('up')
setInterval(() => {}, 1000)
`

test(
  'what a killed process created is removed, and what a living one created stays',
  { skip },
  async t => {
    const label = `kovo-test.sweep=${randomBytes(6).toString('hex')}`
    const bin = mkdtempSync(join(tmpdir(), 'owner-sweep-'))
    t.after(() => {
      rmSync(bin, { recursive: true, force: true })
      removeEngineLeftovers('docker', { labels: [label], images: [] })
    })
    const real = execFileSync('sh', ['-c', 'command -v docker'], { encoding: 'utf8' }).trim()
    const scoped = `#!/bin/sh\n[ "$2" != ls ] || set -- "$@" --filter 'label=${label}'\nexec '${real}' "$@"\n`
    writeFileSync(join(bin, 'docker'), scoped, { mode: 0o755 })
    const env = { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}` }
    const sweep = () => promisify(execFile)(process.execPath, [SCRIPT, 'docker'], { env })

    const suite = async (part: string) => {
      const name = `owner-sweep-${part}-${label.slice(-12)}`
      const argv = ['--input-type=module', '-e', SUITE, name, label]
      const { child } = spawnDisposable(t, process.execPath, argv, {
        stdio: ['ignore', 'pipe', 'inherit'],
      })
      assert.ok(child.stdout !== null)
      const closed = once(child, 'close')
      const [said] = (await Promise.race([once(child.stdout, 'data'), closed])) as unknown[]
      assert.equal(String(said), 'up\n')
      return { name, kill: () => (child.kill('SIGKILL'), closed) }
    }
    const left = async (): Promise<string[]> => {
      const listed = await Promise.all(
        (['container', 'network', 'volume'] as const).map(async kind => {
          const all = kind === 'container' ? ['--all'] : []
          const format = kind === 'container' ? '{{.Names}}' : '{{.Name}}'
          const args = [kind, 'ls', ...all, '--filter', `label=${label}`, '--format', format]
          const { stdout } = await promisify(execFile)(real, args)
          return stdout
            .split('\n')
            .filter(Boolean)
            .map(name => `${kind} ${name}`)
        }),
      )
      return listed.flat().sort()
    }
    const of = (...names: string[]): string[] =>
      names
        .flatMap(name => ['container', 'network', 'volume'].map(kind => `${kind} ${name}`))
        .sort()

    const [killed, living] = await Promise.all([suite('killed'), suite('living')])
    await sweep()
    assert.deepEqual(await left(), of(killed.name, living.name), 'both processes live')
    await killed.kill()
    assert.deepEqual(await left(), of(killed.name, living.name), 'nobody cleaned up')
    // Two suites start at once.
    await Promise.all([sweep(), sweep()])
    assert.deepEqual(await left(), of(living.name))
    await living.kill()
    await sweep()
    assert.deepEqual(await left(), [])
  },
)
