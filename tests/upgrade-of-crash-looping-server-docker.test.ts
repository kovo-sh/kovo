/**
 * What a real Docker says about a server that ends again and again, and what Kovo makes of it: one that crashes at each start is
 * no server at work, and one that ended in the change of its database tries again. `upgrade-of-crash-looping-server.test.mjs` has
 * the cases with a stand-in for Docker.
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images alpine:3.24.0
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { kovoOwned } from './helpers/owner-labels.ts'

const { databaseWork } = await import('../packages/cli/src/server-refusal.mjs' as string)
const { checks, computer, labelsOf } = await import('./helpers/silent-kovo.mjs' as string)

const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

function docker(args: readonly string[]): { code: number; stdout: string; stderr: string } {
  const { status, stdout, stderr, error } = spawnSync('docker', args, { encoding: 'utf8' })
  return { code: status ?? 1, stdout: stdout ?? '', stderr: stderr || String(error ?? '') }
}

/** What a command of Docker prints; it has to succeed. */
function printed(...args: string[]): string {
  const { code, stdout, stderr } = docker(args)
  assert.equal(code, 0, `docker ${args[0]}: ${stderr}`)
  return stdout.trim()
}

function tempHome(t: TestContext): string {
  const home = mkdtempSync(join(tmpdir(), 'kovo-crash-loop-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  return home
}

/** The container of a Kovo server that runs this script, as Compose names and labels it. */
function server(t: TestContext, home: string, script: string) {
  const project = `kovo-test-${randomUUID().slice(0, 8)}`
  const name = `${project}-kovo-1`
  const labels = Object.entries(labelsOf(home, project)).flatMap(pair => [
    '--label',
    pair.join('='),
  ])
  t.after(() => docker(['rm', '-f', name]))
  const id = printed(
    ...['run', '-d', '--pull', 'never', '--restart', 'unless-stopped', '--name', name],
    ...['--network', 'none', '--cap-drop', 'ALL', '--user', '65534:65534'],
    ...['--security-opt', 'no-new-privileges', ...kovoOwned, ...labels],
    ...['--entrypoint', 'sh', 'alpine:3.24.0', '-c', script],
  )
  return { id, name, project }
}

test(
  'a server that crashes at each start is no server at work, and one that is slow to listen is',
  { skip },
  async t => {
    const home = tempHome(t)
    const crashes = server(t, home, 'exit 1')
    const slow = server(t, home, 'sleep 600')

    /**
     * What a look says that the container was waiting during all of: one with a start in it says nothing, as the server runs for a
     * moment then, and is made again. Docker counts a start once it has ended, and doubles the wait before each, from 0.1 s.
     */
    const whileItWaits = async <T>(look: () => Promise<T>): Promise<PromiseSettledResult<T>> => {
      const state = () =>
        printed('inspect', '--format', '{{.RestartCount}} {{.State.Restarting}}', crashes.id)
      for (;;) {
        const before = state()
        const [count, restarting] = before.split(' ')
        // After six starts the next one is seconds away.
        if (Number(count) >= 6 && restarting === 'true') {
          const [said] = await Promise.allSettled([look()])
          if (state() === before) return said
        }
        await delay(100, undefined, { signal: t.signal })
      }
    }

    const listed = await whileItWaits(async () =>
      printed('ps', '-q', '--no-trunc').split('\n').includes(crashes.id),
    )
    const among = 'control: Docker lists it among those that run'
    assert.deepEqual(listed, { status: 'fulfilled', value: true }, among)
    for (const command of checks(home, crashes.project, docker)) {
      const value = { checked: true, active: [], kept: [] }
      assert.deepEqual(await whileItWaits(command), { status: 'fulfilled', value })
    }
    for (const command of checks(home, slow.project, docker))
      await assert.rejects(command(), /^CliError: Could not check for active scans \(/)
  },
)

test(
  'a server that ends in the change of the database tries again, until a command starts it anew',
  { skip },
  async t => {
    const home = tempHome(t)
    const word = '{"code":"DATABASE_CHANGE","stage":"change","step":1,"of":2}'
    // It is at work until the file comes; a start that finds the file there stays at work.
    const { name, project } = server(
      t,
      home,
      `[ ! -e /tmp/end ] || ended=1; trap 'exit 1' TERM; echo '${word}' >&2
      until [ -z "$ended" ] && [ -e /tmp/end ]; do sleep 0.1; done; exit 1`,
    )
    const { ctx, config } = computer(home, project, docker)
    const becomes = async (kind: string): Promise<void> => {
      while ((await databaseWork(ctx, config)).kind !== kind)
        await delay(50, undefined, { signal: t.signal })
    }
    await becomes('at_work')
    // Not by a `docker exec`: the end of the server kills that too, often before it could say that it worked (exit 137).
    writeFileSync(join(home, 'end'), '')
    printed('cp', join(home, 'end'), `${name}:/tmp/end`)
    await becomes('tries_again')
    printed('stop', name)
    assert.equal((await databaseWork(ctx, config)).kind, 'stopped')
    printed('start', name)
    await becomes('at_work')
  },
)
