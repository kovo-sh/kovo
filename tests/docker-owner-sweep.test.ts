/**
 * The Docker lane's owner sweep (`scripts/lib/docker-owner-sweep.mts`) over a stand-in engine: what it removes and what it
 * spares, and the script itself over a `docker` on `PATH`. A real engine: `docker-owner-sweep-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  KOVO_OWNER,
  type OwnerHost,
  ownerLabels,
  SCAN_WORKER_OWNER,
  STRANGER_OWNER,
  sweepGoneOwners,
} from '../scripts/lib/docker-owner-sweep.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const HERE = 'pid:[4026531836]'
/** The processes of the host: pid -> start time. */
const RUNNING = new Map([
  [100, '5000'],
  [200, '6000'],
])
const HOST: OwnerHost = {
  currentPidNs: HERE,
  isPidAlive: pid => RUNNING.has(pid),
  readPidStartTime: pid => RUNNING.get(pid) ?? null,
}

type Labels = Readonly<Record<string, string>>
const owned = (pid: number, startTime: string | null, pidNs = HERE, keys = KOVO_OWNER): Labels => ({
  [keys.pid]: String(pid),
  [keys.pidNs]: pidNs,
  ...(startTime === null ? {} : { [keys.startTime]: startTime }),
})

/** An engine that holds `things` (`<kind> <id>` -> labels). A network in `used` cannot be removed while its user is there. */
function engineOf(things: Readonly<Record<string, Labels>>, used: Labels = {}) {
  const held = new Map(Object.entries(things))
  const stopped = new Set<string>()
  /** Containers that `rm --force` gives the stop grace: they still ran. */
  const waitedOutGrace: string[] = []
  const docker = async (args: string[]): Promise<string> => {
    await new Promise(setImmediate) // two sweeps take turns
    const [kind, verb] = args
    if (verb === 'ls') {
      const key = args.at(-1)?.replace(/^label=/, '') ?? ''
      return [...held]
        .filter(([name, labels]) => name.startsWith(`${kind} `) && key in labels)
        .map(([name]) => `${name.split(' ')[1]}\n`)
        .join('')
    }
    const name = `${kind} ${args.at(-1)}`
    const labels = held.get(name)
    if (labels === undefined) throw new Error(`Error: No such ${kind}: ${args.at(-1)}`)
    if (verb === 'inspect')
      return `${(args[3] ?? '').replace(/\{\{index \S+ "([^"]+)"\}\}/g, (_, key) => labels[key] ?? '')}\n`
    if (verb === 'stop') {
      if (args[2] === '--time' && args[3] === '0') stopped.add(name)
      return ''
    }
    assert.equal(verb, 'rm')
    if (kind === 'container' && !stopped.has(name)) waitedOutGrace.push(name)
    const user = used[name]
    if (user !== undefined && held.has(user)) throw new Error('network has active endpoints')
    held.delete(name)
    return ''
  }
  return { docker, left: () => [...held.keys()].sort(), stopped, waitedOutGrace }
}

test('only what a gone process of this host owns is removed, of every kind', async () => {
  const gone = {
    'container gone': owned(300, '7000'),
    'network gone': owned(300, '7000'),
    'volume gone': owned(300, '7000', HERE, STRANGER_OWNER),
    'container reused-pid': owned(100, '4000'),
    'container gone-scan-worker': owned(300, '7000', HERE, SCAN_WORKER_OWNER),
  }
  const spared = {
    'container alive': owned(100, '5000'),
    'network alive': owned(200, '6000', HERE, STRANGER_OWNER),
    'container no-start-time': owned(100, null),
    'container other-namespace': owned(300, '7000', 'pid:[4026532999]'),
    'container scan-worker-alive': owned(100, '5000', HERE, SCAN_WORKER_OWNER),
    'container scan-worker-other-namespace': owned(
      300,
      '7000',
      'pid:[4026532999]',
      SCAN_WORKER_OWNER,
    ),
    'network no-namespace': owned(300, '7000', ''),
    'container no-labels': {},
    'network of-a-lab-run': { 'dev.kovo.lab': '1', 'dev.kovo.run': 'run-1' },
    // It may hold the data of somebody's lab.
    'volume of-a-lab': owned(300, '7000'),
    'container broken-pid': owned(Number.NaN, '7000'),
    // A fork takes over the labels of the app it was made from.
    'container fork-of-a-gone-app': {
      ...owned(300, '7000', HERE, STRANGER_OWNER),
      ...owned(100, '5000'),
    },
  }
  const engine = engineOf({ ...gone, ...spared })
  const { removed, kept } = await sweepGoneOwners(engine.docker, HOST)
  assert.deepEqual([...removed].sort(), Object.keys(gone).sort())
  assert.deepEqual(kept, [])
  assert.deepEqual(engine.left(), Object.keys(spared).sort())
})

test('a container of a gone process is stopped without a grace before it is removed, and no other one is stopped', async () => {
  const engine = engineOf({
    'container gone-1': owned(300, '7000'),
    'container gone-2': owned(301, '7000', HERE, STRANGER_OWNER),
    'container alive': owned(100, '5000'),
    'network gone': owned(300, '7000'),
  })
  await sweepGoneOwners(engine.docker, HOST)
  assert.deepEqual(engine.left(), ['container alive'])
  assert.deepEqual(engine.waitedOutGrace, [])
  assert.deepEqual([...engine.stopped].sort(), ['container gone-1', 'container gone-2'])
})

test('a stop that fails does not keep the container', async () => {
  const engine = engineOf({ 'container gone': owned(300, '7000') })
  const docker = async (args: string[]): Promise<string> => {
    if (args[1] === 'stop') throw new Error('container is not running')
    return engine.docker(args)
  }
  assert.deepEqual(await sweepGoneOwners(docker, HOST), { removed: ['container gone'], kept: [] })
})

test('a sweep for some processes leaves what any other one left', async () => {
  const things = {
    'container of-300': owned(300, '7000'),
    'network of-300': owned(300, '7000', HERE, STRANGER_OWNER),
    'container of-301': owned(301, '7000'),
    'network of-301': owned(301, '7000', HERE, STRANGER_OWNER),
    'container alive': owned(100, '5000'),
  }
  const engine = engineOf(things)
  const { removed } = await sweepGoneOwners(engine.docker, HOST, new Set([300, 100]))
  assert.deepEqual([...removed].sort(), ['container of-300', 'network of-300'])
  assert.deepEqual(engine.left(), ['container alive', 'container of-301', 'network of-301'])
})

test('a host that cannot tell its pid namespace removes nothing', async () => {
  const engine = engineOf({ 'container gone': owned(300, '7000') })
  await sweepGoneOwners(engine.docker, { ...HOST, currentPidNs: null })
  assert.deepEqual(engine.left(), ['container gone'])
})

test('a network of a gone process that a living one still uses stays, and its user is not cut off', async () => {
  const engine = engineOf(
    { 'network gone': owned(300, '7000'), 'container user': owned(100, '5000') },
    { 'network gone': 'container user' },
  )
  assert.deepEqual(await sweepGoneOwners(engine.docker, HOST), {
    ...{ removed: [], kept: ['network gone'] },
  })
  assert.deepEqual(engine.left(), ['container user', 'network gone'])
})

test('two suites that sweep at once: neither fails, nor touches what the other one runs', async () => {
  const things = Object.fromEntries(
    ['container', 'network', 'volume'].flatMap(kind => [
      [`${kind} of-suite-1`, owned(100, '5000')],
      [`${kind} of-suite-2`, owned(200, '6000')],
      ...[1, 2, 3].map(
        n => [`${kind} gone-${n}`, owned(300, '7000', HERE, STRANGER_OWNER)] as const,
      ),
    ]),
  )
  const engine = engineOf(things)
  const sweeps = await Promise.all([1, 2].map(() => sweepGoneOwners(engine.docker, HOST)))
  assert.deepEqual(
    sweeps.flatMap(({ removed }) => removed).sort(),
    Object.keys(things)
      .filter(name => name.includes('gone'))
      .sort(),
    'each thing is removed once',
  )
  assert.deepEqual(
    engine.left(),
    Object.keys(things)
      .filter(name => name.includes('of-suite'))
      .sort(),
  )
})

const SCRIPT = resolve(import.meta.dirname, '../scripts/lib/docker-owner-sweep.mts')

/** Runs the script over a `docker` that holds one container with `labels`, and answers `rc` to a listing. */
async function script(t: TestContext, labels: Labels, rc = 0, args = ['docker']) {
  const dir = mkdtempSync(join(tmpdir(), 'owner-sweep-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const facts = [KOVO_OWNER, STRANGER_OWNER, SCAN_WORKER_OWNER].flatMap(keys => [
    ...[labels[keys.pid] ?? '', labels[keys.pidNs] ?? '', labels[keys.startTime] ?? ''],
  ])
  writeFileSync(
    join(dir, 'docker'),
    `#!/bin/sh
echo "$*" >> '${dir}/calls'
case "$1 $2" in
  'container ls') [ ${rc} = 0 ] || { echo 'Cannot connect to the Docker daemon' >&2; exit ${rc}; }; echo c1 ;;
  'container inspect') printf '%s\\n' '${facts.join('\t')}' ;;
esac
`,
  )
  chmodSync(join(dir, 'docker'), 0o755)
  const env = {
    ...process.env,
    PATH: [dir, dirname(process.execPath), '/usr/bin', '/bin'].join(delimiter),
  }
  const out = await spawnAsync(t, process.execPath, [SCRIPT, ...args], {
    ...{ cwd: process.cwd(), env, signal: t.signal },
  })
  const calls = out.status === 2 ? '' : readFileSync(join(dir, 'calls'), 'utf8')
  return { code: out.status, stderr: out.stderr, removed: calls.includes('container rm') }
}

test('the script removes what a process that ended owns, and spares its living caller', async t => {
  const mine = ownerLabels(STRANGER_OWNER)
  assert.deepEqual(await script(t, mine), { code: 0, stderr: '', removed: false })
  // This very pid, at another time: an earlier process that had it.
  const earlier = await script(t, { ...mine, [STRANGER_OWNER.startTime]: '1' })
  assert.deepEqual([earlier.code, earlier.removed], [0, true])
  assert.match(earlier.stderr, /^docker-owner-sweep: docker: removed container c1$/m)
  const gone = { ...mine, [STRANGER_OWNER.startTime]: '1' }
  for (const [pids, removed] of [
    [`1 ${process.pid}`, true],
    ['1', false],
    ['', false],
  ] as const)
    assert.equal((await script(t, gone, 0, ['--pids', pids, 'docker'])).removed, removed, pids)
})

test('the script fails, and says why, on an engine it cannot ask; and refuses any other engine', async t => {
  const down = await script(t, {}, 1)
  assert.deepEqual([down.code, down.removed], [1, false])
  assert.match(down.stderr, /docker-owner-sweep: docker: .*Cannot connect to the Docker daemon/s)
  assert.equal((await script(t, {}, 0, [])).code, 2)
  assert.equal((await script(t, {}, 0, ['--pids', 'x', 'docker'])).code, 2)
})
