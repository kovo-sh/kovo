/**
 * P33 (`<5s`, `$0`): a fork's volume clone races the warm SQLite pool, and a cancelled checkout is not a lab failure.
 *  1. The real pool mints / drops real SQLite files in a data dir while the real clone path copies it through the real
 *     engine runner; only the container CLI is a PATH shim, which runs the real `cp`. The shim splits `cp`'s own walk
 *     in two (list the source, then copy what was listed), so a drop lands in the race window on every run.
 *  2. A thrown checkout records `aborted` when its signal fired or it threw an `AbortError`, else `checkout failed`.
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'

import { recordingForkUniverse } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { runEngineArgv } from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  copyIntoLabVolumeClone,
  LabVolumeCloneError,
} from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const RUN = 'run-p33'
const LIVE_VOLUME = 'app-a-data'
const FORK_VOLUME = 'app-a-fork-data'
const signal = AbortSignal.timeout(30_000)

/**
 * The container CLI edge: the clone helper's `run` lists the source, waits for the
 * test's `go` file, then runs the real `cp -a` over that listing; its stderr names container paths and its status passes through.
 */
const SHIM = `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path'), { spawnSync } = require('node:child_process')
const dir = path.dirname(process.argv[1]), a = process.argv.slice(2)
const vol = v => path.join(dir, 'volumes', v)
const mounts = a.flatMap((v, i) => a[i - 1] === '--mount' ? [Object.fromEntries(v.split(',').map(kv => kv.split('=')))] : [])
const [src, dst] = mounts
const listed = fs.readdirSync(vol(src.source))
fs.writeFileSync(path.join(dir, 'listed.tmp'), JSON.stringify(listed))
fs.renameSync(path.join(dir, 'listed.tmp'), path.join(dir, 'listed'))
const wait = new Int32Array(new SharedArrayBuffer(4))
while (!fs.existsSync(path.join(dir, 'go'))) Atomics.wait(wait, 0, 0, 5)
const out = spawnSync('cp', ['-a', '--', ...listed.map(f => vol(src.source) + '/./' + f), vol(dst.source) + '/'],
  { encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' } })
const err = (out.stderr.replaceAll(vol(src.source), src.target).replaceAll(vol(dst.source), dst.target))
const noise = path.join(dir, 'noise')
if (fs.existsSync(noise)) fs.writeSync(2, fs.readFileSync(noise))
fs.writeSync(2, err)
const forced = path.join(dir, 'exit')
process.exit(fs.existsSync(forced) ? Number(fs.readFileSync(forced, 'utf8')) : out.status)
`

/** The container exec edge of the pool: `sqlite3` / `rm` run for real against the volume's host dir. */
const hostExec: DbPlantExecutor = {
  async run(argv) {
    const [, , client, ...rest] = argv
    if (client === 'rm') {
      for (const file of rest.slice(2)) rmSync(file, { force: true })
      return ''
    }
    const [file, sql] = rest.slice(-2) as [string, string]
    const db = new DatabaseSync(file, { readOnly: true })
    try {
      db.exec(sql)
      return ''
    } finally {
      db.close()
    }
  },
  readSession: HERMETIC_READS,
}

interface Bench {
  readonly dir: string
  readonly live: string
  readonly fork: string
  /** Clone the live volume, running `between` after `cp` listed it and before it copies. */
  clone(between: (listed: readonly string[]) => Promise<void> | void): Promise<void>
}

function bench(t: TestContext): Bench {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p33-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const live = join(dir, 'volumes', LIVE_VOLUME)
  const fork = join(dir, 'volumes', FORK_VOLUME)
  mkdirSync(join(live, 'uploads'), { recursive: true })
  mkdirSync(fork, { recursive: true })
  writeFileSync(join(live, 'uploads', 'note.txt'), 'app upload')
  writeFileSync(join(live, 'app.key'), 'app key')
  const db = new DatabaseSync(join(live, 'app.sqlite'))
  db.exec("CREATE TABLE note (owner TEXT); INSERT INTO note VALUES ('tenant-a'), ('tenant-b')")
  db.close()
  writeFileSync(join(dir, 'docker'), SHIM)
  chmodSync(join(dir, 'docker'), 0o755)
  const env = {
    ...process.env,
    PATH: `${dir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
  }
  const docker: DockerRunner = (argv, s) => runEngineArgv(argv, s, 'lab', env)
  return {
    dir,
    live,
    fork,
    async clone(between) {
      const cloning = copyIntoLabVolumeClone(
        docker,
        {
          into: {
            kind: 'volume',
            volumeName: FORK_VOLUME,
            volumeNonce: 'n1',
            dataDir: '/app/data',
            baselineVolume: null,
            user: '1000:1000',
          },
          fromVolume: LIVE_VOLUME,
          imageName: 'app-a:latest',
          labels: [],
          context: 'p33 clone',
          content: { kind: 'whole' },
        },
        signal,
      )
      const settled = cloning.then(
        () => true,
        () => true,
      )
      const listing = join(dir, 'listed')
      const tick = () => new Promise<false>(resolve => setTimeout(resolve, 5, false))
      while (!existsSync(listing)) if (await Promise.race([settled, tick()])) return cloning
      try {
        await between(JSON.parse(readFileSync(listing, 'utf8')) as string[])
      } finally {
        writeFileSync(join(dir, 'go'), '')
      }
      return cloning
    },
  }
}

const ownersOf = (file: string): unknown[] => {
  const db = new DatabaseSync(file, { readOnly: true })
  try {
    return db
      .prepare('SELECT owner FROM note ORDER BY owner')
      .all()
      .map(r => r.owner)
  } finally {
    db.close()
  }
}

const vanishedName = `kovo-fork-${'0f'.repeat(8)}.sqlite`

describe('volume clone vs. the warm SQLite pool', () => {
  it('a sibling fork dropped mid-clone leaves a whole clone with this fork in it', async t => {
    const b = bench(t)
    const file = join(b.live, 'app.sqlite')
    const port = createLabUniversePort({ standby: 2 })
    await port.start(RUN, [{ engine: 'sqlite', container: 'app-a', file }], hostExec, signal)
    t.after(() => port.disposeAll())
    const [own, sibling] = [port.checkout(RUN), port.checkout(RUN)]
    assert.ok(own.kind === 'forked' && sibling.kind === 'forked')
    const gone = `${sibling.handle.forkId}.sqlite`

    await b.clone(async listed => {
      assert.ok(listed.includes(gone), 'the clone listed the sibling before its drop')
      await sibling.handle.dispose()
      assert.ok(!existsSync(join(b.live, gone)))
    })

    const cloned = readdirSync(b.fork)
    assert.ok(!cloned.includes(gone))
    assert.deepEqual(ownersOf(join(b.fork, `${own.handle.forkId}.sqlite`)), [
      'tenant-a',
      'tenant-b',
    ])
    assert.equal(readFileSync(join(b.fork, 'uploads', 'note.txt'), 'utf8'), 'app upload')
    assert.equal(readFileSync(join(b.fork, 'app.key'), 'utf8'), 'app key')
    assert.deepEqual(ownersOf(join(b.fork, 'app.sqlite')), ['tenant-a', 'tenant-b'])
  })

  it('a vanished app file still fails the clone, alone or beside a vanished pool file', async t => {
    for (const names of [['app.key'], ['app.key', vanishedName], ['kovo-fork-notes.sqlite']]) {
      const b = bench(t)
      for (const name of names) writeFileSync(join(b.live, name), 'x')
      await assert.rejects(
        b.clone(() => {
          for (const name of names) rmSync(join(b.live, name))
        }),
        (err: unknown) => err instanceof LabVolumeCloneError && err.message.includes(names[0]!),
      )
    }
  })

  it('a cp killed after it named only vanished pool files is a partial copy, never a clone', async t => {
    const b = bench(t)
    writeFileSync(join(b.live, vanishedName), 'x')
    writeFileSync(join(b.dir, 'exit'), '137')
    await assert.rejects(
      b.clone(() => rmSync(join(b.live, vanishedName))),
      LabVolumeCloneError,
    )
  })

  it('any other stderr line beside a vanished pool file fails the clone', async t => {
    const b = bench(t)
    writeFileSync(join(b.live, vanishedName), 'x')
    writeFileSync(join(b.dir, 'noise'), 'engine: write error\n')
    await assert.rejects(
      b.clone(() => rmSync(join(b.live, vanishedName))),
      LabVolumeCloneError,
    )
  })
})

describe('an aborted checkout is recorded as aborted', () => {
  const PERSONAS = attestedPersonas([testProvePersona('alice', 'tenant-a')])

  /** One explore round whose first hop auto-forks through the recorded universe; `cancel` is the run's own signal. */
  async function explore(
    t: TestContext,
    fork: Extract<ProveForkUniversePort, { kind: 'bound' }>['port']['fork'],
    cancel: AbortSignal | null = null,
  ) {
    t.mock.method(console, 'warn', () => {})
    const persisted: string[] = []
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      forkUniverse: recordingForkUniverse(
        { kind: 'bound', port: { forkability: forkableAtS0, fork } },
        reason => void persisted.push(reason),
      ),
      runId: RUN,
      targetOrigin: 'http://127.0.0.1:4100',
      personas: PERSONAS,
      onCounter: name => void counters.push(name),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    await host.runExploreScript({ script: `await kovo.http('alice', '/a')` }, cancel)
    const prefix = 'coding_prove.fork.explore_unavailable.'
    const tokens = counters.filter(c => c.startsWith(prefix)).map(c => c.slice(prefix.length))
    return { persisted, tokens }
  }

  it('a fired checkout signal records aborted whatever the lab threw', async t => {
    const run = new AbortController()
    const recorded = await explore(
      t,
      async checkoutSignal => {
        run.abort(new Error('run stopped'))
        assert.ok(checkoutSignal.aborted, 'the run cancel reaches the checkout')
        throw new Error('container start interrupted')
      },
      run.signal,
    )
    assert.deepEqual(recorded, {
      persisted: ['aborted: container start interrupted'],
      tokens: ['aborted'],
    })
  })

  it('an AbortError records aborted; a real launch failure stays checkout_failed', async t => {
    const aborted = await explore(t, async () => {
      throw new DOMException('fork boot cancelled', 'AbortError')
    })
    assert.deepEqual(aborted, {
      persisted: ['aborted: fork boot cancelled'],
      tokens: ['aborted'],
    })
    const failed = await explore(t, async () => {
      throw new Error('port 41001 already allocated')
    })
    // A real failure is re-issued once, and each attempt persists its cause; an aborted one is not.
    const cause = 'checkout failed: port 41001 already allocated'
    assert.deepEqual(failed, {
      persisted: [cause, cause],
      tokens: ['checkout_failed'],
    })
  })
})
