/**
 * Two runs attached to one volume-backed SQLite stack freeze `S_0` at the same time (`<5s`, `$0`). Each freeze writes its
 * snapshot beside the live file and removes it again, so one run's snapshot can vanish while the other run's clone
 * helper walks the shared live volume. The real freezes and the real helper script run here; only the engine CLI is
 * replaced, and a `cp` on `PATH` splits the walk in two (list, then copy) so the removal lands in between every time.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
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
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { promisify } from 'node:util'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/container-engine-runner.ts'
import { mintSqliteS0, SqliteS0Store } from '../src/server/runtime/lab/lab-fork-sqlite-s0.ts'
import { LabVolumeCloneError } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const execFileAsync = promisify(execFile)
const PRIMARY = 'app-a-web-1'
const IMAGE = 'app-a:latest'
const LIVE_VOLUME = 'app-a-data'
const SOURCE = '/kovo-baseline'

/** `cp` as BusyBox lists it (no `--reflink`); its walk of the whole source waits for `go` between listing and copying. */
const pausedCp = (dir: string): string =>
  [
    '#!/bin/sh',
    'PATH=${PATH#*:}',
    '[ "$1" = --help ] && exec echo "usage: cp -a"',
    'case "$2" in */.) ;; *) exec cp "$@" ;; esac',
    'to=$3',
    'set -- "$2"/*',
    `: > '${dir}/listed'`,
    `until [ -e '${dir}/go' ]; do sleep 0.01; done`,
    'exec cp -a -- "$@" "$to"',
  ].join('\n')

function sharedStack(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'ks0-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [live, bin] = [join(dir, 'live'), join(dir, 'bin')]
  for (const path of [live, bin]) mkdirSync(path)
  writeFileSync(join(live, 'upload.txt'), 'upload')
  const liveFile = join(live, 'app.db')
  const db = new DatabaseSync(liveFile)
  db.exec("CREATE TABLE note (owner TEXT); INSERT INTO note VALUES ('tenant-a'), ('tenant-b')")
  db.close()
  writeFileSync(join(bin, 'cp'), pausedCp(dir))
  chmodSync(join(bin, 'cp'), 0o755)
  const signal = AbortSignal.timeout(10_000)

  /** One attached run: its own store and supervisor; `helper` wraps its clone helper's run. */
  const run = (
    runId: string,
    path: string,
    helper: (go: () => Promise<string>) => Promise<string>,
  ) => {
    const volume = join(dir, runId)
    mkdirSync(volume)
    const env = { ...process.env, PATH: path, LC_ALL: 'C' }
    // The clone is mounted over the live file's own dir, the live volume at SOURCE.
    const onHost = (arg: string): string =>
      arg.startsWith(SOURCE)
        ? arg.replace(SOURCE, live)
        : arg.startsWith(live)
          ? arg.replace(live, volume)
          : arg
    const docker: DockerRunner = async argv => {
      if (argv[0] !== 'run') return ''
      // The digest helper reads the filled volume itself, with no clone helper to wrap.
      if ((argv[argv.indexOf('--name') + 1] ?? '').startsWith('kovo-lab-s0read-')) {
        const read = argv.slice(argv.indexOf(IMAGE) + 1)
        const own = read.map(arg => (arg === '/kovo-s0' ? volume : arg))
        return (await execFileAsync(process.execPath, own, { signal })).stdout
      }
      const args = argv.slice(argv.indexOf(IMAGE) + 1).map(onHost)
      return helper(async () => {
        try {
          return (await execFileAsync('sh', args, { env, signal })).stdout
        } catch (err) {
          const { code, stderr } = err as { code: number; stderr: string }
          const text = stderr.replaceAll(live, SOURCE)
          throw new EngineArgvExitError(text, code, text.trim())
        }
      })
    }
    const exec = {
      async run(argv: readonly string[]) {
        if (argv[2] !== 'rm') {
          return runFakeSqlite3Cli(argv, live, (opened, sql) => {
            opened.exec(sql)
            return ''
          })
        }
        for (const file of argv.slice(argv.indexOf('--') + 1)) rmSync(file, { force: true })
        return ''
      },
      readSession: HERMETIC_READS,
    }
    const stateDir = join(dir, `${runId}-state`)
    const io = {
      docker,
      exec,
      supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    }
    const s0 = mintSqliteS0({ engine: 'sqlite', container: PRIMARY, file: liveFile })
    const freeze = () =>
      new SqliteS0Store(io).freeze(io, {
        ...{ runId, s0, primaryId: PRIMARY, imageName: IMAGE, signal },
        helperImage: IMAGE,
        staging: {
          kind: 'in_place',
          rewrite: {
            ...{ kind: 'exact_volume_clone', env: {}, extraEnv: {}, liveFile },
            volume: {
              ...{ kind: 'volume', volumeName: LIVE_VOLUME, volumeNonce: 'n1', dataDir: live },
              ...{ baselineVolume: null, user: '1000:1000' },
            },
          },
        },
      })
    return { volume, s0Name: s0.file.slice(live.length + 1), freeze }
  }

  /** Freezes both runs; `other`'s whole freeze ends (then `between` runs) after `raced`'s walk listed the live volume. */
  const race = async (between: () => void) => {
    const path = process.env.PATH ?? ''
    const snapshotted = Promise.withResolvers<void>()
    const raced = run('run-a', `${bin}:${path}`, async go => {
      await snapshotted.promise
      return go()
    })
    const other = run('run-b', path, async go => {
      snapshotted.resolve()
      while (!existsSync(join(dir, 'listed'))) await sleep(5, undefined, { signal })
      assert.ok(readdirSync(live).includes(other.s0Name), 'the walk listed the other snapshot')
      return go()
    })
    const freezes = [
      raced.freeze(),
      other.freeze().finally(() => {
        between()
        writeFileSync(join(dir, 'go'), '')
      }),
    ] as const
    const [racedFreeze, otherFreeze] = await Promise.allSettled(freezes)
    assert.equal(otherFreeze.status, 'fulfilled')
    return { raced, other, racedFreeze }
  }
  return { live, race }
}

test("a run's S_0 freeze outlives another run's snapshot leaving the shared live volume", async t => {
  const { live, race } = sharedStack(t)
  const { raced, other, racedFreeze } = await race(() => {})
  if (racedFreeze.status === 'rejected') throw racedFreeze.reason
  assert.equal(racedFreeze.value.copy.kind, 'volume')
  assert.ok(!readdirSync(raced.volume).includes(other.s0Name))
  assert.deepEqual(readdirSync(raced.volume).sort(), ['app.db', raced.s0Name, 'upload.txt'])
  assert.equal(readFileSync(join(raced.volume, 'upload.txt'), 'utf8'), 'upload')
  const frozen = new DatabaseSync(join(raced.volume, 'app.db'), { readOnly: true })
  t.after(() => frozen.close())
  const owners = frozen.prepare('SELECT owner FROM note ORDER BY owner').all()
  assert.deepEqual(
    owners.map(row => row.owner),
    ['tenant-a', 'tenant-b'],
  )
  assert.deepEqual(readdirSync(live).sort(), ['app.db', 'upload.txt'])
})

test('an app file that vanished beside the other snapshot still fails the freeze', async t => {
  const { live, race } = sharedStack(t)
  const { racedFreeze } = await race(() => rmSync(join(live, 'upload.txt')))
  assert.ok(racedFreeze.status === 'rejected')
  assert.ok(racedFreeze.reason instanceof LabVolumeCloneError)
  assert.match(racedFreeze.reason.message, /upload\.txt/)
})

test('a freeze whose own snapshot vanished mid-copy is refused, never an S_0 without it', async t => {
  const { live, race } = sharedStack(t)
  const { racedFreeze } = await race(() => {
    for (const name of readdirSync(live)) if (name.startsWith('kovo-s0-')) rmSync(join(live, name))
  })
  assert.ok(racedFreeze.status === 'rejected')
  assert.ok(racedFreeze.reason instanceof LabVolumeCloneError)
})
