/**
 * Kovo on a Podman host (hermetic; the engine CLI is the only stand-in, and it refuses a template as Podman does):
 *   - the peers on the lab's network are read, and a private copy of the app starts;
 *   - an image id, which Podman prints without `sha256:`, is the same id as Docker's;
 *   - the orphan scan reads a container's start time, whose plain form Podman prints with spaces.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { ORPHAN_SCAN_SCRIPT, parseOrphanScan } from '../scripts/lib/docker-orphan-gc.mts'
import { createSeedLabPort, type SeedDockerCli } from '../src/server/app/cli/seed-cli-ports.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { ContainerMeta } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { dsnAliasAnchors } from '../src/server/runtime/lab/lab-db-anchor-peers.ts'
import { engineImageId } from '../src/server/runtime/sandbox/worker-backend-owner.ts'
import { attachedStack, isForkRun } from './helpers/attach-fork-primary-engine.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { refuseAsPodman } from './helpers/podman-template.ts'

const signal = (): AbortSignal => AbortSignal.timeout(4_000)

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-podman-id-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the stand-in refuses what Podman refuses', () => {
  const ask = (format: string) => () => refuseAsPodman(['inspect', '--format', format, 'web'])
  assert.throws(ask('[{{json .Id}}]'), /can't evaluate field Id/)
  for (const format of ['{{.Id}}', '{{.ID}}', '[{{json .ID}}]', '{{json .}}'])
    assert.doesNotThrow(ask(format))
})

describe('a lab on Podman', () => {
  test('the database beside the app is found', async () => {
    const DB = 'd'.repeat(64)
    const networks = { 'app-a_default': { NetworkID: 'net-a', Aliases: ['db'] } }
    const exec: DbPlantExecutor = {
      run: async argv => {
        refuseAsPodman(argv)
        if (argv[0] === 'ps') return `${DB}\n`
        return argv[4]?.startsWith('[{{json .Name}}')
          ? JSON.stringify(['db', [], '/', [], networks, null, 'private'])
          : JSON.stringify([DB, networks])
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    }
    const web: ContainerMeta = {
      ...{ id: 'a'.repeat(64), name: 'web', env: new Map([['DB_HOST', 'db']]), workdir: '/' },
      ...{ mounts: [], ram: { tmpfs: [], shm: 'absent' } },
      endpoints: [{ network: 'net-a', names: ['web'] }],
    }
    const { anchored, gaps } = await dsnAliasAnchors(exec, [web], signal())
    assert.deepEqual([anchored.map(({ id }) => id), gaps], [[DB], []])
  })

  test('a private copy of the app starts', async t => {
    const lab = await attachedStack(t, { user: '1000:1000' })
    const outcome = await lab.port.fork(signal(), FRESH_STATE)
    assert.equal(outcome.kind, 'forked', JSON.stringify(outcome))
    assert.ok(lab.calls.some(isForkRun))
  })
})

describe('an image id', () => {
  const HEX = 'c'.repeat(64)

  test('is the same one from Docker and from Podman', () => {
    assert.equal(engineImageId(`${HEX}\n`), `sha256:${HEX}`)
    assert.equal(engineImageId(`sha256:${HEX}\n`), `sha256:${HEX}`)
    for (const none of ['', '<no value>', 'kovo-worker:v4', HEX.slice(1)])
      assert.equal(engineImageId(none), null)
  })

  test('pins a local image that no registry gave a digest', async t => {
    const repo = scratch(t)
    execFileSync('git', ['init', '-q', repo])
    writeFileSync(join(repo, 'compose.yml'), 'services:\n  app:\n    image: app-a:local\n')
    const pinFrom = async (id: string) => {
      const docker: SeedDockerCli = {
        listSqliteFiles: noSqliteSearch,
        output: async argv => {
          refuseAsPodman(argv)
          return JSON.stringify([[], id])
        },
        status: async () => 0,
      }
      const unused = () => Promise.reject(new Error('a pin boots nothing'))
      const supervisor = {
        ...{ docker: unused, removeContainerOutcome: unused },
        ownerExtraLabels: () => ({}),
      }
      const port = createSeedLabPort({
        ...{ docker, env: {} },
        runner: { startLabTarget: unused, supervisor },
      })
      const target = { repo, composeFile: join(repo, 'compose.yml'), composeNetwork: null }
      return (await port.observePin({ target, signal: signal() })).registryBaseImageDigests
    }
    assert.deepEqual(await pinFrom(HEX), { 'app-a:local': `sha256:${HEX}` })
    assert.deepEqual(await pinFrom(`sha256:${HEX}`), { 'app-a:local': `sha256:${HEX}` })
  })
})

test('the orphan scan reads the exact start time Podman gives', t => {
  const home = scratch(t)
  const bin = join(home, '.local', 'bin')
  mkdirSync(bin, { recursive: true })
  const row = '__KOVO_ORPHAN_C__ 0123456789ab 0 - busy'
  const shim = [
    '#!/bin/sh',
    'case "$*" in',
    '  "ps -q") echo 0123456789ab ;;',
    '  *"{{json .State.StartedAt}}"*)',
    `    echo '${row} "2027-01-01T21:49:05.617615461-08:00"' ;;`,
    `  inspect*) echo '${row} 2027-01-01 21:49:05.617615461 -0800 PST' ;;`,
    "  stats*) echo '__KOVO_ORPHAN_S__ 0123456789ab 1.04%' ;;",
    'esac',
    '',
  ].join('\n')
  writeFileSync(join(bin, 'docker'), shim, { mode: 0o755 })
  const stdout = execFileSync('sh', ['-c', ORPHAN_SCAN_SCRIPT], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: home },
  })
  const scan = parseOrphanScan(stdout)
  assert.ok(scan.ok, JSON.stringify(scan))
  assert.deepEqual(
    scan.containers.map(({ id, startedAtSec }) => [id, startedAtSec]),
    [['0123456789ab', Date.parse('2027-01-02T05:49:05Z') / 1_000]],
  )
})
