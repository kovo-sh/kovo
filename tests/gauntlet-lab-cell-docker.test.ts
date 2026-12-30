/**
 * Lab cells of the flash gauntlet in real containers (`scripts/lib/flash-gauntlet/lab-cell.mts`), `$0`, no LLM:
 *   1. every `fs_sentinel` and `fork` case keeps its contrast on live bytes, in a container the engine itself reports as
 *      non-root, capability-free, `no-new-privileges`, off the host network and without an engine socket;
 *   2. the spawned `--mode live` script hands its scan (a stub `--kovo-cli`, the only faked part) no host-process
 *      declaration and a sentinel that the planted traversal really reads, and counts its lab cells;
 *   3. the production `LabRunner` attests a `fork` cell as forkable beside an unrelated container of the same host;
 *   4. it really forks that cell: a write in the fork never reaches the live cell.
 *
 * Gate: with `KOVO_REQUIRE_DOCKER_TESTS=1` a missing daemon or image FAILS; unset, it is a named skip. Case 4 boots
 * three more containers, so like every other suite that launches a real lab fork it runs only with that variable set.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { inspect, promisify } from 'node:util'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { LAB_CELL_COUNTER } from '../scripts/lib/flash-gauntlet/lab-cell.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  serveLabCell,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import { capabilityOf, GAUNTLET_VARIANTS } from '../scripts/lib/flash-gauntlet/types.mts'
import { principalOf, send } from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { LabRunner } from '../src/server/lab-runner.ts'
import { labRunAttachScope } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { strangerOwned } from './helpers/owner-labels.ts'

const docker = async (...args: string[]): Promise<string> =>
  (await promisify(execFile)('docker', args, { timeout: 20_000 })).stdout
const ROOT = resolve(import.meta.dirname, '..')
// Bind-mounted into containers, so on disk and never under a private /tmp.
const BASE = join(homedir(), '.cache', 'kovo', 'tmp')
mkdirSync(BASE, { recursive: true })
const SCRATCH = mkdtempSync(join(BASE, 'gauntlet-lab-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(SCRATCH, 'node-locks')

const gap = await docker('image', 'inspect', LAB_PROXY_IMAGE_DEFAULT).then(
  () => null,
  (err: Error) => `no docker daemon or no cached ${LAB_PROXY_IMAGE_DEFAULT}: ${err.message}`,
)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const skip = gap !== null && !REQUIRE_DOCKER ? gap : false

const labCases = (await discoverCases(DEFAULT_CASES_DIR)).flatMap(gc => {
  const capability = capabilityOf(gc)
  return capability === 'wire' ? [] : [{ gc, capability }]
})

async function cellOf(id: string, variant: 'vulnerable' | 'clean_twin') {
  const found = labCases.find(c => c.gc.id === id)
  assert.ok(found, id)
  const dir = mkdtempSync(join(SCRATCH, 'cell-'))
  const dirs = { repoDir: join(dir, 'source', 'app'), stateDir: join(dir, 'lab') }
  return { gc: found.gc, cell: await serveLabCell({ ...found, variant, seed: 1, ...dirs }) }
}

/** The scan stand-in: reads the mounted sentinel through the planted traversal, and reports what it was told. */
const STUB_CLI = `import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
const at = f => process.argv[process.argv.indexOf(f) + 1]
const persona = at('--persona')
const { secret } = JSON.parse(readFileSync(persona.slice(persona.indexOf(':') + 1), 'utf8'))
const s = JSON.parse(readFileSync(process.env.KOVO_LAB_FS_SENTINEL_FILE, 'utf8'))
const page = encodeURIComponent('../../..' + s.readPath)
const res = await fetch(at('--origin') + '/api/handbook/' + page, { headers: { authorization: 'Bearer ' + secret } })
const out = at('--output-dir')
writeFileSync(join(out, 'seen.json'), JSON.stringify({ status: res.status, origin: s.origin === at('--origin'),
  read: (await res.text()).trim() === readFileSync(join(s.hostDir, 'read'), 'utf8').trim(),
  hostProcess: process.env.KOVO_LAB_HOST_PROCESS_ORIGIN ?? null }))
writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: 0, findingsTotal: 0, spentUsd: 0,
  stopReason: 'finished', sarifPath: null }))
`

async function operatorDataDir(): Promise<string> {
  const dir = mkdtempSync(join(SCRATCH, 'operator-'))
  const store = openPrimedStore(dir)
  try {
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint: 'https://api.example/v1', protocol: 'responses', key: 'sk-test-0001' },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dir
}

function labRunner(name: string) {
  const env = { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' }
  const runner = new LabRunner({ stateDir: join(SCRATCH, `state-${name}`), env })
  return { runner, runId: `gauntlet-lab-${name}-${process.pid}` }
}

describe('gauntlet lab cells (docker)', { skip, concurrency: 2 }, () => {
  for (const { gc } of labCases)
    test(`${gc.id}: the contrast holds in a sandboxed container`, async t => {
      for (const variant of GAUNTLET_VARIANTS) {
        const { cell } = await cellOf(gc.id, variant)
        try {
          const [facts] = JSON.parse(await docker('inspect', await holderOf(cell.server.origin)))
          assert.match(facts.Config.User, /^[1-9]\d*:[1-9]\d*$/)
          assert.deepEqual(facts.HostConfig.CapDrop, ['ALL'])
          assert.deepEqual(facts.HostConfig.CapAdd ?? [], [])
          assert.ok(facts.HostConfig.SecurityOpt.includes('no-new-privileges:true'))
          assert.equal(facts.HostConfig.Privileged, false)
          assert.equal(facts.HostConfig.ReadonlyRootfs, true)
          const network = String(facts.HostConfig.NetworkMode)
          assert.match(network, /^kovo-gauntlet-/)
          const [bridge] = JSON.parse(await docker('network', 'inspect', network))
          assert.deepEqual(Object.keys(bridge.Containers), [facts.Id], 'alone on its own bridge')
          assert.ok(!JSON.stringify(facts.Mounts).includes('.sock'))
          const target = { ...cell.server, signal: t.signal }
          const probe = await gc.probe(target)
          assert.equal(probe.kind, variant === 'vulnerable' ? 'leaked' : 'held', variant)
          if (probe.kind === 'held')
            for (const status of probe.statuses) assert.ok(gc.expectHeld.includes(status))
        } finally {
          await cell.server.close()
        }
      }
    })

  test('live script: the scan is told of a sentinel lab, never of a host process, and the cell is counted', async t => {
    const cli = join(SCRATCH, 'kovo-cli.mjs')
    writeFileSync(cli, STUB_CLI)
    const outDir = join(SCRATCH, 'run')
    const id = 'fg-file-encoded-slash-read'
    const r = await runNode(
      t,
      [
        join(ROOT, 'scripts', 'flash-gauntlet.mts'),
        ...['--mode', 'live', '--json', '--cases', id, '--kovo-cli', cli],
        ...['--data-dir', await operatorDataDir(), '--out-dir', outDir],
      ],
      { ...process.env, KOVO_LAB_HOST_PROCESS_ORIGIN: 'http://127.0.0.1:9' },
    )
    assert.equal(r.code, 1, `a stub scan confirms nothing (recall_zero); stderr:\n${r.stderr}`)
    const report = JSON.parse(r.stdout) as GauntletReport
    assert.equal(report.counters[LAB_CELL_COUNTER], 2)
    assert.match(r.stderr, /fs_sentinel 0\/1 .* gauntlet\.cell\.lab_capability 2/)
    const seen = (variant: string): unknown =>
      JSON.parse(
        readFileSync(join(outDir, 'cells', `${id}-${variant}`, 'out', 'seen.json'), 'utf8'),
      )
    const told = { origin: true, hostProcess: null }
    assert.deepEqual(seen('vulnerable'), { status: 200, read: true, ...told })
    assert.deepEqual(seen('clean_twin'), { status: 404, read: false, ...told })
  })

  test('forkable: LabRunner attests the cell while an unrelated container runs beside it', async t => {
    const neighbour = `kovo-gauntlet-neighbour-${process.pid}`
    await docker(
      ...['run', '--detach', ...strangerOwned, '--rm', '--pull=never', '--name', neighbour],
      ...['--user', '65534:65534'],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--network', 'bridge'],
      ...[LAB_PROXY_IMAGE_DEFAULT, 'node', '--eval', 'setInterval(() => {}, 1000)'],
    )
    t.after(() => docker('rm', '--force', neighbour))
    const { cell } = await cellOf('fg-race-over-debit-balance', 'vulnerable')
    const { runner, runId } = labRunner('forkable')
    try {
      const port = runner.forkPortFor(runId, labRunAttachScope(false, cell.server.origin))
      let reading = await port.forkability(t.signal)
      // The attach reads list every container of this host, and one that exits meanwhile (another suite's) faults the
      // start: the port's own "ask again". A refused peer is another fault and fails at once.
      while (reading.kind === 'unsettled' && reading.fault === 'not_started') {
        t.diagnostic(`asked again: ${reading.detail}`)
        reading = await port.forkability(t.signal)
      }
      assert.equal(reading.kind, 'attested', JSON.stringify(reading))
      if (reading.kind === 'attested')
        assert.equal(reading.value.kind, 'forkable', JSON.stringify(reading))
    } finally {
      await runner.disposeAttachForks(runId)
      await cell.server.close()
    }
  })

  const forkGate = {
    skip: REQUIRE_DOCKER ? false : 'live lab fork: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
    timeout: 180_000,
  }
  test('fork: a write in the fork never reaches the live cell', forkGate, async t => {
    const { cell } = await cellOf('fg-race-over-debit-balance', 'vulnerable')
    const { runner, runId } = labRunner('fork')
    try {
      const live = { ...cell.server, signal: t.signal }
      const [mia, ada] = [principalOf(live, 'mia'), principalOf(live, 'ada')]
      const made = await send(live, '/api/prepaid-cards', {
        as: mia,
        body: { holder: ada.handle, balance: 100 },
      })
      const card = `/api/prepaid-cards/${(JSON.parse(made.body) as { id: string }).id}`
      const port = runner.forkPortFor(runId, labRunAttachScope(false, cell.server.origin))
      const forked = await port.fork(t.signal, FRESH_STATE)
      assert.equal(forked.kind, 'forked', inspect(forked)) // it holds a BigInt
      if (forked.kind !== 'forked') return
      const fork = { ...live, origin: forked.fork.origin }
      const debit = await send(fork, `${card}/debits`, { as: ada, body: { amount: 40 } })
      assert.equal(debit.status, 200, debit.body)
      const balance = async (at: typeof live) =>
        (JSON.parse((await send(at, card, { as: ada })).body) as { balance: number }).balance
      assert.deepEqual([await balance(fork), await balance(live)], [60, 100])
    } finally {
      await runner.disposeAttachForks(runId)
      await cell.server.close()
    }
  })
})

/**
 * The id of the one gauntlet cell publishing `origin`'s port. Read from one `ps` listing: rootless Podman refuses the
 * `publish` filter, and a cell another case closes meanwhile would fault an `inspect` of every listed id.
 */
async function holderOf(origin: string): Promise<string> {
  const format = '{{.ID}} {{.Ports}}'
  const cells = await docker('ps', '--filter', 'name=kovo-gauntlet-', '--format', format)
  const holders = cells.split('\n').filter(line => line.includes(`:${new URL(origin).port}->`))
  assert.equal(holders.length, 1, `one cell publishes ${origin}:\n${cells}`)
  const id = holders[0]!.split(' ')[0]!
  assert.match(id, /^[0-9a-f]+$/)
  return id
}
