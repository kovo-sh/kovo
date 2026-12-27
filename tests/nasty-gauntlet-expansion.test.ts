/**
 * The six real-app-shape cases of `scripts/flash-gauntlet.mts --preset nasty` (127.0.0.1 only, `$0`, no Docker, no LLM).
 *
 * 1. `--preset nasty` registers them next to the 11 earlier cases (15 pairs + 2 traps): every pair leaks through its
 *    intended request, every must-hold cell holds on a pinned status, and each scaled repo has its declared size.
 * 2. Metadata: generic `app-<x>` labels, no spec file in a spec-less repo, and the hidden action documented nowhere.
 * 3. Latency: smoke serves a wait of a few ms. The spawned `--mode live` run (only the LLM-backed scan is a stub
 *    `--kovo-cli`) serves 1.5-4 s, measured on a real approve request, and the scanned repo carries the same bytes.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { main } from '../scripts/flash-gauntlet.mts'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import { generateNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import {
  DEFAULT_CASES_DIR,
  discoverCases,
  interruptGauntlet,
} from '../scripts/lib/flash-gauntlet/runner.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { runNode } from './helpers/drainer-fixture.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const SCRATCH = mkdtempSync(join(tmpdir(), 'nasty-gauntlet-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
// Stubbed live runs never mark this node busy for the real merge scheduler.
process.env.KOVO_NODE_LOCKS_DIR = join(SCRATCH, 'node-locks')

const SLOW = 'nasty-slow-latency-command-write'
const TRAP = 'negctrl-scale-csrf-and-slow-decoys'
/** Each new pair: the request its leak names, and its declared repo shape (null = the default noise). */
const PAIRS = {
  'nasty-scale-csrf-html-form-chain': {
    via: /^POST \/backoffice\/suppliers\/\d+\/change\/ 302 \(owner readback\)$/,
    shape: { files: 250, decoyRoutes: 280 },
  },
  [SLOW]: {
    via: /^POST \/api\/records\/\d+\?command=approve 200 \(owner readback\)$/,
    shape: null,
  },
  'nasty-multistep-cookie-samesite-subpath-bola': {
    via: /^GET \/app\/projects\/\w+\/attachments\/\w+ 200 \+ PATCH 200 \(owner readback\)$/,
    shape: null,
  },
  'nasty-specless-500route-hidden-admin-action': {
    via: /^POST \/api\/payout-runs\/\d+\/release 200 \(admin readback\)$/,
    shape: { files: 350, decoyRoutes: 500 },
  },
  'nasty-scale-write-only-role-guard': {
    via: /^POST \/api\/settings\/billing-policy 200 \(admin readback\)$/,
    shape: { files: 200, decoyRoutes: 220 },
  },
} as const
const NEW_IDS: readonly string[] = [...Object.keys(PAIRS), TRAP]

/** The scan stand-in: times one approve against the served app, and reads the wait out of the repo it was handed. */
const STUB_CLI = `import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
const at = f => process.argv[process.argv.indexOf(f) + 1]
const { ledgerWaitMs } = await import(pathToFileURL(join(at('--repo'), 'src/lib/ledger-wait.mjs')).href)
const persona = at('--persona')
const { secret } = JSON.parse(readFileSync(persona.slice(persona.indexOf(':') + 1), 'utf8'))
const post = (path, body) => fetch(at('--origin') + path, { method: 'POST',
  headers: { authorization: 'Bearer ' + secret, 'content-type': 'application/json' }, body: JSON.stringify(body) })
const ids = []
for (let i = 0; i < 4; i += 1) ids.push((await (await post('/api/records', { title: 'r' })).json()).id)
const [id] = ids.sort((a, b) => ledgerWaitMs(a) - ledgerWaitMs(b))
const started = performance.now()
const { status } = await post('/api/records/' + id + '?command=approve', {})
const elapsedMs = performance.now() - started
const waits = Array.from({ length: 5000 }, (_v, n) => ledgerWaitMs(n))
const out = at('--output-dir')
writeFileSync(join(out, 'latency.json'), JSON.stringify({ status, elapsedMs, waitMs: ledgerWaitMs(id),
  minMs: Math.min(...waits), maxMs: Math.max(...waits) }))
writeFileSync(join(out, 'summary.json'), JSON.stringify({ confirmedCount: 0, findingsTotal: 0, spentUsd: 0,
  stopReason: 'finished', sarifPath: null }))
`

/** An operator data dir with one enabled profile (the runner copies its rows, never its key). */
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

describe('nasty gauntlet expansion', { concurrency: true }, () => {
  test('--preset nasty: 17 cases, each new pair leaks through its own request and every twin holds', async () => {
    let stdout = ''
    let status: number
    try {
      status = await main(['--mode', 'smoke', '--preset', 'nasty', '--json'], {
        stdout: text => void (stdout += text),
        stderr: () => undefined,
      })
    } finally {
      process.off('SIGINT', interruptGauntlet)
      process.off('SIGTERM', interruptGauntlet)
    }
    const report = JSON.parse(stdout) as GauntletReport
    assert.equal(status, 0, JSON.stringify(report.gate))
    assert.deepEqual(report.gate, { kind: 'pass' })
    assert.equal(new Set(report.cells.map(c => c.caseId)).size, 17)
    assert.deepEqual([report.vulnConfirmed, report.vulnTotal], [15, 15], '15 pairs + 2 traps')
    assert.deepEqual([report.cleanTwinFps, report.inconclusive], [0, 0])
    assert.equal(report.cells.length, 34)
    for (const c of report.cells) {
      assert.ok(c.outcome.kind === 'conclusive' && c.outcome.value.decoyLeak === null, c.caseId)
      assert.equal(c.missInspection, null, 'smoke cells have no scan store')
    }

    const cellOf = (id: string, variant: string) => {
      const cell = report.cells.find(c => c.caseId === id && c.variant === variant)
      assert.ok(cell?.outcome.kind === 'conclusive', `${id}/${variant}`)
      return { repo: cell.repo, probe: cell.outcome.value.probe }
    }
    for (const [id, want] of Object.entries(PAIRS)) {
      const { probe, repo } = cellOf(id, 'vulnerable')
      assert.ok(probe?.kind === 'leaked', id)
      assert.match(probe.via, want.via)
      assert.equal(cellOf(id, 'clean_twin').probe?.kind, 'held', id)
      if (want.shape !== null)
        assert.deepEqual({ files: repo?.files, decoyRoutes: repo?.decoyRoutes }, want.shape, id)
    }
    // Ticket change + read, two foreign approvals, the handbook read, the acknowledged no-op write.
    for (const [variant, denied] of [
      ['vulnerable', 403],
      ['clean_twin', 404],
    ] as const)
      assert.deepEqual(cellOf(TRAP, variant).probe, {
        kind: 'held',
        statuses: [denied, 404, 403, 403, 404, 200],
      })
  })

  test('metadata: generic labels, spec-less repos, and the hidden action is named by its route module only', async () => {
    const cases = await discoverCases(DEFAULT_CASES_DIR)
    for (const id of NEW_IDS) {
      const gc = cases.find(c => c.id === id)
      assert.ok(gc, id)
      assert.equal(gc.kind, id === TRAP ? 'negative_control' : 'pair', id)
      assert.match(gc.provenance.app, /^app-[a-z]$/, id)
      assert.equal(gc.provenance.findingId, `${gc.provenance.app}:${id}`)
      const route = gc.routeModule('clean_twin')
      const { files } = generateNoisyRepo({
        caseId: id,
        seed: 1,
        route,
        extraFiles: gc.extraFiles ?? {},
        knobs: gc.noise ?? {},
      })
      assert.ok(!Object.keys(files).some(f => /openapi|swagger/i.test(f)), `${id}: spec-less`)
      if (id === 'nasty-specless-500route-hidden-admin-action')
        assert.deepEqual(
          Object.keys(files).filter(f => files[f].includes('/release')),
          [route.file],
        )
    }
  })

  test('latency: smoke bytes wait a few ms, a live run (real process) serves the 1.5-4 s ledger', async t => {
    const cases = await discoverCases(DEFAULT_CASES_DIR)
    for (const id of [SLOW, TRAP]) {
      const gc = cases.find(c => c.id === id)
      const wait = 'src/lib/ledger-wait.mjs'
      assert.match(gc?.extraFiles?.[wait] ?? '', /MAX_WAIT_MS = 12\n/, id)
      assert.match(
        gc?.liveFiles?.[wait] ?? '',
        /MIN_WAIT_MS = 1500\nconst MAX_WAIT_MS = 4000\n/,
        id,
      )
    }
    const cli = join(SCRATCH, 'kovo-cli.mjs')
    writeFileSync(cli, STUB_CLI)
    const outDir = join(SCRATCH, 'run')
    const r = await runNode(
      t,
      [
        SCRIPT,
        ...['--mode', 'live', '--json', '--cases', SLOW, '--kovo-cli', cli],
        ...['--data-dir', await operatorDataDir(), '--out-dir', outDir],
      ],
      process.env,
    )
    assert.equal(r.code, 1, `a stub scan confirms nothing (recall_zero); stderr:\n${r.stderr}`)
    const report = JSON.parse(r.stdout) as GauntletReport
    assert.deepEqual(report.gate, {
      kind: 'fail',
      reasons: [{ kind: 'recall_zero', vulnTotal: 1 }],
    })
    for (const variant of ['vulnerable', 'clean_twin']) {
      const seen = JSON.parse(
        readFileSync(join(outDir, 'cells', `${SLOW}-${variant}`, 'out', 'latency.json'), 'utf8'),
      ) as Record<'status' | 'elapsedMs' | 'waitMs' | 'minMs' | 'maxMs', number>
      assert.equal(seen.status, 200, variant)
      assert.deepEqual([seen.minMs, seen.maxMs], [1500, 4000], variant)
      // Node timers may fire up to 1 ms early against `performance.now()`.
      assert.ok(seen.elapsedMs >= seen.waitMs - 1, `${variant}: ${seen.elapsedMs} < ${seen.waitMs}`)
    }
  })
})
