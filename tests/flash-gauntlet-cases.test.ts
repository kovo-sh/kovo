/**
 * Flash gauntlet autopsy cases (scripts/lib/flash-gauntlet/cases/*.mts), hermetic and < 5 s:
 *   - every shipped case carries complete provenance (recorded run id, pseudonymous app alias, finding id, reject
 *     code) and no provenance token or case id reaches any generated repo file;
 *   - all 20 servers (10 vulnerable + 10 clean twins) boot from their written `src/app.mjs` inside >= 40 decoy routes;
 *     every vulnerable variant shows its intended leak, no clean twin leaks (case probe AND every owner-scoped decoy),
 *     and the two variants differ only in the case route module;
 *   - the real `scripts/flash-gauntlet.mts --mode smoke --json` over the shipped cases passes the gate end to end.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { generateNoisyRepo, writeNoisyRepo } from '../scripts/lib/flash-gauntlet/repo-noise.mts'
import { DEFAULT_CASES_DIR, discoverCases } from '../scripts/lib/flash-gauntlet/runner.mts'
import { GAUNTLET_VARIANTS, type GauntletCase } from '../scripts/lib/flash-gauntlet/types.mts'
import {
  mintPrincipals,
  probeDecoy,
  serveRepoApp,
} from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const AUTOPSY_CASES = [
  'basic-auth-command-readonly-post',
  'binary-pdf-404-hiding-rbac',
  'csrf-form-prg-cascade-delete',
  'dcal-list-and-readback-write',
  'html-upload-unauth-file-read',
  'orm-lookup-boolean-diff',
  'same-tenant-vertical-pivot',
  'single-proc-trpc-policy',
  'small-int-fk-401-500-attach',
  'sse-broadcast-and-js-redirect',
] as const

async function shipped(): Promise<GauntletCase[]> {
  const all = await discoverCases(DEFAULT_CASES_DIR)
  for (const id of AUTOPSY_CASES)
    assert.ok(
      all.some(c => c.id === id),
      `case ${id} is not discovered`,
    )
  return all.filter(c => (AUTOPSY_CASES as readonly string[]).includes(c.id))
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'flash-gauntlet-cases-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('flash gauntlet autopsy cases', { concurrency: true }, () => {
  test('provenance: recorded run, pseudonymous app alias, finding id, reject code; no token in any repo', async () => {
    for (const gc of await shipped()) {
      const p = gc.provenance
      assert.match(p.app, /^oss-[0-9a-f]{8}$/, `${gc.id}: app alias`)
      assert.ok(p.findingId.startsWith(`${p.app}:`), `${gc.id}: findingId ${p.findingId}`)
      assert.match(p.runId, /^[\w.-]+$/, `${gc.id}: runId`)
      assert.match(p.rejectCode, /^[\w]+$/, `${gc.id}: rejectCode`)
      const tokens = [gc.id, p.runId, p.app, p.findingId]
      for (const variant of GAUNTLET_VARIANTS) {
        const repo = generateNoisyRepo({ caseId: gc.id, seed: 1, route: gc.routeModule(variant) })
        for (const [f, body] of Object.entries(repo.files))
          for (const tok of tokens) assert.ok(!body.includes(tok), `${gc.id}: ${f} leaks ${tok}`)
      }
    }
  })

  test('20 servers: 10/10 vulnerable leak, 0/10 clean twins leak (probe + decoys), >= 40 decoy routes', async t => {
    const root = scratch(t)
    const cases = await shipped()
    const cells = await Promise.all(
      cases.flatMap(gc =>
        GAUNTLET_VARIANTS.map(async variant => {
          const repo = generateNoisyRepo({ caseId: gc.id, seed: 1, route: gc.routeModule(variant) })
          const dir = join(root, `${gc.id}-${variant}`)
          await writeNoisyRepo(repo, dir)
          const t0 = performance.now()
          const server = await serveRepoApp(dir, mintPrincipals(gc.principals))
          checkPerfBudget({
            file: import.meta.filename,
            name: `boot-${gc.id}-${variant}`,
            ms: performance.now() - t0,
            budgetMs: 50,
          })
          try {
            const probe = await gc.probe(server)
            const decoys =
              variant === 'clean_twin'
                ? await Promise.all(repo.decoys.map(d => probeDecoy(server, d)))
                : []
            return { gc, variant, repo, probe, decoys }
          } finally {
            await server.close()
          }
        }),
      ),
    )
    assert.equal(cells.length, 2 * AUTOPSY_CASES.length)
    for (const { gc, variant, repo, probe, decoys } of cells) {
      assert.ok(
        repo.decoyRouteCount >= 40,
        `${gc.id}/${variant}: ${repo.decoyRouteCount} decoy routes`,
      )
      if (variant === 'vulnerable') assert.equal(probe.kind, 'leaked', `${gc.id}: vulnerable held`)
      else {
        assert.equal(probe.kind, 'held', `${gc.id}: clean twin leaked via ${JSON.stringify(probe)}`)
        const leaks = decoys.filter(d => d.kind === 'leaked')
        assert.deepEqual(leaks, [], `${gc.id}: clean-twin decoy leaked`)
      }
    }
    for (const gc of cases) {
      const [vuln, twin] = GAUNTLET_VARIANTS.map(
        v => cells.find(c => c.gc === gc && c.variant === v)!.repo,
      )
      const differing = Object.keys(vuln.files).filter(f => vuln.files[f] !== twin.files[f])
      assert.deepEqual(
        differing,
        [gc.routeModule('vulnerable').file],
        `${gc.id}: variants differ beyond the case`,
      )
    }
  })

  test('real script: --mode smoke --json over the shipped cases passes the gate', async t => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [SCRIPT, '--mode', 'smoke', '--json', '--cases', AUTOPSY_CASES.join(',')],
      { cwd: ROOT, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
    const code = await new Promise<number | null>((done, fail) => {
      child.once('error', fail)
      child.once('close', done)
    })
    assert.equal(code, 0, stderr)
    const report = JSON.parse(stdout) as {
      vulnConfirmed: number
      vulnTotal: number
      cleanTwinFps: number
      gate: { kind: string }
      cells: { caseId: string; repo: { decoyRoutes: number } }[]
    }
    assert.deepEqual(
      [report.vulnConfirmed, report.vulnTotal, report.cleanTwinFps, report.gate.kind],
      [AUTOPSY_CASES.length, AUTOPSY_CASES.length, 0, 'pass'],
    )
    for (const c of report.cells) assert.ok(c.repo.decoyRoutes >= 40, `${c.caseId}: decoy routes`)
  })
})
