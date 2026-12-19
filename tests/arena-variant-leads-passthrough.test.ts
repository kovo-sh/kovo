/**
 * `--variant-leads <target>=<ghsa-variant-leads.json>,...` passthrough (`scripts/arena-race.ts` ->
 * `lib/arena-targets.ts` -> `lib/arena-race-cell.ts`):
 *
 *   a) the flag parses into a per-target map (clean twins mapped explicitly) and every malformed, unknown, missing,
 *      asymmetric-twin, or `default`-arm entry fails closed — through the ACTUAL script (exit 2) as well;
 *   b) an assisted cell scopes `KOVO_VARIANT_LEADS_PATH` to its own leads file while the engine runs (the `/surface/`
 *      projection serves the leads) and restores the operator's prior value afterwards;
 *   c) an unassisted cell clears an ambient `KOVO_VARIANT_LEADS_PATH` (zero Arm-1 contamination) and restores it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { ExperimentManifest, KovoEngine } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../src/server/experiments/registry.ts'
import { parseArenaArgs, runExperimentStep, type ArenaStep } from '../scripts/arena-race.ts'
import { withEnv } from './helpers/with-env.ts'

const ROOT = resolve(import.meta.dirname, '..')
const roots: string[] = []
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

const LEAD_ROW = {
  rank: 1,
  score: 7.5,
  status: 'unpatched',
  sibling: 'src/filters/b-filter.ts',
  sibling_layer: 'filter',
  patched_file: 'src/filters/a-filter.ts',
  advisory_id: 'GHSA-2c3f-4g5h-6j7m',
  source: 'advisory',
  severity: 'high',
  cve_id: null,
  fix_commit: 'abcdef012345',
  reasons: ['shares-helper'],
  shared_imports: [],
  shared_helpers: [],
  helper_categories: [],
  missing_fix_tokens: [],
  present_fix_tokens: [],
  hint: 'hint',
}

function writeLeads(name: string): string {
  const path = join(tmp('kovo-vl-leads-'), name)
  writeFileSync(
    path,
    JSON.stringify({
      schema: 'kovo-ghsa-variant-leads/v1',
      repo: 'owner/name',
      summary: { leads: 1 },
      leads: [LEAD_ROW],
      advisories: [],
    }),
  )
  return path
}

const ENGINE = 'variant-leads-probe'
let server: Server
let base = ''
/** Per engine run: the scoped env value and the projected `/surface/ghsa-variant-leads.json` siblings (if any). */
const seen: { env: string | undefined; leads: readonly string[] | null }[] = []

/** The cell's `/surface/` leads doc (the cell projects into `$TMPDIR/kovo-arena-surface-*`; TMPDIR is per test). */
function projectedLeads(): readonly string[] | null {
  const dirs = readdirSync(tmpdir()).filter(n => n.startsWith('kovo-arena-surface-'))
  assert.equal(dirs.length, 1, 'one projected surface dir per cell')
  const file = join(tmpdir(), dirs[0]!, 'ghsa-variant-leads.json')
  if (!existsSync(file)) return null
  const doc = JSON.parse(readFileSync(file, 'utf8')) as { leads: { sibling: string }[] }
  return doc.leads.map(l => l.sibling)
}

before(async () => {
  server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{}')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const manifest: ExperimentManifest = {
    id: ENGINE,
    owner: 'arena-team',
    createdAt: '2026-12-10T00:00:00Z',
    hypothesis: 'h',
    winMetric: 'confirmed at 0 twin FP',
    killCriterion: 'no lift',
    status: 'active',
  }
  const engine: KovoEngine = {
    id: ENGINE,
    experimental: true,
    async run(rt, cfg) {
      seen.push({
        env: process.env.KOVO_VARIANT_LEADS_PATH,
        leads: projectedLeads(),
      })
      return {
        engineId: ENGINE,
        target: cfg.target,
        confirmedCount: 0,
        nonAuthzConfirmedCount: 0,
        confirmedByOracle: {},
        distinct2xxOps: 0,
        twoXxRate: 0,
        turnsUsed: 0,
        spendUsd: 0,
        elapsedSec: rt.telemetry.elapsedSec(),
      }
    },
  }
  registerExperimentEngine(manifest, engine)
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const parse = (extra: string[]) =>
  parseArenaArgs(['--engines', 'solo', '--apps', 'a', '--twins', 'a-clean', '--local', ...extra])

describe('--variant-leads parsing', () => {
  it('maps app and clean twin explicitly (shared file allowed); absent flag = no leads', () => {
    const leads = writeLeads('a.json')
    const opts = parse(['--variant-leads', `a=${leads},a-clean=${leads}`])
    assert.deepEqual(opts.variantLeads, { a: leads, 'a-clean': leads })
    assert.deepEqual(parse([]).variantLeads, {})
  })

  it('fails closed on malformed, duplicate, unknown, missing, asymmetric-twin and default-arm entries', () => {
    const leads = writeLeads('a.json')
    const dir = tmp('kovo-vl-dir-')
    const cases: Array<[string[], RegExp]> = [
      [['--variant-leads', 'a'], /entry 'a' must be <target>=<ghsa-variant-leads.json>/],
      [['--variant-leads', `=${leads}`], /must be <target>=/],
      [['--variant-leads', 'a='], /must be <target>=/],
      [['--variant-leads', `a=${leads},a=${leads}`], /maps 'a' twice/],
      [['--variant-leads', `a=${leads},a-clean=${leads},b=${leads}`], /unknown target\(s\): b/],
      [['--variant-leads', `a=${join(dir, 'gone.json')},a-clean=${leads}`], /does not exist/],
      [['--variant-leads', `a=${dir},a-clean=${leads}`], /is not a file/],
      [['--variant-leads', `a=${leads}`], /clean twin 'a-clean' and its paired app 'a' together/],
      [['--variant-leads', `a-clean=${leads}`], /together \(or neither\)/],
    ]
    for (const [extra, re] of cases) assert.throws(() => parse(extra), re, extra.join(' '))
    assert.throws(
      () =>
        parseArenaArgs(['--engines', 'default', '--apps', 'a', '--variant-leads', `a=${leads}`]),
      /in-process experiment cells only/,
    )
  })

  it('the actual arena-race script exits 2 on an asymmetric map and plans the map on --dry-run', () => {
    const leads = writeLeads('a.json')
    const run = (map: string) =>
      spawnSync(
        process.execPath,
        [
          join(ROOT, 'scripts/arena-race.ts'),
          ...['--engines', 'solo', '--apps', 'a', '--twins', 'a-clean'],
          ...['--variant-leads', map, '--local', '--dry-run'],
        ],
        { encoding: 'utf8', cwd: ROOT },
      )
    const bad = run(`a=${leads}`)
    assert.equal(bad.status, 2, bad.stderr)
    assert.match(bad.stderr, /--variant-leads must map clean twin 'a-clean'/)
    const ok = run(`a=${leads},a-clean=${leads}`)
    assert.equal(ok.status, 0, ok.stderr)
    const plan = JSON.parse(ok.stdout) as { variantLeads: Record<string, string> }
    assert.deepEqual(plan.variantLeads, { a: leads, 'a-clean': leads })
  })
})

describe('per-cell KOVO_VARIANT_LEADS_PATH scope', () => {
  const step: ArenaStep = {
    engineId: ENGINE,
    target: 'loop',
    role: 'app',
    placement: { kind: 'local' as const },
    budgetUsd: 0.1,
    benchCmd: null,
  }
  const cellOpts = (variantLeads: Record<string, string>) => ({
    ...parseArenaArgs(['--engines', ENGINE, '--apps', 'loop', '--no-llm']),
    targetUrls: { loop: base },
    variantLeads,
  })

  it('an assisted cell sees its own leads file and the prior env value is restored', async () => {
    const leads = writeLeads('loop.json')
    const ambient = writeLeads('ambient.json')
    seen.length = 0
    const env = withEnv({ KOVO_VARIANT_LEADS_PATH: ambient, TMPDIR: tmp('kovo-vl-tmp-') })
    try {
      await runExperimentStep(step, cellOpts({ loop: leads }))
      assert.equal(process.env.KOVO_VARIANT_LEADS_PATH, ambient, 'prior value restored')
    } finally {
      env[Symbol.dispose]()
    }
    assert.equal(seen.length, 1)
    assert.equal(seen[0]!.env, leads)
    assert.deepEqual(seen[0]!.leads, [LEAD_ROW.sibling], 'the cell projects its own leads')
  })

  it('an unassisted cell clears an ambient leads path (zero Arm-1 contamination) and restores it', async () => {
    const ambient = writeLeads('ambient.json')
    seen.length = 0
    const env = withEnv({ KOVO_VARIANT_LEADS_PATH: ambient, TMPDIR: tmp('kovo-vl-tmp-') })
    try {
      await runExperimentStep(step, cellOpts({}))
      assert.equal(process.env.KOVO_VARIANT_LEADS_PATH, ambient, 'ambient value restored')
    } finally {
      env[Symbol.dispose]()
    }
    assert.equal(seen.length, 1)
    assert.equal(seen[0]!.env, undefined, 'unassisted cell never inherits the ambient leads file')
    assert.equal(seen[0]!.leads, null, 'no leads projected to /surface/')
  })
})
