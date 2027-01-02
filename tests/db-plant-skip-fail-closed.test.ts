/**
 * `INFRA-GUARD` extension (< 5 s, $0, no Docker, no network): a lab that EXPECTS DB planting and skips it (or plants
 * zero rows) fails closed exactly like a dead worker shell.
 *   - `settleLabDbPlant` -> `LabDbPlantSkippedError`, whose message heads with the `infra_db_plant_skipped` token the
 *     infra counters count; a non-lab run that never expects planting, and a healthy plant, stay `ok`;
 *   - the one producer is the out-of-process `kovo-db-plant --auto --expect-plant` (pmr-eff7675ab543): the swarm-run
 *     settlement carries no plant-skip variant, so a plant error reaching the engine classifier is a plain
 *     `engine_failure` (no dead in-process branch);
 *   - real process: `scripts/kovo-db-plant.mts --auto --expect-plant` on a non-lab bundle exits 1 with the token
 *     (without `--expect-plant` it keeps the fail-open exit 0);
 *   - real process: `scripts/run-babysitter.mjs` refuses GREEN with `INFRA_DB_PLANT_SKIPPED` / exit 4 on the
 *     `kovo-db-plant` stderr line; a healthy plant line stays GREEN / exit 0.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { scanInfraErrors } from '../scripts/lib/infra-error-counters.mts'
import {
  classifySwarmRunFailure,
  settlementFailsClosed,
} from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import {
  type LabDbPlantStartupOutcome,
  LabDbPlantSkippedError,
  settleLabDbPlant,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-db-plant-skip-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const NO_PROGRESS = { provesRun: 0, confirmed: 0 }
const outsideLab: LabDbPlantStartupOutcome = {
  kind: 'skipped',
  reason: 'outside_lab_provenance',
  detail: 'persona origin https://example.test is not a loopback lab origin',
}
const plantedOutcome = (rowsPlanted: number): LabDbPlantStartupOutcome => ({
  kind: 'planted',
  databases: [],
  plantedRowsByPersona: new Map(),
  standing: { kind: 'incomplete', why: 'membership_not_read' },
  telemetry: {
    rowsPlanted,
    rowsRefused: 2,
    wave2RowsPlanted: 0,
    rowsWithCustody: rowsPlanted,
    sequencesBumped: 0,
    engines: ['sqlite'],
  },
})

function skippedError(outcome: LabDbPlantStartupOutcome): LabDbPlantSkippedError {
  const settled = settleLabDbPlant({ kind: 'expected' }, outcome)
  assert.notEqual(settled.kind, 'ok')
  if (settled.kind === 'ok') throw new Error('unreachable')
  return new LabDbPlantSkippedError(settled)
}

describe('expected DB plant skip settles fail-closed', () => {
  test('outside_lab_provenance and 0 planted rows raise the infra_db_plant_skipped token', () => {
    for (const [outcome, reason] of [
      [outsideLab, 'outside_lab_provenance'],
      [plantedOutcome(0), 'zero_rows_planted'],
    ] as const) {
      const err = skippedError(outcome)
      assert.equal(err.reason, reason)
      assert.match(err.message, new RegExp(`^infra_db_plant_skipped:${reason}: `))
      assert.equal(scanInfraErrors(err.message).counts.dbPlantSkipped, 1)
    }
  })

  test('the swarm-run settlement has no plant-skip variant: no in-process producer exists', () => {
    const err = skippedError(outsideLab)
    // Wrapped the way the engine collects failures (AggregateError member + cause link).
    const wrapped = new AggregateError([new Error('lab startup failed', { cause: err })])
    for (const failure of [err, wrapped]) {
      const settlement = classifySwarmRunFailure([failure], NO_PROGRESS)
      assert.deepEqual(settlement, { kind: 'engine_failure' })
      assert.equal(settlementFailsClosed(settlement), false)
    }
  })

  test('healthy plants and non-lab runs that never expect planting stay ok (zero false aborts)', () => {
    assert.deepEqual(settleLabDbPlant({ kind: 'expected' }, plantedOutcome(2)), { kind: 'ok' })
    assert.deepEqual(settleLabDbPlant({ kind: 'not_expected' }, outsideLab), { kind: 'ok' })
    assert.deepEqual(settleLabDbPlant({ kind: 'not_expected' }, plantedOutcome(0)), { kind: 'ok' })
    assert.deepEqual(classifySwarmRunFailure([new Error('boom')], NO_PROGRESS), {
      kind: 'engine_failure',
    })
    assert.equal(scanInfraErrors('MATRIX-WIRE: a  planted 2, refused 0 (sqlite)').total, 0)
    assert.equal(
      scanInfraErrors('MATRIX-WIRE: a  db plant skipped (outside_lab_provenance): x').total,
      0,
      'a fail-open skip of a non-expecting run is never counted',
    )
  })
})

const bundle = join(dir, 'personas.json')
const ORIGIN = 'https://example.test'
writeFileSync(
  bundle,
  JSON.stringify({
    version: 1,
    personas: ['alice', 'bob'].map(handle => ({
      handle,
      roleLabel: 'member',
      tenantRef: `t-${handle}`,
      authKind: 'login',
      originAllowlist: [ORIGIN],
      secret: `pw-${handle}-5c1e9a07`,
      loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
    })),
  }),
  { mode: 0o600 },
)
chmodSync(bundle, 0o600)

interface ProcResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

function spawnNode(
  t: TestContext,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
): Promise<ProcResult> {
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, process.execPath, [...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, NODE_TEST_CONTEXT: '', ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
    child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
    child.on('error', reject)
    child.on('close', code => resolve({ code, stdout, stderr }))
  })
}

/** A container engine that runs nothing: it lists no container and answers no other question. */
const engineBin = join(dir, 'bin')
mkdirSync(engineBin)
const ENGINE = '#!/bin/sh\n[ "$1" = ps ] && exit 0\necho "stand-in engine: $*" >&2\nexit 1\n'
writeFileSync(join(engineBin, 'docker'), ENGINE, { mode: 0o755 })
const engineEnv = {
  PATH: `${engineBin}${delimiter}${process.env.PATH ?? ''}`,
  DOCKER_HOST: 'unix:///nonexistent/engine.sock',
  ...{ KOVO_ORG_DOCKER_BIN: '', KOVO_DOCKER_BIN: '' },
}

const dbPlantAuto = (t: TestContext, expect: boolean, out: string) =>
  spawnNode(
    t,
    [
      'scripts/kovo-db-plant.mts',
      '--auto',
      '--plant',
      '--personas',
      bundle,
      '--write-personas',
      out,
      ...(expect ? ['--expect-plant'] : []),
    ],
    engineEnv,
  )

/** The real babysitter around a child printing `lines` and exiting 0 (no LLM: no anomaly ever fires). */
async function babysit(t: TestContext, name: string, lines: readonly string[]) {
  const out = join(dir, `${name}-incident.json`)
  const child = join(dir, `${name}-child.cjs`)
  writeFileSync(
    child,
    `JSON.parse(process.env.CHILD_LINES).forEach(l => process.stdout.write(l + '\\n'))\n`,
  )
  const res = await spawnNode(
    t,
    ['scripts/run-babysitter.mjs', '--out', out, '--', process.execPath, child],
    { KOVO_TMPDIR: dir, CHILD_LINES: JSON.stringify(lines) },
  )
  return { ...res, report: JSON.parse(readFileSync(out, 'utf8')) as Record<string, any> }
}

describe('real processes', () => {
  test('kovo-db-plant --auto: --expect-plant fails closed on outside_lab_provenance; default stays fail-open', async t => {
    const [expected, open] = await Promise.all([
      dbPlantAuto(t, true, join(dir, 'expected.out.json')),
      dbPlantAuto(t, false, join(dir, 'open.out.json')),
    ])
    assert.equal(expected.code, 1, expected.stderr)
    assert.match(
      expected.stderr,
      /kovo-db-plant: infra_db_plant_skipped:outside_lab_provenance: expected lab DB plant skipped: /,
    )
    assert.equal(open.code, 0, open.stderr)
    assert.ok(!open.stderr.includes('infra_db_plant_skipped'), open.stderr)
    assert.match(open.stdout, /db plant skipped \(outside_lab_provenance\)/)

    // The producer's own stderr line is what the babysitter counts: never GREEN, exit 4.
    const line = expected.stderr.split('\n').find(l => l.includes('infra_db_plant_skipped'))!
    const b = await babysit(t, 'stdout', [line])
    assert.equal(b.code, 4, b.stderr)
    assert.equal(b.report.verdict, 'INFRA_DB_PLANT_SKIPPED')
    assert.equal(b.report.infraErrorGate, 'fail')
    assert.equal(b.report.infraErrors.counts.dbPlantSkipped, 1)
    assert.match(b.stderr, /INFRA_DB_PLANT_SKIPPED infraErrors=1\(classes=dbPlantSkipped\)/)
  })

  test('run-babysitter: a healthy plant stays GREEN', async t => {
    const healthy = await babysit(t, 'healthy', [
      'MATRIX-WIRE: a  planted 2, refused 0 (sqlite)',
      '[cell-done] cell=1',
    ])
    assert.equal(healthy.code, 0, healthy.stderr)
    assert.equal(healthy.report.verdict, 'GREEN')
    assert.equal(healthy.report.infraErrorGate, 'off')
    assert.equal(healthy.report.infraErrors.total, 0)
  })
})
