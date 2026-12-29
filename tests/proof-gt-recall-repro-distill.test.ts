/**
 * `scripts/proof-gt-distill.mts` real-process contract over compact synthetic Proof-GT cassettes (tmp dir only, zero
 * host-path dependency). `--export-repros`: kernel-rejected targets export with their same-app/same-oracle clean-twin
 * decoys into deterministic off-git repro bundles + manifest that `proof-gt-replay.mts` replays, at 0.0% clean-twin FP
 * (exit 1 on any confirming decoy, or when no decoy was replayed); an in-repo output, a foreign output dir and a missing archive fail closed. Distill
 * mode: a confirmation no clean twin credits is never promoted.
 */
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gunzipSync, gzipSync } from 'node:zlib'
import { spawnAsync } from './helpers/spawn-async.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { MEMBER_FP, OWNER_FP, roleCapsule } from './helpers/proof-gt-rbac-cassette.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'proof-gt-distill.mts')
/** One cassette; `OWNER_FP` confirms under the live kernel, `MEMBER_FP` rejects. */
function cassette(
  caseId: string,
  o: { app: string; findingId: string; isDecoy: boolean; fp: string },
) {
  return {
    schema: 'proof_gt_cassette_v1',
    caseId,
    app: o.app,
    findingId: o.findingId,
    isDecoy: o.isDecoy,
    vulnClass: 'bfla',
    oracleId: 'intra_tenant_rbac',
    snapshot: sanitizeKernelInputSnapshot(roleCapsule(o.fp, 'GET /api/reports/{id}')),
  }
}

const REJECTED = cassette('alpha-case-001', {
  app: 'app-alpha',
  findingId: 'CASE-001',
  isDecoy: false,
  fp: MEMBER_FP,
})
const CONFIRMED = cassette('alpha-case-002', {
  app: 'app-alpha',
  findingId: 'CASE-002',
  isDecoy: false,
  fp: OWNER_FP,
})
const DECOY = cassette('alpha-twin-001', {
  app: 'app-alpha',
  findingId: 'TWIN-001',
  isDecoy: true,
  fp: MEMBER_FP,
})
const OTHER_APP_DECOY = cassette('beta-twin-001', {
  app: 'app-beta',
  findingId: 'TWIN-001',
  isDecoy: true,
  fp: MEMBER_FP,
})
const FP_DECOY = cassette('alpha-twin-002', {
  app: 'app-alpha',
  findingId: 'TWIN-002',
  isDecoy: true,
  fp: OWNER_FP,
})
/** A decoy of an oracle with no offline hydrator: it loads, but the kernel gives no verdict. */
const UNREPLAYABLE_DECOY = {
  ...DECOY,
  caseId: 'alpha-twin-003',
  findingId: 'TWIN-003',
  snapshot: {
    schemaVersion: 1,
    oracle: 'compute_expr',
    opId: null,
    outcome: 'rejected',
    reasonCode: null,
    failedStage: null,
    facts: [],
    personas: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'recorded' },
  },
}

const jsonl = (rows: readonly object[]): string =>
  `${rows.map(r => JSON.stringify(r)).join('\n')}\n`
/** The cases run side by side; together they have at most 4 child processes at once, the others wait their turn. */
let freeSlots = 4
const waiting: (() => void)[] = []
async function runScript(t: TestContext, script: string, args: readonly string[]) {
  if (freeSlots > 0) freeSlots -= 1
  else await new Promise<void>(resolve => waiting.push(resolve))
  try {
    const options = { cwd: REPO_ROOT, signal: t.signal }
    return await spawnAsync(t, process.execPath, [script, ...args], options)
  } finally {
    // The slot passes straight to the next in line, so no later call can take it as well.
    const next = waiting.shift()
    if (next) next()
    else freeSlots += 1
  }
}
const run = (t: TestContext, args: readonly string[]) => runScript(t, CLI, args)

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'c103-distill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function archive(dir: string, rows: readonly object[]): string {
  const path = join(dir, 'rep12-latest.jsonl.gz')
  writeFileSync(path, gzipSync(jsonl(rows)))
  return path
}

interface Manifest {
  schema: string
  repros: {
    reproId: string
    file: string
    targets: { caseId: string; rejectReason: string }[]
    decoys: { caseId: string }[]
  }[]
}
const readManifest = (dir: string): Manifest =>
  JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8')) as Manifest
const bundleCases = (path: string): string[] =>
  gunzipSync(readFileSync(path))
    .toString('utf8')
    .split('\n')
    .filter(l => l !== '')
    .map(l => (JSON.parse(l) as { caseId: string }).caseId)

const exportTo = (src: string, out: string): string[] => [
  '--cassettes',
  src,
  '--export-repros',
  out,
]

describe('proof-gt-distill.mts', { concurrency: true }, () => {
  test('export: rejected target + paired decoy -> deterministic off-git repro, 0.0% FP, replay command', async t => {
    const dir = scratch(t)
    const src = archive(dir, [CONFIRMED, DECOY, REJECTED, OTHER_APP_DECOY])
    const out = join(dir, 'out')
    const r = await run(t, [...exportTo(src, out), '--format', 'json'])
    assert.equal(r.status, 0, r.stderr)
    const rep = JSON.parse(r.stdout)
    assert.equal(rep.archive, 'rep12-latest')
    assert.equal(rep.cassettes, 4)
    assert.equal(rep.targets, 2)
    assert.equal(rep.rejected, 1)
    assert.equal(rep.confirmed, 1)
    assert.equal(rep.decoys, 2)
    assert.equal(rep.cleanTwinFp, 0)
    assert.equal(rep.cleanTwinFpPct, '0.0%')
    assert.equal(rep.repros, 1)
    assert.equal(rep.unpairedRepros, 0)
    assert.equal(rep.clusters.length, 1)
    assert.equal(rep.clusters[0].oracleId, 'intra_tenant_rbac')
    assert.equal(rep.clusters[0].targets, 1)
    assert.match(
      rep.replayCommand,
      /^node scripts\/proof-gt-replay\.mts --cassettes .* --fail-on-fp$/,
    )

    const repDir = join(out, 'rep12-latest')
    const m = readManifest(repDir)
    assert.equal(m.schema, 'c103_recall_repro_manifest_v1')
    assert.equal(m.repros.length, 1)
    const [repro] = m.repros
    assert.deepEqual(
      repro!.targets.map(x => x.caseId),
      ['alpha-case-001'],
    )
    assert.deepEqual(
      repro!.decoys.map(x => x.caseId),
      ['alpha-twin-001'],
    )
    const bundle = join(repDir, 'repros', repro!.file)
    assert.ok(rep.replayCommand.includes(`/repros/${repro!.file}"`), 'names the exported bundle')
    assert.deepEqual(bundleCases(bundle), ['alpha-case-001', 'alpha-twin-001'])
    assert.equal(statSync(bundle).mode & 0o777, 0o600)
    assert.equal(statSync(join(repDir, 'manifest.json')).mode & 0o777, 0o600)
    assert.ok(!readdirSync(out).some(n => n.startsWith('.')), 'staging dir removed')

    // Deterministic: a second export reproduces byte-identical manifest + bundle, replacing the previous dir.
    const manifestBytes = readFileSync(join(repDir, 'manifest.json'))
    const bundleBytes = readFileSync(bundle)
    const again = await run(t, exportTo(src, out))
    assert.equal(again.status, 0, again.stderr)
    assert.match(again.stdout, /cleanTwinFp=0 \(0\.0%\)/)
    assert.match(again.stdout, /clean-twin FP: OK \(0\.0%\)/)
    assert.match(again.stdout, /^replay: node scripts\/proof-gt-replay\.mts /m)
    assert.ok(!again.stdout.includes('alpha-case-001'), 'case ids stay off stdout')
    assert.deepEqual(readFileSync(join(repDir, 'manifest.json')), manifestBytes)
    assert.deepEqual(readFileSync(bundle), bundleBytes)
  })

  test('an exported repro replays through proof-gt-replay: 0 provable, clean twin rejected, gate green', async t => {
    const dir = scratch(t)
    const out = join(dir, 'out')
    const d = await run(t, exportTo(archive(dir, [REJECTED, DECOY]), out))
    assert.equal(d.status, 0, d.stderr)
    const repDir = join(out, 'rep12-latest')
    const [repro] = readManifest(repDir).repros
    const bundle = join(repDir, 'repros', repro!.file)
    const replay = join(REPO_ROOT, 'scripts', 'proof-gt-replay.mts')
    const r = await runScript(t, replay, ['--cassettes', bundle, '--fail-on-fp'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /provable0fp=0\/1 .* decoys=1 fpP0=0 rejectedTwins=1 gate=pass/)
    assert.match(r.stdout, new RegExp(`bucket ${repro!.targets[0]!.rejectReason}: 1`))
  })

  test('clean-twin FP is enforced: a confirming decoy exits 1 on export', async t => {
    const dir = scratch(t)
    const src = archive(dir, [REJECTED, DECOY, FP_DECOY])
    const d = await run(t, [...exportTo(src, join(dir, 'out')), '--format', 'json'])
    assert.equal(d.status, 1, d.stderr)
    const rep = JSON.parse(d.stdout)
    assert.equal(rep.cleanTwinFp, 1)
    assert.equal(rep.cleanTwinFpPct, '50.0%')
  })

  for (const c of [
    { name: 'no decoys recorded', rows: [REJECTED], decoys: 0 },
    { name: 'every decoy unreplayable', rows: [REJECTED, UNREPLAYABLE_DECOY], decoys: 1 },
  ])
    test(`clean-twin FP is unverified, never OK (0.0%), and exits 1: ${c.name}`, async t => {
      const dir = scratch(t)
      const src = archive(dir, c.rows)
      const [text, json] = await Promise.all([
        run(t, exportTo(src, join(dir, 'text'))),
        run(t, [...exportTo(src, join(dir, 'json')), '--format', 'json']),
      ])
      assert.equal(text.status, 1, text.stderr)
      assert.ok(!text.stdout.includes('0.0%'), text.stdout)
      assert.ok(text.stdout.includes(`clean-twin FP: UNVERIFIED (0 of ${c.decoys} decoys replayed`))
      assert.equal(json.status, 1, json.stderr)
      const rep = JSON.parse(json.stdout)
      assert.equal(rep.decoys, c.decoys)
      assert.equal(rep.decoysReplayed, 0)
      assert.equal(rep.decoysUnreplayable, c.decoys)
      assert.equal(rep.cleanTwinFpPct, null)
      assert.equal(rep.cleanTwinGate, 'unverified')
      assert.equal(rep.repros, 1, 'the repro is still exported')
    })

  test('clean-twin FP rate counts replayed decoys only', async t => {
    const dir = scratch(t)
    const ok = archive(dir, [REJECTED, DECOY, UNREPLAYABLE_DECOY])
    const okRun = await run(t, exportTo(ok, join(dir, 'ok')))
    assert.equal(okRun.status, 0, okRun.stderr)
    assert.match(okRun.stdout, / decoys=2 decoysUnreplayable=1 cleanTwinFp=0 \(0\.0%\) /)
    assert.match(okRun.stdout, /clean-twin FP: OK \(0\.0%\)/)
    const bad = archive(dir, [REJECTED, FP_DECOY, UNREPLAYABLE_DECOY])
    const badRun = await run(t, exportTo(bad, join(dir, 'bad')))
    assert.equal(badRun.status, 1, badRun.stderr)
    assert.match(badRun.stdout, /clean-twin FP: FAIL \(100\.0%\)/)
  })

  test('twin gate: only a confirmation credited by a rejecting clean twin is distilled as active', async t => {
    const tally = async (rows: readonly object[]): Promise<string> => {
      const dir = scratch(t)
      const r = await run(t, [
        '--cassettes',
        archive(dir, rows),
        '--registry',
        join(dir, 'registry'),
        '--write',
      ])
      assert.equal(r.status, 0, r.stderr)
      return r.stdout
    }
    const twin = { ...DECOY, pairedFindingIds: ['CASE-002'] }
    const [alone, unpaired, credited, confirmingTwin] = await Promise.all([
      tally([CONFIRMED]),
      tally([CONFIRMED, DECOY]),
      tally([CONFIRMED, twin]),
      tally([CONFIRMED, twin, FP_DECOY]),
    ])
    assert.match(alone, /^distill projected=1 twin_gated_skipped=1 mapped=0 /m)
    assert.match(unpaired, / twin_gated_skipped=1 mapped=0 /)
    assert.match(credited, / twin_gated_skipped=0 /)
    assert.match(confirmingTwin, / twin_gated_skipped=1 mapped=0 /)
  })

  test('fails closed (exit 2): in-repo export, missing archive, foreign output dir, mixed modes', async t => {
    const dir = scratch(t)
    const src = archive(dir, [REJECTED, DECOY])
    const foreign = join(dir, 'foreign', 'rep12-latest')
    mkdirSync(foreign, { recursive: true })
    writeFileSync(join(foreign, 'notes.txt'), 'keep me')
    const [inRepo, missing, kept, mixed] = await Promise.all([
      run(t, exportTo(src, join(REPO_ROOT, 'tmp-c103-out'))),
      run(t, exportTo(join(dir, 'nope.jsonl.gz'), join(dir, 'o'))),
      run(t, exportTo(src, join(dir, 'foreign'))),
      run(t, [...exportTo(src, join(dir, 'out')), '--write']),
    ])
    assert.equal(inRepo.status, 2)
    assert.match(inRepo.stderr, /outside the repository/)
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /cassette archive not found/)
    assert.equal(kept.status, 2)
    assert.match(kept.stderr, /not a repro export/)
    assert.deepEqual(readdirSync(foreign), ['notes.txt'])
    assert.equal(mixed.status, 2)
    assert.match(mixed.stderr, /--export-repros excludes --write/)
  })
})
