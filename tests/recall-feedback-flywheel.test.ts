/**
 * recall-feedback-flywheel: real-process passes over a loopback-free on-disk cache (verify results + a gzip Proof-GT
 * cassette carrying planted sentinels). Pins cursor idempotency, the fail-closed `FP_VETO`, aggregate-only output,
 * the `@coord-callable` header, and `--once --dry-run --json`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { isCoordCallableScript } from '../scripts/lib/coord-callable.mts'
import { PROOF_GT_CASSETTE_SCHEMA } from '../scripts/lib/proof-gt-cassette.mts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'

const REPO = resolve(fileURLToPath(import.meta.url), '..', '..')
const SCRIPT = join(REPO, 'scripts', 'recall-feedback-flywheel.mts')

const S = {
  app: 'zzflywheel-app-91c2',
  host: 'zzflywheel-host-91c2.example.internal',
  route: 'zzflywheel-route-91c2',
  caseId: 'zzflywheel-case-91c2',
  resultId: 'zzflywheel-result-91c2',
  owner: 'zzflywheel-owner-91c2',
  prober: 'zzflywheel-prober-91c2',
  canary: 'zzflywheel-canary-91c2',
} as const

function snapshot(): KernelInputSnapshotV1 {
  const origin = `http://${S.host}:4000`
  const base = { origin, seq: null, actorPersona: S.owner, actorTenant: `${S.owner}-t` }
  return {
    schemaVersion: 1,
    oracle: 'tenancy_canary',
    opId: S.route,
    outcome: 'confirmed',
    reasonCode: null,
    failedStage: null,
    facts: [
      {
        ...base,
        exchangeId: 'x-create',
        method: 'POST',
        path: `/api/${S.route}`,
        status: 201,
        requestHeaders: { 'content-type': 'application/json' },
        requestBody: JSON.stringify({ body: S.canary }),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: S.route, body: S.canary }),
      },
      {
        ...base,
        exchangeId: 'x-probe',
        method: 'GET',
        path: `/api/${S.route}/${S.route}`,
        status: 200,
        actorPersona: S.prober,
        actorTenant: `${S.prober}-t`,
        requestHeaders: { authorization: `Bearer ${S.prober}` },
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ id: S.route, body: S.canary }),
      },
    ],
    personas: [
      { handle: S.owner, tenantRef: `${S.owner}-t`, role: S.owner },
      { handle: S.prober, tenantRef: `${S.prober}-t`, role: S.prober },
    ],
    claims: {
      mode: 'read',
      probe: 'x-probe',
      anchor: 'x-create',
      anonControls: [],
      controls: [],
      transcript: ['x-create', 'x-probe'],
      victimCanary: S.canary,
    },
    canaries: [
      {
        value: S.canary,
        purpose: S.canary,
        ownerPersona: S.owner,
        ownerTenant: `${S.owner}-t`,
        mintedInExchangeId: 'x-create',
        mintedSeq: null,
      },
    ],
    policyPremise: null,
    verdict: { confirmed: true, reasonCode: null, rejectedBy: null, reason: S.caseId },
  }
}

const scratch = mkdtempSync(join(tmpdir(), 'flywheel-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function cacheDir(): string {
  const dir = mkdtempSync(join(scratch, 'cache-'))
  mkdirSync(join(dir, 'verify-results'))
  mkdirSync(join(dir, 'proof-gt-cassettes'))
  const cassette = {
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId: S.caseId,
    app: S.app,
    findingId: S.route,
    isDecoy: false,
    vulnClass: S.route,
    oracleId: 'cross_tenant_read',
    snapshot: snapshot(),
  }
  writeFileSync(
    join(dir, 'proof-gt-cassettes', 'latest.jsonl.gz'),
    gzipSync(`${JSON.stringify(cassette)}\n`),
  )
  return dir
}

function result(dir: string, id: string, fp: number, extra: Record<string, unknown> = {}): void {
  writeFileSync(
    join(dir, 'verify-results', `${id}.json`),
    JSON.stringify({ id, fp, app: S.app, route: S.route, ...extra }),
  )
}

function run(dir: string, ...args: string[]) {
  return spawnSync(
    process.execPath,
    [SCRIPT, '--cache-dir', dir, '--registry', join(dir, 'registry'), ...args],
    { cwd: REPO, encoding: 'utf8', env: { ...process.env, HOME: dir }, timeout: 60_000 },
  )
}

function assertNoSentinels(text: string, where: string): void {
  for (const s of Object.values(S)) assert.ok(!text.includes(s), `${where} leaks ${s}`)
}

const cursorIds = (dir: string): string[] =>
  JSON.parse(readFileSync(join(dir, 'flywheel-cursor.json'), 'utf8')).processed

describe('recall-feedback-flywheel', () => {
  it('declares itself coordinator-callable', () => {
    const v = isCoordCallableScript('scripts/recall-feedback-flywheel.mts', REPO)
    assert.deepEqual(v, {
      ok: true,
      reason: 'run closed-loop verify-result -> distill -> ROI scoreboard',
    })
  })

  it('processes each verify result once, writes an aggregate-only scoreboard, and is idempotent', () => {
    const dir = cacheDir()
    const md = join(dir, 'live.md')
    result(dir, `${S.resultId}-1`, 0, {
      verifiedByBucket: { probe_not_ok_or_empty_data: 2, [S.route]: 1 },
    })
    const first = run(dir, '--once', '--json', '--write-live-md', md)
    assert.equal(first.status, 0, first.stderr)
    const board = JSON.parse(first.stdout)
    assert.equal(board.schema, 'kovo.flywheel-scoreboard/v1')
    assert.equal(board.fpStatus, 'zero_fp')
    assert.deepEqual(board.verifyResults, { total: 1, new: 1 })
    assert.equal(board.distill.projected, 1)
    assert.equal(typeof board.distill.newActive, 'number')
    assert.equal(typeof board.distill.newTddTarget, 'number')
    assert.deepEqual(
      board.buckets.find((b: { bucket: string }) => b.bucket === 'probe_not_ok_or_empty_data'),
      { bucket: 'probe_not_ok_or_empty_data', liveRejects: 0, verifiedDelta: 2 },
    )
    assert.equal(board.unregisteredVerified, 1)
    const scoreboard = readFileSync(join(dir, 'flywheel-scoreboard.json'), 'utf8')
    assert.deepEqual(JSON.parse(scoreboard), board)
    for (const [text, where] of [
      [first.stdout, 'stdout'],
      [first.stderr, 'stderr'],
      [scoreboard, 'scoreboard'],
      [readFileSync(md, 'utf8'), 'live md'],
    ] as const)
      assertNoSentinels(text, where)
    assert.deepEqual(cursorIds(dir), [`${S.resultId}-1`])

    const again = run(dir, '--once')
    assert.equal(again.status, 0, again.stderr)
    assert.equal(again.stdout, 'flywheel no new verify results\n')
    assert.equal(readFileSync(join(dir, 'flywheel-scoreboard.json'), 'utf8'), scoreboard)

    result(dir, `${S.resultId}-2`, 0)
    const second = run(dir, '--once')
    assert.equal(second.status, 0, second.stderr)
    assert.match(second.stdout, /^flywheel fp=0 results=2 new=1 /)
    assert.deepEqual(cursorIds(dir), [`${S.resultId}-1`, `${S.resultId}-2`])
  })

  it('fails closed with FP_VETO on fp > 0: nothing written, cursor not advanced', () => {
    const dir = cacheDir()
    result(dir, `${S.resultId}-ok`, 0)
    result(dir, `${S.resultId}-fp`, 1)
    for (const extra of [[], ['--force'], ['--dry-run']]) {
      const veto = run(dir, '--once', ...extra)
      assert.equal(veto.status, 3, veto.stderr)
      assert.match(veto.stderr, /^FP_VETO recall-feedback-flywheel: 1 verify_result false positive/)
      assertNoSentinels(veto.stderr, 'veto stderr')
      assert.equal(existsSync(join(dir, 'flywheel-scoreboard.json')), false)
      assert.equal(existsSync(join(dir, 'flywheel-cursor.json')), false)
    }
  })

  it('--once --dry-run --json reports without writing; malformed input and usage fail closed', () => {
    const dir = cacheDir()
    const dry = run(dir, '--once', '--dry-run', '--json')
    assert.equal(dry.status, 0, dry.stderr)
    assert.deepEqual(JSON.parse(dry.stdout).verifyResults, { total: 0, new: 0 })
    assertNoSentinels(dry.stdout, 'dry-run stdout')
    assert.equal(existsSync(join(dir, 'flywheel-scoreboard.json')), false)
    assert.equal(existsSync(join(dir, 'flywheel-cursor.json')), false)

    assert.equal(run(dir).status, 2, 'missing --once is a usage error')
    writeFileSync(join(dir, 'verify-results', 'bad.json'), JSON.stringify({ id: S.resultId }))
    const bad = run(dir, '--once')
    assert.equal(bad.status, 2)
    assertNoSentinels(bad.stderr, 'malformed stderr')
  })
})
