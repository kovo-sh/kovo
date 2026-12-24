/**
 * P2-2B offline Proof-GT replay: recorded `schemaVersion: 1` `browserExec` / `oobCustody` capsules upcast (offline
 * only, `scripts/lib/proof-gt-legacy-v1-upcast.mts`) to `schemaVersion: 3` causal capsules the single reader accepts and
 * the untouched causal kernel judges at 0 FP, while production `readKernelInputSnapshot` still refuses the raw legacy
 * `browserExec` capsule. P2-2C P-2e: recorded v1 `tenancy_canary` capsules replay offline through the shared lossless
 * mapper into `evaluateTenancyCanaryEffect`; v1 records claiming the retired `compute_expr` / `query_differential` oracles
 * (which never persisted a v1 capsule) stay refused. Synthetic fixtures only (`qa-host.invalid`, synthetic corpus pins).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  KIS_RECORD_CODEC,
  readKernelInputSnapshot,
  recordKernelCall,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_CAUSAL_ORACLE } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  parseProofGtCassette,
  PROOF_GT_CASSETTE_SCHEMA,
  replayCassette,
} from '../scripts/lib/proof-gt-cassette.mts'
import {
  legacyV1FamilyOf,
  tenancyCausalReplayOfSnapshot,
  upcastLegacyV1SnapshotForOfflineReplay,
} from '../scripts/lib/proof-gt-legacy-v1-upcast.mts'
import { tenancyCausalBucket } from '../scripts/lib/legacy-tenancy-canary-causal.ts'
import {
  oobBoundaryPinCausalDelta,
  type OobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'
import { legacyOobCapsule } from './helpers/legacy-oob-v1-capsule.ts'
import {
  anonAllowedTwin,
  canarylessWriteTwin,
  corpusTenancyV1Input,
  lowEntropyWriteTwin,
  missingControlTwin,
  TENANCY_GRANT_WINDOW_FP,
  TENANCY_PEER_FP,
  TENANCY_READ_TP,
  TENANCY_WRITE_TP,
  tenancyV1Cassette,
  tenancyV1Snapshot,
} from './helpers/legacy-tenancy-v1-cassette.ts'
import type { TenancyCanaryInput } from '../src/server/kernel/support/tenancy-types.ts'
import { replayAdmitsLive } from './helpers/kis-interim-arm-identity.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://qa-host.invalid:8443'
const NONCE = 'Q7mZ2xK9pL4vR8nT1wY6bH3cF5jD0sGa'
const VIEWER = 'viewer-operator@qa-host.invalid'
const WRITER = 'writer-operator@qa-host.invalid'
const T0 = 1_765_000_000_000

function navigation(id: string, startedAtMs: number, fires: boolean) {
  return {
    navigationId: id,
    browserContextId: 'credential:viewer',
    persona: VIEWER,
    origin: ORIGIN,
    pathTemplate: '/boards/:id',
    startedAtMs,
    endedAtMs: startedAtMs + 100,
    bindingInstalled: true,
    bindingInvoked: fires,
    carriesNonce: false,
    witnesses: fires
      ? [
          {
            nonce: NONCE,
            origin: ORIGIN,
            context: 'isolated_binding',
            bindingInvoked: true,
            navigationId: id,
            observedAtMs: startedAtMs + 50,
          },
        ]
      : [],
    executingContexts: fires
      ? { tuples: [{ frameUrl: `${ORIGIN}/boards/1`, runtimeOrigin: ORIGIN }], omitted: 0 }
      : null,
    documentLoad: { finalUrl: `${ORIGIN}/boards/1`, status: 200 },
  }
}

/** A recorded stored-XSS `browserExec` input; `twinFires` = the clean twin's own page script calls the sink (decoy). */
function browserExec(twinFires: boolean, probeFires = true): Record<string, unknown> {
  return {
    vulnClass: 'xss_stored',
    runId: 'qa-run',
    targetOrigin: ORIGIN,
    sinkNonce: { runId: 'qa-run', nonce: NONCE, mintedByHost: true },
    probe: navigation('s1:nav:2', T0 + 300, probeFires),
    cleanTwin: navigation('s1:nav:1', T0, twinFires),
    write: {
      exchangeId: 'recorded-write',
      browserContextId: 'credential:writer',
      persona: WRITER,
      completedAtMs: T0 + 200,
      writerPrivilege: 'low',
    },
    reflectedInMarkup: false,
  }
}

/** The retired `schemaVersion: 1` `browser_exec` capsule shape, as recorded (plain JSON). */
function legacyBrowserCapsule(be: unknown, confirmed: boolean): Record<string, unknown> {
  const reasonCode = confirmed ? null : 'xss_no_sink_witness'
  return {
    schemaVersion: 1,
    oracle: 'browser_exec',
    opId: 'op-1',
    outcome: confirmed ? 'confirmed' : 'rejected',
    reasonCode,
    failedStage: null,
    facts: [],
    personas: [],
    claims: {
      probe: 's1:nav:2',
      anchor: null,
      controls: ['s1:nav:1'],
      anonControls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed, reasonCode, rejectedBy: reasonCode, reason: 'recorded' },
    browserExec: be,
  }
}

const tagged = (v: Record<string, unknown>): unknown =>
  recordKernelCall({ ...v, codec: KIS_RECORD_CODEC })

function readUpcast(raw: unknown) {
  const up = upcastLegacyV1SnapshotForOfflineReplay(raw)
  assert.notEqual(up, null, 'a well-formed legacy capsule upcasts')
  const read = readKernelInputSnapshot(JSON.stringify(up), KIS_INLINE_ONLY)
  assert.ok(read.ok, JSON.stringify(read))
  assert.equal(read.snapshot.schemaVersion, 3)
  assert.equal(read.snapshot.oracle, KIS_CAUSAL_ORACLE)
  const after = evaluateSnapshot(read.snapshot)
  assert.ok(after)
  return { snapshot: read.snapshot, after }
}

test('production reader still refuses a raw v1 browserExec capsule (plain and tagged)', () => {
  for (const raw of [
    legacyBrowserCapsule(browserExec(false), true),
    tagged(legacyBrowserCapsule(browserExec(false), true)),
  ]) {
    assert.deepEqual(readKernelInputSnapshot(JSON.stringify(raw), KIS_INLINE_ONLY), {
      ok: false,
      reason: 'invalid_capsule',
    })
  }
})

test('v1 browserExec TP upcasts to a v3 causal capsule that confirms; its clean-twin decoy rejects', () => {
  for (const wrap of [(v: Record<string, unknown>) => v, tagged]) {
    const tp = readUpcast(wrap(legacyBrowserCapsule(browserExec(false), true)))
    const causal = (tp.snapshot as { causal?: { family: string } }).causal
    assert.equal(causal?.family, 'browser_exec')
    assert.equal(
      tp.snapshot.verdict.confirmed,
      true,
      'the recorded verdict is kept as the baseline',
    )
    assert.equal(tp.after.confirmed, true)
    const decoy = readUpcast(wrap(legacyBrowserCapsule(browserExec(true), false)))
    assert.equal(decoy.after.confirmed, false, 'decoy must reject (0 FP)')
    const silent = readUpcast(wrap(legacyBrowserCapsule(browserExec(false, false), false)))
    assert.equal(silent.after.confirmed, false, 'no probe sink witness must reject')
  }
})

test('malformed or unarmable v1 records fail closed (null), never fabricated', () => {
  const be = browserExec(false)
  const cases: unknown[] = [
    legacyBrowserCapsule({ ...be, cleanTwin: null }, true),
    legacyBrowserCapsule({ ...be, sinkNonce: { runId: 'other-run', nonce: NONCE } }, true),
    legacyBrowserCapsule({ ...be, write: null }, true),
    legacyBrowserCapsule({ ...be, vulnClass: 'sqli' }, true),
    legacyBrowserCapsule('not-an-object', true),
    { ...legacyBrowserCapsule(be, true), verdict: null },
    { ...legacyBrowserCapsule(be, true), personas: 'x' },
    { ...legacyBrowserCapsule(be, true), schemaVersion: 2 },
    { ...legacyBrowserCapsule(be, true), oracle: 'tenancy_canary' },
    { ...legacyBrowserCapsule(be, true), oobCustody: {} },
    { ...legacyBrowserCapsule(be, true), codec: 'kis-unknown/v9' },
    {
      ...legacyBrowserCapsule(be, true),
      oracle: 'oob_custody',
      browserExec: undefined,
      oobCustody: { probe: 1 },
    },
    null,
    [],
  ]
  for (const raw of cases)
    assert.equal(upcastLegacyV1SnapshotForOfflineReplay(raw), null, JSON.stringify(raw))
})

const oobPins = (
  JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus/r3-05-oob-custody-readback-imds-fp.json'), 'utf8'),
  ) as { oobBoundaryPins: OobBoundaryPin[] }
).oobBoundaryPins

test('v1 oobCustody capsules upcast to v3 causal capsules: every FP pin rejects, every TP confirms or hits its delta', () => {
  let tps = 0
  for (const pin of oobPins) {
    const reasonCode = pin.expected.reasonCode ?? 'recorded'
    const v1 = legacyOobCapsule(structuredClone(pin.input), {
      confirmed: pin.expected.confirmed,
      reasonCode,
    })
    const { snapshot, after } = readUpcast(tagged(v1))
    assert.equal((snapshot as { causal?: { family: string } }).causal?.family, 'oob_custody')
    if (!pin.expected.confirmed) {
      assert.equal(after.confirmed, false, `${pin.id}: FP pin falsely confirmed after upcast`)
      continue
    }
    tps++
    if (!after.confirmed) {
      const delta = oobBoundaryPinCausalDelta(structuredClone(pin.input))
      assert.notEqual(
        delta,
        null,
        `${pin.id}: TP rejected outside its causal-contract delta (${after.reasonCode})`,
      )
    }
  }
  assert.ok(tps > 0 && tps < oobPins.length, 'corpus carries both polarities')
  const v1 = legacyOobCapsule(structuredClone(oobPins[0]!.input), {
    confirmed: false,
    reasonCode: 'x',
  })
  const { macCustody: _m, ...noMac } = v1.oobCustody as Record<string, unknown>
  assert.equal(upcastLegacyV1SnapshotForOfflineReplay({ ...v1, oobCustody: noMac }), null)
})

function cassette(caseId: string, isDecoy: boolean, snapshot: unknown): Record<string, unknown> {
  return {
    schema: PROOF_GT_CASSETTE_SCHEMA,
    caseId,
    app: 'app-a',
    findingId: caseId,
    isDecoy,
    vulnClass: 'xss_stored',
    oracleId: 'browser_exec',
    ...(isDecoy ? { pairedFindingIds: ['app-a-vuln-1'] } : {}),
    snapshot,
  }
}

test('replayCassette upcasts only the retired legacy family; a malformed v1 record stays invalid_capsule', () => {
  const tp = parseProofGtCassette(
    cassette('app-a-vuln-1', false, tagged(legacyBrowserCapsule(browserExec(false), true))),
    't',
  )
  assert.deepEqual(replayCassette(tp).verdict, { kind: 'confirmed' })
  const decoy = parseProofGtCassette(
    cassette('app-a-decoy-1', true, tagged(legacyBrowserCapsule(browserExec(true), false))),
    'd',
  )
  assert.equal(replayCassette(decoy).verdict.kind, 'rejected')
  const bad = parseProofGtCassette(
    cassette(
      'app-a-vuln-2',
      false,
      legacyBrowserCapsule({ ...browserExec(false), cleanTwin: null }, true),
    ),
    'b',
  )
  assert.throws(() => replayCassette(bad), /invalid_capsule/)
  const other = parseProofGtCassette(
    cassette('app-a-vuln-3', false, { schemaVersion: 1, oracle: 'tenancy_canary' }),
    'o',
  )
  assert.throws(() => replayCassette(other), /invalid_capsule/)
})

test('proof-gt-replay CLI replays legacy v1 browserExec cassettes end to end (exit 0, 0 FP)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'pgt-v1-upcast-'))
  try {
    const file = join(dir, 'cassettes.jsonl')
    const rows = [
      cassette('app-a-vuln-1', false, tagged(legacyBrowserCapsule(browserExec(false), true))),
      cassette('app-a-decoy-1', true, tagged(legacyBrowserCapsule(browserExec(true), false))),
    ]
    writeFileSync(file, `${rows.map(r => JSON.stringify(r)).join('\n')}\n`)
    const run = spawnSync(
      process.execPath,
      ['scripts/proof-gt-replay.mts', '--cassettes', file, '--jobs', '1'],
      {
        cwd: ROOT,
        encoding: 'utf8',
      },
    )
    assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`)
    const out = `${run.stdout}\n${run.stderr}`
    assert.match(out, /fpP0=0\b/)
    assert.match(out, /rejectedTwins=1\b/)
    assert.match(out, /replayed=2\b/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

/** Record `input` as a v1 tenancy cassette, replay it offline, and return legacy + causal verdicts. */
function replayTenancyV1(input: TenancyCanaryInput, isDecoy = false) {
  const c = parseProofGtCassette(tenancyV1Cassette('app-b-case', isDecoy, input), 't')
  const { snapshot, verdict } = replayCassette(c)
  assert.equal(snapshot.schemaVersion, 1)
  assert.equal(snapshot.oracle, 'tenancy_canary')
  const causal = tenancyCausalReplayOfSnapshot(snapshot)
  assert.ok(causal, 'a v1 tenancy capsule always reaches the causal mapper')
  return { legacy: verdict.kind, causal, snapshot }
}

test('v1 tenancy_canary TPs (read seed, formatted-mint write) confirm on the causal effect, like legacy', () => {
  const read = replayTenancyV1(corpusTenancyV1Input(TENANCY_READ_TP))
  assert.equal(read.legacy, 'confirmed')
  assert.deepEqual(read.causal, { kind: 'confirmed', entropyBits: 128 })
  const writeInput = corpusTenancyV1Input(TENANCY_WRITE_TP)
  const draws = writeInput.hostMintLedger.filter(m => m.purpose === 'attacker_mutation')
  assert.equal(draws[0]?.draw?.kind, 'formatted_mint', 'the write TP carries a formatted host mint')
  const write = replayTenancyV1(writeInput)
  // Part A interim: the unstamped v1 capsule decodes its arms `legacy_pre_w1`, which the unchanged kernel's write
  // readback pairing reads fail-closed until Part B; the causal effect below is unaffected.
  assert.ok(replayAdmitsLive(write.snapshot, write.legacy === 'confirmed', true), write.legacy)
  assert.equal(write.causal.kind, 'confirmed')
  assert.ok(write.causal.kind === 'confirmed' && write.causal.entropyBits >= 127)
})

test('v1 tenancy_canary clean twins never confirm on the causal effect (strict 0 FP)', () => {
  const read = corpusTenancyV1Input(TENANCY_READ_TP)
  const write = corpusTenancyV1Input(TENANCY_WRITE_TP)
  const twins: [string, TenancyCanaryInput, string][] = [
    [
      'anon-allowed',
      anonAllowedTwin(read),
      'rejected:causal_boundary_uncontrolled:anon_not_denied',
    ],
    ['missing-control', missingControlTwin(read), 'unmapped:no_anon_control'],
    ['canaryless write', canarylessWriteTwin(write), 'unmapped:no_mutation_mint'],
    [
      'grant-window veto',
      corpusTenancyV1Input(TENANCY_GRANT_WINDOW_FP),
      'rejected:causal_boundary_uncontrolled:grant_window_intruded',
    ],
    [
      'same-tenant peer claim, no same-tenant witness',
      corpusTenancyV1Input(TENANCY_PEER_FP),
      'rejected:causal_boundary_uncontrolled:same_tenant_unwitnessed',
    ],
  ]
  for (const [name, input, bucket] of twins) {
    const r = replayTenancyV1(input, true)
    assert.equal(tenancyCausalBucket(r.causal), bucket, name)
  }
  const low = replayTenancyV1(lowEntropyWriteTwin(write), true)
  assert.notEqual(low.causal.kind, 'confirmed', 'a low-entropy mutation canary never confirms')
})

test('peer isolation is read verbatim from the recorded capsule; an absent hierarchy stays unattested', () => {
  const read = corpusTenancyV1Input(TENANCY_READ_TP)
  assert.equal(read.tenantHierarchy, undefined, 'the TP records no hierarchy: none is fabricated')
  assert.equal(read.peerIsolation, undefined)
  // A cross-tenant TP that also recorded `peerIsolation: true` keeps the flag through capture and still confirms.
  const peer = parseProofGtCassette(
    tenancyV1Cassette('app-b-peer', false, { ...read, peerIsolation: true }),
    'p',
  )
  const { snapshot } = replayCassette(peer)
  assert.equal(snapshot.claims.peerIsolation, true)
  assert.equal(snapshot.claims.tenantHierarchy, undefined)
  assert.deepEqual(tenancyCausalReplayOfSnapshot(snapshot), { kind: 'confirmed', entropyBits: 128 })
  // The recorded same-tenant peer FP claims isolation without a witness: it rejects.
  const fp = corpusTenancyV1Input(TENANCY_PEER_FP)
  assert.equal(fp.peerIsolation, true)
  assert.equal(replayTenancyV1(fp, true).causal.kind, 'rejected')
})

test('non-tenancy and retired compute_expr / query_differential v1 records never reach the tenancy mapper', () => {
  const tp = parseProofGtCassette(
    cassette('app-a-vuln-1', false, tagged(legacyBrowserCapsule(browserExec(false), true))),
    't',
  )
  assert.equal(tenancyCausalReplayOfSnapshot(replayCassette(tp).snapshot), null)
  for (const oracle of ['compute_expr', 'query_differential']) {
    const raw = {
      schemaVersion: 1,
      oracle,
      opId: null,
      outcome: 'confirmed',
      reasonCode: null,
      failedStage: null,
      facts: [],
      personas: [],
      claims: { probe: 'p', anonControls: [], controls: [], transcript: null },
      canaries: [],
      policyPremise: null,
      verdict: { confirmed: true, reasonCode: null, rejectedBy: null, reason: 'recorded' },
    }
    assert.equal(legacyV1FamilyOf(raw), null, oracle)
    assert.equal(upcastLegacyV1SnapshotForOfflineReplay(raw), null, oracle)
    assert.equal(upcastLegacyV1SnapshotForOfflineReplay(tagged(raw)), null, oracle)
    const c = parseProofGtCassette(cassette(`app-a-${oracle}`, true, raw), oracle)
    const { snapshot, verdict } = replayCassette(c)
    assert.deepEqual(
      verdict,
      { kind: 'unreplayable', oracle },
      'a recorded confirm is never trusted',
    )
    assert.equal(tenancyCausalReplayOfSnapshot(snapshot), null)
  }
  // A v1 tenancy capsule whose recorded claims cite no facts reaches the mapper and fails closed (typed, never confirmed).
  const bare = tenancyV1Snapshot(missingControlTwin(corpusTenancyV1Input(TENANCY_READ_TP)))
  const read = readKernelInputSnapshot(
    JSON.stringify({ ...(bare as Record<string, unknown>), facts: [] }),
    KIS_INLINE_ONLY,
  )
  assert.ok(read.ok)
  assert.notEqual(tenancyCausalReplayOfSnapshot(read.snapshot)?.kind, 'confirmed')
})
