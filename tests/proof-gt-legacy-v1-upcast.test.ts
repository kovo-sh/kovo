/**
 * P2-2B offline Proof-GT replay: recorded `schemaVersion: 1` `browserExec` / `oobCustody` capsules upcast (offline
 * only, `scripts/lib/proof-gt-legacy-v1-upcast.mts`) to `schemaVersion: 3` causal capsules the single reader accepts and
 * the untouched causal kernel judges at 0 FP, while production `readKernelInputSnapshot` still refuses the raw legacy
 * `browserExec` capsule. v1 records claiming the retired `compute_expr` / `query_differential` oracles (which never
 * persisted a v1 capsule) stay refused. Synthetic fixtures only (`qa-host.invalid`, synthetic corpus pins).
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
  upcastLegacyV1SnapshotForOfflineReplay,
} from '../scripts/lib/proof-gt-legacy-v1-upcast.mts'
import {
  oobBoundaryPinCausalDelta,
  type OobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'
import { legacyOobCapsule } from './helpers/legacy-oob-v1-capsule.ts'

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

test('retired compute_expr / query_differential v1 records stay refused', () => {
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
    const { verdict } = replayCassette(c)
    assert.deepEqual(
      verdict,
      { kind: 'unreplayable', oracle },
      'a recorded confirm is never trusted',
    )
  }
})
