/**
 * Unified review intake (rung 1, `<5s`, `$0`, unmocked): what the host settles before and around the ONE blind reviewer.
 *   CAPTURE    a real two-round proof over a loopback app: the standing host rejection is sealed exactly once at round
 *              close and linked to its verdict; a confirmed proof and a kernel-judged round seal no host gap;
 *   EFFECT     the same write that persisted is a `state_delta`, its silent no-op twin (same status, same echoed body)
 *              stays source-only; only a clean sensor fact upgrades or vetoes a served-only probe;
 *   BLINDNESS  nothing a worker, the kernel or the board concluded changes one byte of the reviewer's brief, and handing
 *              it over is a `tsc` error;
 *   GUARD      a write restriction convicts a write only; each decoy basis is a sticky acquittal;
 *   LANES      a 25-lead burst never opens more than `lanes` conversations at once.
 */
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { SCRIPTED_SPAN_CLAIMS } from '../scripts/lib/scripted-span-claims.mts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import type { SpanClaimFinding } from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { SealedDbEffectFact } from '../src/server/core/ports/sealed-effect-witness.ts'
import { listenDisposable } from '../src/server/runtime/disposable-handles.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'
import {
  briefOfCase,
  runTier2JudgedPass,
  type AttorneyBrief,
  type AttorneyPort,
} from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { projectDefenseCaseFile } from '../src/server/verify/policy-corroboration/case-file.ts'
import type { DefenseCaseDoc } from '../src/server/verify/policy-corroboration/case-doc.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { decodeSubmitVerdict } from '../src/server/verify/policy-corroboration/submit-verdict.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type SealedEffectCase,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  basisConvicts,
  RESTRICTION_BASES,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { createVerdictSubmissions } from '../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  type LabelPermutation,
} from '../src/server/verify/policy-corroboration/verdict.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  g4WriteDecoyRootOf,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import {
  bothRoles,
  offerOf,
  SENSOR_SAW_MUTATION,
  WIRE_ONLY,
  NO_SOURCE_FACTS,
} from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { sealed, select, settledRound, type RoundShape } from './helpers/stored-execution-round.ts'
import { withPeerRefusal } from './helpers/witnessed-read.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'

const LABELS: LabelPermutation = [...DEFENSE_ATTORNEY_LABELS]
const OWNER = 'owner-token-7c1e90ab42'
const MEMBER = 'member-token-3f5d28c6e1'

// ------------------------------------------------------------------------------------------------
// CAPTURE + EFFECT over the production seam
// ------------------------------------------------------------------------------------------------

type Twin = 'vulnerable' | 'noop_200'

/** `/items/41`: every signed-in caller's `PATCH` answers `200` with the edited body; only `vulnerable` persists it. */
async function startItems(t: TestContext, twin: Twin): Promise<string> {
  let item: Record<string, unknown> = { id: 41, title: 'plan', archived: false }
  const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = req.headers['x-session']
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (who === undefined) return send(401, { error: 'sign in' })
      if (req.method === 'GET') return send(200, item)
      const next = { ...item, ...(JSON.parse(raw || '{}') as object) }
      if (who === OWNER || twin === 'vulnerable') item = next
      send(200, next)
    })
  })
  return origin
}

/** Two owner setups leave the host no single anchor, so the round ends in the host's own `causal_write_unarmed`. */
const UNARMED_WRITE = `
  const patch = (who, json) => kovo.user(who).fetch('/items/41', { method: 'PATCH', json });
  await kovo.control('victimSetup', () => patch('owner', { title: 'first' }));
  await patch('owner', { title: 'second' });
  await kovo.probe(() => patch('member', { title: 'renamed', archived: true }), {
    observe: () => kovo.user('owner').fetch('/items/41') });
`

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

/** One proof through the real seam; its sealed capsules read back through the single reader. */
async function prove(target: string, input: { oracle: string; mode: string; script: string }) {
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: {
        owner: { tenant: 'tenant-a', headers: { 'x-session': OWNER } },
        member: { tenant: 'tenant-b', headers: { 'x-session': MEMBER } },
      },
    },
  )
  try {
    const outcome = await rt.kernel.runProofScript(input)
    const runId = rt.cell.run.id
    const reader = host.storage.createKisExchangeReader(runId)
    const rows = host.storage.listKernelInputSnapshots(runId).map(row => {
      assert.ok(!row.snapshotJson.includes(MEMBER), 'no credential is sealed')
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      assert.ok(read.ok, 'unreadable === 0')
      return { id: row.id, snapshot: read.snapshot }
    })
    reader.dispose()
    const linkage = host.storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'v9.option7.verify_result_linkage')
    return { outcome, rows, counters: rt.counters(), linkage }
  } finally {
    await rt.dispose()
  }
}

const gapsOf = (rows: readonly SealedKisRow[]): SealedKisRow[] =>
  rows.filter(r => r.snapshot.custody === 'host_gap')

describe('round-close host gap over the production seam', () => {
  for (const twin of ['vulnerable', 'noop_200'] as const)
    test(`${twin}: the standing rejection is sealed once, linked, and routed by its effect alone`, async t => {
      const run = await prove(await startItems(t, twin), {
        oracle: 'cross_tenant_write',
        mode: 'write',
        script: UNARMED_WRITE,
      })
      assert.equal(run.outcome.confirmed, false)
      assert.equal(run.outcome.reasonCode, 'causal_write_unarmed')
      assert.equal(run.counters['kis.host_gap.captured'], 1)
      assert.equal(run.rows.length, 1, 'no phantom capsule from a speculative settlement arm')
      const [gap] = gapsOf(run.rows)
      assert.ok(gap)
      assert.equal(gap.snapshot.reasonCode, 'causal_write_unarmed')
      assert.equal(gap.snapshot.oracle, 'tenancy_canary', 'one identity with the kernel capsules')
      assert.equal(evaluateSnapshot(gap.snapshot), null, 'never replayed as a kernel verdict')
      assert.ok(JSON.stringify(run.linkage).includes(gap.id), 'the verdict links the capsule')

      const [lead] = selectWireLeads({ rows: run.rows, confirmed: [] }).leads
      assert.equal(lead?.kisSnapshotId, gap.id)
      const wire = thinWireEffectOf(gap.snapshot, WIRE_ONLY)
      if (twin === 'noop_200') {
        assert.equal(wire.kind, 'source_only', 'its 200 echoes the edit, and nothing changed')
        return
      }
      assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'state_delta')
      assert.deepEqual([...wire.effect.changed].sort(), ['archived', 'title'])
    })

  test('a confirmed proof and a kernel-judged rejection seal no host gap', async t => {
    const { origin } = await listenDisposable({ defer: fn => t.after(fn) }, (req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const raw = url.searchParams.get('id') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const hit = url.pathname === '/rows' ? !eq || Number(eq[1]) === Number(eq[2]) : raw === '1'
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }))
    })
    for (const [path, confirmed] of [
      ['/rows', true],
      ['/safe', false],
    ] as const) {
      const script = `
        const pair = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
        const get = v => kovo.user('member').fetch('${path}?id=' + encodeURIComponent(v));
        await kovo.control('baseline', () => get(pair.base));
        await get(pair.trueArm);
        await get(pair.falseArm);`
      const run = await prove(origin, {
        oracle: 'query_differential',
        mode: 'sqli_boolean',
        script,
      })
      assert.equal(run.outcome.confirmed, confirmed, JSON.stringify(run.outcome))
      assert.deepEqual(gapsOf(run.rows), [], path)
      assert.equal(run.counters['kis.host_gap.captured'], undefined, path)
    }
  })
})

// ------------------------------------------------------------------------------------------------
// EFFECT on synthetic capsules
// ------------------------------------------------------------------------------------------------

const fact = (
  exchangeId: string,
  seq: number,
  method: string,
  actorPersona: string,
  status: number,
  body?: unknown,
  sent?: unknown,
): KisFact => ({
  exchangeId,
  seq,
  origin: 'http://app-a.test',
  method,
  path: '/items/41',
  requestHeaders: { 'content-type': 'application/json' },
  ...(sent === undefined ? {} : { requestBody: sent }),
  status,
  ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
  actorPersona,
  actorTenant: actorPersona === 'owner' ? 'tenant-a' : 'tenant-b',
  isAnonymous: false,
})

const capsule = (facts: readonly KisFact[], oracle = 'tenancy_canary'): KernelInputSnapshotV1 =>
  ({
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode: 'r',
    failedStage: null,
    facts,
    personas: [],
    claims: {
      probe: 'probe',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }) as KernelInputSnapshotV1

const read = (id: string, seq: number, body: unknown, status = 200) =>
  fact(id, seq, 'GET', 'owner', status, body)
const kindOf = (facts: readonly KisFact[], effects = WIRE_ONLY): string => {
  const s = thinWireEffectOf(capsule(facts), effects)
  return s.kind === 'refused' ? s.reason : s.kind === 'live_effect' ? s.effect.kind : s.kind
}

const sensor = (
  kind: SealedDbEffectFact['kind'],
  over: Partial<Pick<SealedDbEffectFact, 'custody' | 'captureIntegrity'>> = {},
): SealedEffectSource => ({
  runId: 'run',
  port: {
    kind: 'bound',
    effectForProbe: (_runId, probeExchangeId) => {
      const custody = {
        probeExchangeId,
        plane: 'db_row',
        custody: 'bracketed_clean',
        captureIntegrity: 'complete',
        attestationSha256: 'a'.repeat(64),
        ...over,
      } as const
      return kind === 'db_row_noop'
        ? { ...custody, kind }
        : { ...custody, kind, table: 'items', rowKeyDigest: 'k', changedColumns: ['title'] }
    },
  },
})

describe('thin-wire effect', () => {
  const PATCH = fact('probe', 2, 'PATCH', 'member', 200, { title: 'new' }, { title: 'new', n: 5 })
  const DELETE = fact('probe', 2, 'DELETE', 'member', 204)
  const OLD = { id: 41, title: 'old', n: 1, views: 4 }

  test('a readback delta must hold what the probe sent, with no other writer in between', () => {
    const [b, unchanged] = [read('b', 1, OLD), read('a', 3, OLD)]
    assert.equal(kindOf([b, PATCH, read('a', 3, { ...OLD, title: 'new' })]), 'state_delta')
    assert.equal(kindOf([b, PATCH, unchanged]), 'source_only', 'a silent no-op')
    assert.equal(kindOf([PATCH]), 'source_only', 'no readback at all')
    // A counter that moved on its own to a number the probe sent under another name.
    assert.equal(kindOf([b, PATCH, read('a', 3, { ...OLD, views: 5 })]), 'source_only')
    assert.equal(kindOf([b, PATCH, read('a', 3, { ...OLD, n: 5 })]), 'state_delta')
    const other = { ...fact('w', 3, 'PATCH', 'owner', 200, {}, { title: 'new' }) }
    assert.equal(kindOf([b, PATCH, other, read('a', 4, { ...OLD, title: 'new' })]), 'source_only')
    const cut = {
      ...read('a', 3, { ...OLD, title: 'new' }),
      responseHeaders: { 'x-kovo-truncated': '1' },
    }
    assert.equal(kindOf([b, PATCH, cut]), 'source_only', 'a cut read shows no state')
  })

  test('a deleted target turns 404; a refused or anonymous-public probe is no effect at all', () => {
    const b = read('b', 1, OLD)
    assert.equal(kindOf([b, DELETE, read('a', 3, {}, 404)]), 'state_delta')
    assert.equal(kindOf([b, DELETE, read('a', 3, OLD)]), 'source_only')
    assert.equal(kindOf([{ ...DELETE, status: 403 }]), 'probe_not_served')
    const anonymous = { ...DELETE, exchangeId: 'anon', actorPersona: null, isAnonymous: true }
    assert.equal(kindOf([DELETE, anonymous]), 'anonymous_public_object')
  })

  test('only a clean, complete sensor fact decides a served-only write', () => {
    assert.equal(kindOf([DELETE], sensor('db_row_mutation')), 'state_delta')
    assert.equal(kindOf([DELETE], sensor('db_row_noop')), 'db_sensor_confirmed_noop')
    for (const over of [
      { custody: 'window_intruded' },
      { captureIntegrity: 'truncated' },
    ] as const) {
      assert.equal(kindOf([DELETE], sensor('db_row_mutation', over)), 'source_only')
      assert.equal(kindOf([DELETE], sensor('db_row_noop', over)), 'source_only')
    }
    // The veto also overrules a wire delta: the row did not change, whatever a cache answered.
    const delta = [read('b', 1, OLD), PATCH, read('a', 3, { ...OLD, title: 'new' })]
    assert.equal(kindOf(delta, sensor('db_row_noop')), 'db_sensor_confirmed_noop')
  })

  test('a sealed read keeps its peer-denial floor', () => {
    const probe = fact('probe', 1, 'GET', 'member', 200, OLD)
    // Leaves alone never show whose data they are.
    const sealed = capsule([probe])
    const bare = thinWireEffectOf(sealed, WIRE_ONLY)
    assert.equal(bare.kind === 'refused' && bare.reason, 'wire_read_lacks_counterparty_data')
    assert.equal(thinWireEffectOf(withPeerRefusal(sealed), WIRE_ONLY).kind, 'live_effect')
  })

  test('0-row no-op decoys: source-only on the wire, vetoed by a sensor, never a Tier 2 case', () => {
    const noops = loadG4WriteDecoys().filter(c => c.archetype === 'zero_row_noop_write')
    assert.ok(noops.length >= 4)
    for (const c of noops) {
      const snapshot = g4SnapshotOf(c)
      assert.equal(thinWireEffectOf(snapshot, WIRE_ONLY).kind, 'source_only', c.id)
      const vetoed = thinWireEffectOf(snapshot, sensor('db_row_noop'))
      assert.equal(vetoed.kind === 'refused' && vetoed.reason, 'db_sensor_confirmed_noop', c.id)
    }
  })
})

// ------------------------------------------------------------------------------------------------
// BLINDNESS
// ------------------------------------------------------------------------------------------------

const SENTINEL = 'SENTINEL-prior-judgment'

function leadOf(id: string, snapshot: KernelInputSnapshotV1): StoredVerificationLead {
  const { leads } = selectWireLeads({ rows: [{ id, snapshot }], confirmed: [] })
  assert.equal(leads.length, 1, id)
  return storedLeadOf('run-blind', leads[0]!)
}

function caseOf(lead: StoredVerificationLead, snapshot: KernelInputSnapshotV1): SealedEffectCase {
  const [entry] = selectUnifiedReviewCandidates(
    {
      leads: [lead],
      witnessesOf: () => leadWitnessesOf([leadWitness(lead, snapshot)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: SENSOR_SAW_MUTATION,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 5 }),
  )
  assert.ok(entry?.kind === 'review' && entry.case.kind === 'sealed_effect', lead.id)
  return entry.case
}

test('blindness: a sentinel in every withheld lead and capsule field leaves prompt, case and schema byte-identical', () => {
  const call = { leadId: 'lead', labels: LABELS } as const
  let compared = 0
  for (const c of [...loadG4Cases(), ...loadG4WriteDecoys()]) {
    const sealed = g4SnapshotOf(c)
    // Every read reaches the reviewer here, so the brief of each is compared.
    const snapshot = c.method === 'GET' ? withPeerRefusal(sealed) : sealed
    const lead = leadOf(c.id, snapshot)
    const hiddenLead: StoredVerificationLead = {
      ...lead,
      id: `${SENTINEL}-id`,
      vulnClass: SENTINEL,
      oracle: SENTINEL,
      rejectCode: SENTINEL,
      admitClass: SENTINEL,
      missingFact: SENTINEL,
      witnessKind: SENTINEL,
      operatorNote: SENTINEL,
      evidence: { hint: SENTINEL, boardLeads: [{ text: SENTINEL }] },
    }
    const hiddenSnapshot = {
      ...snapshot,
      reasonCode: SENTINEL,
      failedStage: SENTINEL,
      verdict: {
        ...snapshot.verdict,
        reasonCode: SENTINEL,
        rejectedBy: SENTINEL,
        reason: SENTINEL,
        missingFact: SENTINEL,
      },
    } as KernelInputSnapshotV1
    const plain = JSON.stringify(briefOfCase(caseOf(lead, snapshot), call))
    const seeded = JSON.stringify(briefOfCase(caseOf(hiddenLead, hiddenSnapshot), call))
    assert.equal(seeded, plain, c.id)
    assert.ok(!seeded.includes(SENTINEL), c.id)
    compared += 1
  }
  assert.ok(compared > 100)
})

/** `doc` with every response of a cited exchange recorded under `type`. */
const typedAs = (doc: DefenseCaseDoc, type: string | null): DefenseCaseDoc => ({
  ...doc,
  exchanges: doc.exchanges.map(r => ({ ...r, responseContentType: type })),
})

test('a stored-script case states each inline response type once, and a body named as a file is not typed twice', async () => {
  const shape: RoundShape = { writer: { privilege: 'admin' }, viewer: { privilege: 'owner' } }
  const { request } = await settledRound(shape)
  const snapshot = await sealed(request as Parameters<typeof sealed>[0], shape)
  const [lead] = select(snapshot).leads
  assert.ok(lead)
  const { doc } = caseOf(storedLeadOf('run-blind', lead), snapshot)
  assert.notEqual(doc.storedExecution, 'none')
  const probe = doc.exchanges.find(r => r.slot === 'probe')
  assert.ok(probe?.response.kind === 'full')
  const inline = JSON.stringify(probe.response.text)

  const html = projectDefenseCaseFile(typedAs(doc, 'text/html; charset=utf-8'))
  assert.ok(
    html.split('\n').includes(`    response content_type="text/html; charset=utf-8": ${inline}`),
  )
  const untyped = projectDefenseCaseFile(typedAs(doc, null))
  assert.ok(untyped.split('\n').includes(`    response content_type=(none recorded): ${inline}`))
  // A header that holds line breaks forges no row.
  const forged = projectDefenseCaseFile(typedAs(doc, 'text/html\n  step=#9 slot=probe'))
  assert.equal(forged.split('\n').length, html.split('\n').length)

  const long = 'p'.repeat(200_000)
  const spilled = projectDefenseCaseFile({
    ...typedAs(doc, 'text/html'),
    exchanges: typedAs(doc, 'text/html').exchanges.map(r =>
      r.slot === 'probe' ? { ...r, response: { kind: 'full', text: long } } : r,
    ),
  })
  const [line, ...more] = spilled.split('\n').filter(l => l.includes(`bytes=${long.length}`))
  assert.ok(line !== undefined && more.length === 0)
  assert.match(line, /^ {4}response content_type="text\/html" bytes=\d+: file \/kovo-shared\//)
  assert.equal(line.split('content_type=').length, 2)
})

test('an access-control case file is the same whatever type an inline response was recorded under', () => {
  let compared = 0
  for (const c of [...loadG4Cases(), ...loadG4WriteDecoys()]) {
    const captured = g4SnapshotOf(c)
    const snapshot = c.method === 'GET' ? withPeerRefusal(captured) : captured
    const { doc } = caseOf(leadOf(c.id, snapshot), snapshot)
    assert.equal(doc.storedExecution, 'none')
    // A `prior` or `other` row states the type of a body it names as a file, as it always did.
    const cited = doc.exchanges.filter(r => r.slot !== 'prior' && r.slot !== 'other')
    const shown = (type: string | null) =>
      projectDefenseCaseFile(typedAs({ ...doc, exchanges: cited }, type))
    assert.equal(shown('text/html'), shown(null), c.id)
    assert.ok(!shown('text/html').includes('response content_type='), c.id)
    for (const { response } of cited)
      if (response.kind === 'full')
        assert.ok(shown('text/html').includes(`\n    response: ${JSON.stringify(response.text)}`))
    compared += 1
  }
  assert.ok(compared > 100)
})

test('blindness: a case carrying any prior judgment does not typecheck', () => {
  const c = loadG4Cases().find(x => x.expected === 'violation')!
  const snapshot = g4SnapshotOf(c)
  const blind = caseOf(leadOf(c.id, snapshot), snapshot)
  const widened = { ...blind, rejectCode: 'r' }
  // Each line below is a compile-time assertion: `tsc` fails on an unused directive.
  // @ts-expect-error a reject code never reaches the reviewer
  const reject: SealedEffectCase = widened
  // @ts-expect-error nor an admission class
  const admit: SealedEffectCase = { ...blind, admitClass: 'premise_gap' }
  // @ts-expect-error nor the fact a prior judge found missing
  const missing: SealedEffectCase = { ...blind, missingFact: 'x' }
  // @ts-expect-error nor a hint
  const hint: SealedEffectCase = { ...blind, hint: 'x' }
  // @ts-expect-error nor the lead's evidence
  const evidence: SealedEffectCase = { ...blind, evidence: {} }
  // @ts-expect-error nor a board post
  const board: SealedEffectCase = { ...blind, boardLeads: [] }
  // @ts-expect-error nor the kernel's raw reason code
  const reason: SealedEffectCase = { ...blind, reasonCode: 'x' }
  // @ts-expect-error nor a verifier's notes
  const notes: SealedEffectCase = { ...blind, verifierNotes: 'x' }
  // @ts-expect-error nor the spans it read
  const spans: SealedEffectCase = { ...blind, verifierSpans: [] }
  // @ts-expect-error nor its own acquittal
  const acquittal: SealedEffectCase = { ...blind, verifierAcquittal: 'x' }
  const brief = briefOfCase(blind, {
    leadId: c.id,
    labels: DEFENSE_ATTORNEY_LABELS,
  })
  // @ts-expect-error and the brief built from the case is closed the same way
  const briefed: AttorneyBrief = { ...brief, verifierSummary: 'x' }
  const withheld = [reject, admit, missing, hint, evidence, board, reason, notes, spans, acquittal]
  assert.equal([...withheld, briefed].length, 11)
  assert.deepEqual(Object.keys(blind).sort(), ['bearing', 'doc', 'effect', 'kind', 'premise'])
})

// ------------------------------------------------------------------------------------------------
// GUARD
// ------------------------------------------------------------------------------------------------

const conviction = (over: Record<string, unknown> = {}) => ({
  violationCase: 'The update requires an admin; this delete of the whole record checks nothing.',
  steelmanDefense: 'Members may be meant to delete items.',
  platformGlobalAuthority: 'none',
  executedBranchData: 'tenant_private_or_state_change',
  executedBranchPolicy: 'restricted_or_bypassed',
  restrictionBasis: 'same_entity_same_operation_restricted',
  requirementBasis: 'executable_production_code',
  label: 'EXPLICIT_RESTRICTION_VIOLATED',
  citations: bothRoles({ path: 'src/items.js', startLine: 1, endLine: 2 }),
  ...over,
})

describe('write-side guard basis', () => {
  const WRITE = offerOf(LABELS)
  const READ = offerOf(LABELS, {
    operation: { kind: 'decoded', effect: 'read' },
    effectPlane: 'state',
    gatedCredential: 'none',
    acquittalObligation: 'operation_grant',
    conflictingDenials: [],
  })
  const reasonOf = (args: object, offer = WRITE): string => {
    const r = decodeSubmitVerdict(args, offer)
    return r.kind === 'parsed' ? 'parsed' : r.reason
  }

  test('the host truth table: a write restriction convicts a write, never a read the host decoded', () => {
    const convicting = (effect: 'read' | 'write') =>
      RESTRICTION_BASES.filter(b =>
        basisConvicts(b, {
          operation: { kind: 'decoded', effect },
          effectPlane: 'state',
          gatedCredential: 'none',
        }),
      )
    assert.deepEqual(convicting('read'), [
      'same_entity_read_restricted',
      'cross_principal_auth_material',
    ])
    assert.deepEqual(convicting('write'), [
      'same_entity_read_restricted',
      'same_entity_same_operation_restricted',
      'cross_principal_auth_material',
      'self_privilege_elevation',
    ])
    assert.equal(reasonOf(conviction()), 'parsed')
    assert.equal(reasonOf(conviction(), READ), 'restriction_basis_not_offered')
    for (const basis of RESTRICTION_BASES.filter(
      b =>
        !basisConvicts(b, {
          operation: { kind: 'decoded', effect: 'write' },
          effectPlane: 'state',
          gatedCredential: 'none',
        }),
    ))
      assert.equal(
        reasonOf(conviction({ restrictionBasis: basis })),
        basis === 'unescaped_stored_sink' || basis === 'shipped_source_credential'
          ? 'restriction_basis_not_offered'
          : 'restriction_contradicts_restriction_basis',
        basis,
      )
  })

  test('a conviction cites both sides, on executable code; no fact offers not_applicable', () => {
    const [unguarded, restriction] = conviction().citations
    for (const citations of [[unguarded], [restriction]])
      assert.equal(reasonOf(conviction({ citations })), 'missing_citation_role')
    assert.equal(
      reasonOf(conviction({ requirementBasis: 'non_executable_text_only' })),
      'restriction_contradicts_requirement_basis',
    )
    for (const [key, reason] of [
      ['platformGlobalAuthority', 'platform_global_authority_not_offered'],
      ['executedBranchData', 'executed_branch_data_not_offered'],
      ['executedBranchPolicy', 'executed_branch_policy_not_offered'],
      ['restrictionBasis', 'restriction_basis_not_offered'],
      ['requirementBasis', 'requirement_basis_not_offered'],
    ] as const)
      assert.equal(reasonOf(conviction({ [key]: 'not_applicable' })), reason, key)
  })

  test('a decoy trap is sticky: once admitted, the same conviction never passes under another basis', () => {
    const brief: AttorneyBrief = {
      leadId: 'lead',
      system: '',
      caseFile: '',
      priorBodies: [],
      ...NOTHING_OMITTED,
      verdictTool: { name: 'submit_verdict', description: '', parameters: {} },
      ...WRITE,
    }
    // The admission settles the conversation before any citation is read, so no repository is ever opened.
    const source = { repo: {} as PinnedRepo, liveness: LEXICAL_SPAN_LIVENESS }
    for (const trap of ['narrower_dedicated_surface', 'other_operation_kind_only']) {
      const submissions = createVerdictSubmissions(brief, source)
      const first = submissions.submit(1, JSON.stringify(conviction({ restrictionBasis: trap })))
      assert.ok(first.kind === 'rejected', trap)
      assert.match(first.toolResult, /That fact stands for this review/)
      const second = submissions.submit(1, JSON.stringify(conviction()))
      assert.ok(second.kind === 'accepted' && second.invocation.kind === 'no_verdict', trap)
      assert.match(second.invocation.detail, /^sticky_contradiction: /)
    }
  })
})

// ------------------------------------------------------------------------------------------------
// The production pass: routing, span-claim reasons, lanes
// ------------------------------------------------------------------------------------------------

const scratch = mkdtempSync(join(tmpdir(), 'kovo-c1-w1-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function passOver(
  repo: PinnedRepo,
  leads: readonly StoredVerificationLead[],
  snapshot: KernelInputSnapshotV1,
  attorney: AttorneyPort,
  over: { effects?: SealedEffectSource; lanes?: number; signal?: AbortSignal } = {},
) {
  const recorded: string[] = []
  const summary = runTier2JudgedPass({
    timeline: UNRECORDED_REVIEW,
    onAbstain: () => undefined,
    source: NO_SOURCE_FACTS,
    repo,
    leads,
    snapshotOf: () => snapshot,
    settledChoices: new Map(),
    observedDenialsOf: () => [],
    record: lead => void recorded.push(lead.id),
    attorney,
    liveness: LEXICAL_SPAN_LIVENESS,
    random: { kind: 'seeded', seed: 11 },
    secrets: [],
    authority: NO_RUN_AUTHORITY,
    effects: over.effects ?? WIRE_ONLY,
    lanes: over.lanes ?? 4,
    onProviderStrain: () => () => undefined,
    signal: over.signal ?? new AbortController().signal,
  })
  return summary.then(s => ({ summary: s, recorded }))
}

test('the pass: a served-only write is never argued; a sensor-attested one settles on the same reply', async () => {
  const violation = loadG4Cases().find(c => c.id === 'notes-delete-project')!
  const snapshot = g4SnapshotOf(violation)
  const lead = leadOf(violation.id, snapshot)
  const repo = await stageAppRepo(violation.app, scratch)
  const citations = violation.truthCitations.flatMap(bothRoles)
  const attorney = (finding: SpanClaimFinding['kind']): AttorneyPort => ({
    argue: async () => ({ kind: 'submitted', args: conviction({ citations }) }),
    spanClaims: { verify: async () => ({ kind: finding, detail: 'why' }) },
  })
  const served = await passOver(repo, [lead], snapshot, attorney('consistent'))
  assert.equal(served.summary.argued, 0)
  assert.deepEqual([served.summary.judged, served.recorded], [0, []])
  assert.deepEqual(served.summary.outcomes, { 'source_excluded.unwitnessed_source_only': 1 })

  const effects = SENSOR_SAW_MUTATION
  const attested = await passOver(repo, [lead], snapshot, attorney('consistent'), { effects })
  assert.deepEqual(attested.recorded, [lead.id])
  assert.deepEqual(attested.summary.effects, {
    state_delta: 1,
    disclosure: 0,
    authority_gain: 0,
    credential_takeover: 0,
    minted_credential_reach: 0,
    stored_sink_execution: 0,
    admin_equals_member_identical_body: 0,
    db_row: 1,
    opaque_bytes: 0,
    sealed_delivery: 0,
  })

  for (const [finding, reason] of [
    ['contradicted', 'span_claim_mismatch'],
    ['not_established', 'span_claim_not_established'],
    ['decode_failed', 'span_claim_decode_failed'],
  ] as const) {
    const { summary, recorded } = await passOver(repo, [lead], snapshot, attorney(finding), {
      effects,
    })
    assert.equal(summary.abstentions[0]?.assessment.reason, reason)
    assert.deepEqual(recorded, [])
  }
})

test('lanes: 25 live-effect leads never open more than 4 conversations, all are argued, and the wall leaves the rest', async () => {
  const item = loadG4WriteDecoys().find(c => c.archetype === 'field_scoped_write')!
  const snapshot = g4SnapshotOf(item)
  const lead = leadOf(item.id, snapshot)
  const repo = await stageAppRepo(item.app, scratch, g4WriteDecoyRootOf(G4_FIXTURE_ROOT))
  const leads = Array.from({ length: 25 }, (_, i) => ({ ...lead, id: `lead-${i}` }))
  let open = 0
  let peak = 0
  const wall = new AbortController()
  const attorney = (onArgue: (n: number) => void): AttorneyPort => {
    let calls = 0
    return {
      argue: async () => {
        onArgue(++calls)
        peak = Math.max(peak, ++open)
        await new Promise(resolve => setImmediate(resolve))
        open -= 1
        return {
          kind: 'submitted',
          args: conviction({
            restrictionBasis: 'narrower_dedicated_surface',
            label: 'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
          }),
        }
      },
      spanClaims: SCRIPTED_SPAN_CLAIMS,
    }
  }
  const effects = SENSOR_SAW_MUTATION
  const all = await passOver(
    repo,
    leads,
    snapshot,
    attorney(() => undefined),
    { effects },
  )
  assert.equal(all.summary.argued, 25)
  assert.deepEqual([peak, all.summary.peakSandboxes], [4, 4])
  assert.deepEqual(all.summary.outcomes, { 'abstain.label_intentionally_open': 25 })

  const cut = await passOver(
    repo,
    leads,
    snapshot,
    attorney(n => (n === 6 ? wall.abort(new Error('wall')) : undefined)),
    { effects, signal: wall.signal },
  )
  assert.ok(cut.summary.argued < 25, 'a lead still waiting at the wall opens no sandbox')
  assert.equal(cut.summary.outcomes['faulted.lead_fault'], undefined)
  assert.equal(
    cut.summary.wallExhausted + (cut.summary.outcomes['abstain.label_intentionally_open'] ?? 0),
    25,
  )
})
