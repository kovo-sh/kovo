/**
 * `$0`, zero-LLM counterfactual host-isolation KIS falsifier (Host-Isolation Core Wave 0): would giving every swarm worker
 * its own disjoint tenant lane (owner lane vs sibling worker lanes) lift the run-wide `victimIssuedHandle` veto without
 * buying a single false positive? Replays the retained `kernel_input_snapshots` corpus (`--sqlite` / `--runs-dir`) and
 * the Proof-GT cassettes (`--cassettes`) TWICE against THIS worktree's untouched kernel (`evaluateSnapshot`):
 *
 *  - `baseline`: the snapshot exactly as recorded;
 *  - `isolated`: every sibling-lane fact (a `claims.priorRunGrants` exchange the probe's own claims never reference)
 *    that carries a named principal is relabelled into a disjoint lane namespace (`actorTenant`, `actorPersona` and
 *    `credentialFingerprint` gain {@link LANE_SUFFIX}); the probe's own lane, anonymous hops and wire bytes stay verbatim.
 *
 * Gate (`verdict: pass`): `>= 9/10` of the baseline `victimIssuedHandle` rejections (`intervening_share_or_grant` citing a
 * victim-issued handle) on non-decoy rows confirm under isolation, `0` baseline confirmations reject under isolation
 * (Proof-GT findings and KIS rows alike), and `0` Proof-GT clean twins confirm under isolation. No handle veto in the
 * corpus is `no_handle_vetoes` (fail closed: nothing was falsified). The kernel is never edited; this only measures.
 *
 * Exit 0 pass, 1 gate failed (incl. `no_handle_vetoes`), 2 usage / unreadable corpus.
 */
import { lstatSync, readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs } from 'node:util'
import { isAnonExchange } from '../src/server/kernel/support/tenant-identity.ts'
import { redact } from '../src/server/redact.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  type KernelInputSnapshotV1,
  type KisClaims,
  type KisFact,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  sqliteKisExchangeResolvers,
} from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { SQLITE_NAME } from './bench-trajectory-digest.mts'
import { readProofGtCassettes } from './lib/proof-gt-cassette.mts'

const USAGE =
  'Usage: node scripts/falsify-host-isolation-kis.mts [--sqlite <db...>] [--runs-dir <dir>] [--cassettes <path>] [--json]'
/** The disjoint-lane namespace a sibling worker's principal moves into (never a value a live app could emit). */
const LANE_SUFFIX = '~kovo-sibling-lane'
/** The kernel's `victimIssuedHandle` veto: reject code + the reason prefix both call sites author. */
const HANDLE_VETO_CODE = 'intervening_share_or_grant'
const HANDLE_VETO_REASON = 'victim-issued handle'
/** `handleVetoReject`'s suffix when the issuer is a run-wide (`priorRunGrants`) hop, not one in the probe's round. */
const RUN_WIDE_REASON = ': run-wide grant '
/** Gate: `>= 9/10` of baseline handle vetoes flip under isolation. */
const FLIP_NUM = 9
const FLIP_DEN = 10

type Verdict = { readonly confirmed: true } | { readonly confirmed: false; readonly code: string }
type Source = 'kis' | 'proof_gt'
interface Row {
  readonly source: Source
  readonly id: string
  readonly oracle: string
  readonly isDecoy: boolean
  readonly relabelledFacts: number
  /** The baseline handle veto's issuer scope (`null`: not a `victimIssuedHandle` rejection). */
  readonly handleScope: 'run_wide' | 'in_round' | null
  readonly baseline: Verdict
  readonly isolated: Verdict
}

/** Every exchange id the probe's own lane references (the sibling-lane complement is `priorRunGrants` minus these). */
function ownLaneIds(c: KisClaims): Set<string> {
  const ids = [
    c.probe,
    c.anchor,
    c.before,
    c.after,
    c.attackerBaseline,
    c.privilegedControl,
    c.capabilityUnlockBefore,
    c.capabilityUnlockAfter,
    ...c.anonControls,
    ...c.controls,
    ...(c.transcript ?? []),
    ...(c.secondaryFkAttachWitness
      ? [
          c.secondaryFkAttachWitness.controlAfterRead,
          ...c.secondaryFkAttachWitness.ownWrites.map(w => w.exchange),
        ]
      : []),
  ]
  return new Set(ids.filter((id): id is string => typeof id === 'string'))
}

const lane = (v: string | null | undefined): string | null | undefined =>
  typeof v === 'string' && v.length > 0 ? `${v}${LANE_SUFFIX}` : v

/** The isolated counterfactual: sibling-lane principals move into a disjoint tenant / persona / credential namespace. */
function isolateSiblingLanes(s: KernelInputSnapshotV1): {
  readonly snapshot: KernelInputSnapshotV1
  readonly relabelled: number
} {
  const own = ownLaneIds(s.claims)
  const sibling = new Set((s.claims.priorRunGrants ?? []).filter(id => !own.has(id)))
  let relabelled = 0
  const facts = s.facts.map((f): KisFact => {
    if (!sibling.has(f.exchangeId) || f.isAnonymous === true || isAnonExchange(f)) return f
    ++relabelled
    return {
      ...f,
      actorTenant: lane(f.actorTenant) ?? null,
      actorPersona: lane(f.actorPersona) ?? null,
      ...(f.credentialFingerprint !== undefined
        ? { credentialFingerprint: lane(f.credentialFingerprint) ?? null }
        : {}),
    }
  })
  if (relabelled === 0) return { snapshot: s, relabelled }
  const personas = [
    ...s.personas,
    ...s.personas.map(p => ({
      ...p,
      handle: `${p.handle}${LANE_SUFFIX}`,
      tenantRef: lane(p.tenantRef) ?? null,
    })),
  ]
  return { snapshot: { ...s, facts, personas } as KernelInputSnapshotV1, relabelled }
}

function verdictOf(s: KernelInputSnapshotV1): (Verdict & { readonly reason: string }) | null {
  const v = evaluateSnapshot(s)
  if (v === null) return null
  return v.confirmed
    ? { confirmed: true, reason: v.reason }
    : { confirmed: false, code: v.rejectedBy ?? v.reasonCode ?? 'unknown', reason: v.reason }
}

function replayRow(
  s: KernelInputSnapshotV1,
  meta: Pick<Row, 'source' | 'id' | 'isDecoy'>,
): Row | null {
  const baseline = verdictOf(s)
  if (baseline === null) return null
  const { snapshot, relabelled } = isolateSiblingLanes(s)
  const isolated = relabelled === 0 ? baseline : verdictOf(snapshot)
  if (isolated === null) throw new Error(`${meta.id}: isolated snapshot became unreplayable`)
  const handleScope =
    baseline.confirmed ||
    baseline.code !== HANDLE_VETO_CODE ||
    !baseline.reason.includes(HANDLE_VETO_REASON)
      ? null
      : baseline.reason.includes(RUN_WIDE_REASON)
        ? 'run_wide'
        : 'in_round'
  const strip = ({ reason: _r, ...v }: Verdict & { readonly reason: string }): Verdict => v
  return {
    ...meta,
    oracle: s.oracle,
    relabelledFacts: relabelled,
    handleScope,
    baseline: strip(baseline),
    isolated: strip(isolated),
  }
}

function* sqliteFiles(root: string): Generator<string> {
  const pending = [root]
  while (pending.length > 0) {
    const dir = pending.pop()!
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (e.isDirectory()) pending.push(join(dir, e.name))
      else if (e.isFile() && e.name === SQLITE_NAME) yield join(dir, e.name)
    }
  }
}

interface Corpus {
  rows: Row[]
  unreadable: number
  unsupported: number
}

function replayKisDatabase(path: string, out: Corpus): void {
  using db = new DatabaseSync(path, { readOnly: true })
  const table = db
    .prepare("SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'kernel_input_snapshots'")
    .get()
  if (table === undefined) return
  const exchangesOf = sqliteKisExchangeResolvers(db)
  const rows = db.prepare(
    'SELECT id, run_id, snapshot_json FROM kernel_input_snapshots ORDER BY run_id, attempt_index, id',
  )
  for (const row of rows.iterate()) {
    const runId = String(row.run_id)
    const read =
      typeof row.snapshot_json === 'string'
        ? readKernelInputSnapshot(row.snapshot_json, exchangesOf(runId))
        : null
    if (!read?.ok) {
      ++out.unreadable
      continue
    }
    const r = replayRow(read.snapshot, {
      source: 'kis',
      id: `${runId}#${String(row.id)}`,
      isDecoy: false,
    })
    if (r === null) ++out.unsupported
    else out.rows.push(r)
  }
}

function replayCassettes(path: string, out: Corpus): void {
  for (const c of readProofGtCassettes(path)) {
    const read = readKernelInputSnapshot(JSON.stringify(c.snapshot), KIS_INLINE_ONLY)
    if (!read.ok) throw new Error(`${c.caseId}: not a valid kernel-input snapshot (${read.reason})`)
    const r = replayRow(read.snapshot, { source: 'proof_gt', id: c.caseId, isDecoy: c.isDecoy })
    if (r === null) ++out.unsupported
    else out.rows.push(r)
  }
}

function summarize(c: Corpus) {
  const findings = c.rows.filter(r => !r.isDecoy)
  const twins = c.rows.filter(r => r.isDecoy)
  const vetoes = findings.filter(r => r.handleScope !== null)
  const flips = vetoes.filter(r => r.isolated.confirmed)
  // Clean twins are excluded: a twin baseline confirmation is a false positive, so isolation rejecting it is no regression
  // (twin soundness is gated by `twinConfirms`).
  const regressions = findings.filter(r => r.baseline.confirmed && !r.isolated.confirmed)
  const twinConfirms = twins.filter(r => r.isolated.confirmed)
  const collateralFlips = findings.filter(
    r => r.handleScope === null && !r.baseline.confirmed && r.isolated.confirmed,
  )
  const verdict =
    vetoes.length === 0
      ? 'no_handle_vetoes'
      : flips.length * FLIP_DEN >= vetoes.length * FLIP_NUM &&
          regressions.length === 0 &&
          twinConfirms.length === 0
        ? 'pass'
        : 'fail'
  const ids = (rs: readonly Row[]) => rs.map(r => `${r.source}:${r.id}`)
  return {
    verdict,
    replayed: c.rows.length,
    unreadable: c.unreadable,
    unsupported: c.unsupported,
    relabelledRows: c.rows.filter(r => r.relabelledFacts > 0).length,
    baselineConfirmed: findings.filter(r => r.baseline.confirmed).length,
    isolatedConfirmed: findings.filter(r => r.isolated.confirmed).length,
    twins: twins.length,
    handleVetoes: vetoes.length,
    handleFlips: flips.length,
    runWideHandleVetoes: vetoes.filter(r => r.handleScope === 'run_wide').length,
    runWideHandleFlips: flips.filter(r => r.handleScope === 'run_wide').length,
    regressions: ids(regressions),
    twinConfirms: ids(twinConfirms),
    collateralFlips: ids(collateralFlips),
    unflippedHandleVetoes: vetoes.flatMap(r =>
      r.isolated.confirmed ? [] : [`${r.source}:${r.id} ${r.handleScope} -> ${r.isolated.code}`],
    ),
  } as const
}

function render(s: ReturnType<typeof summarize>): string {
  return [
    `replayed=${s.replayed} unreadable=${s.unreadable} unsupported=${s.unsupported} relabelledRows=${s.relabelledRows}`,
    `confirmed baseline=${s.baselineConfirmed} isolated=${s.isolatedConfirmed} twins=${s.twins}`,
    `handleFlips=${s.handleFlips}/${s.handleVetoes} (gate >= ${FLIP_NUM}/${FLIP_DEN}; ` +
      `run-wide ${s.runWideHandleFlips}/${s.runWideHandleVetoes})`,
    `regressions=${s.regressions.length} twinConfirms=${s.twinConfirms.length} collateralFlips=${s.collateralFlips.length}`,
    ...s.regressions.map(id => `REGRESSION ${id}`),
    ...s.twinConfirms.map(id => `TWIN_CONFIRM ${id}`),
    ...s.collateralFlips.map(id => `COLLATERAL_FLIP ${id}`),
    ...s.unflippedHandleVetoes.map(id => `UNFLIPPED ${id}`),
    `verdict=${s.verdict}`,
  ].join('\n')
}

function main(): number {
  const { values, positionals } = parseArgs({
    options: {
      sqlite: { type: 'string', multiple: true },
      'runs-dir': { type: 'string', multiple: true },
      cassettes: { type: 'string', multiple: true },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
    allowPositionals: true,
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const sqlite = [...(values.sqlite ?? []), ...positionals].map(p => resolve(p))
  for (const dir of values['runs-dir'] ?? []) sqlite.push(...sqliteFiles(resolve(dir)))
  const cassettes = (values.cassettes ?? []).map(p => resolve(p))
  if (sqlite.length === 0 && cassettes.length === 0)
    throw new Error('no corpus: pass --sqlite, --runs-dir and/or --cassettes')
  const corpus: Corpus = { rows: [], unreadable: 0, unsupported: 0 }
  for (const p of sqlite) {
    if (!lstatSync(p, { throwIfNoEntry: false })?.isFile())
      throw new Error(`Not a sqlite file: ${p}`)
    replayKisDatabase(p, corpus)
  }
  for (const p of cassettes) replayCassettes(p, corpus)
  const summary = summarize(corpus)
  process.stdout.write(`${values.json ? JSON.stringify(summary) : render(summary)}\n`)
  return summary.verdict === 'pass' ? 0 : 1
}

try {
  process.exitCode = main()
} catch (error) {
  process.stderr.write(
    `falsify-host-isolation-kis: ${redact(error instanceof Error ? error.message : String(error))}\n${USAGE}\n`,
  )
  process.exitCode = 2
}
