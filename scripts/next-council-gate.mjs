#!/usr/bin/env node
// @coord-callable: check council runway gate
/**
 * Next-council `$0` objective gate (`.agents/room-skills/next-council/SKILL.md` Step 1). Decides, with zero
 * LLM calls, whether the room pipelines the next recall architecture council (`PROPOSE_NEXT_COUNCIL`
 * + ranked top-3 slate), quietly refreshes warm-farm telemetry first (`REFRESH_DATA_FIRST`), or stays
 * 100% silent (`YIELD`). Never vibe-scheduled: every branch is a threshold on structured signals.
 *
 * Signals: `main-red.lock` (`resolveKovoStatePath('gate')`), `priorities.md` `## Plan C<N>` sections (coding councils, Wave-0 %), the
 * next-council ledger (proposals, deliberating councils, snoozes, last warm-farm sweep),
 * `recall-death-map.mjs` JSON (reject clusters, UB gaps, coverage, clean-twin FP),
 * `pool-scheduler.mjs status --json` (headless headroom; a failed live probe YIELDs
 * `pool_status_unavailable`), and
 * `parallel-pulse.sh --json` (`repeatPatchEscalations`). Pipeline full = `codingCouncils >= 3 ||
 * deliberatingCouncils >= 2` (`--max-coding-councils` / `--max-deliberating-councils`).
 * Diminishing returns (`RECOMMEND_TRAJECTORY_AUDIT`): completed-council recall snapshots plateau
 * (`--plateau-councils`, default 2) or complexity rises while recall stays flat -> the coordinator
 * runs `.agents/room-skills/trajectory-audit/SKILL.md` instead of another incremental seam council.
 * State: atomic JSON ledger `${KOVO_STATE_DIR:-~/.config/kovo}/next-council-ledger.json` (`--ledger`).
 * Bitter-Lesson feeder (`AUTO_BL_AUDIT`): `signals.blAuditCandidates` ranks unaudited/stale
 * `src/server/<subdir>` debt hotspots (`scripts/lib/bl-audit-debt.mts`, ledger `--bl-audit-ledger`); a
 * full pipeline with headroom >= 30% routes the top one to `@coordinator` (ephemeral Gemini audit subagent) instead of YIELD.
 * Cohort firewall: every death-map target (either source) is tunable only when `resolveLabelCohort` over the corpus
 * manifest (`--corpus-manifest`, default `scripts/lib/oss-corpus-manifest.mjs` path) says it is not held out (fail-closed).
 * Usage: [--json] [--ledger p] [--red-lock p] [--priorities p] [--death-map-json p | --runs-dir d] [--corpus-manifest p]
 *   [--pool-json p] [--pulse-json p] [--now iso] [--skip-telemetry-probe] [--plateau-councils n]
 *   [signal overrides...]
 *   | --record-proposal <json> | --snooze <topic> [--hours 24] | --mark-sweep <json>
 *   | --record-bl-audit <subdir> [--sha <sha>]   ([--bl-audit-ledger p] [--bl-audit-root d])
 * Exit: 0 ok (any action) | 1 bad input | 2 corrupt ledger / unreadable signal file.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, statSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { computeDelta } from './bug-hunt-gate.mjs'
import { readRedLock } from './lib/main-red-lock-ownership.mts'
import { classifyPairMember, PAIR_ROLES } from './lib/arena-pair-eligibility.mts'
import { autoBlAudit, collectBlAuditCandidates, recordBlAudit } from './lib/bl-audit-debt.mts'
import { fail, isObj, jsonObject } from './lib/fingerprint-ledger.mjs'
import { resolveKovoStateDir, resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import { DEFAULT_MANIFEST, loadManifest, resolveLabelCohort } from './lib/oss-corpus-manifest.mjs'
import {
  cmpStr,
  councilTrajectory,
  countCouncils,
  evaluateTrajectoryAudit,
  finiteOrNull,
  HOUR_MS,
  isoMs,
  loadLedger,
  nowIso,
  parsePrioritiesCouncilState,
  pruneSnoozes,
  recordProposal,
  round1,
  markSweep,
  snoozeTopic,
  TRAJECTORY_AUDIT_TOPIC,
} from './lib/next-council-ledger.mjs'
import { baseApp, homeNodeFor, loadWarmFarmTopology } from './lib/warm-farm-topology.mjs'
import { canonicalFleet } from './lib/warm-farm-topology.mjs'

export { countCouncils, parsePrioritiesCouncilState } from './lib/next-council-ledger.mjs'

export const SCHEMA = 'kovo.next-council-gate/v1'
/** The warm-farm certification fleet (operator config `KOVO_CANONICAL_APPS`; an empty fleet never certifies). */
export const CANONICAL_APPS = canonicalFleet()
export const CORE_VULN_CLASSES = Object.freeze([
  ...['authz', 'ssrf', 'ssti'],
  ...['sqli', 'file_upload', 'auth_state_machine'],
])
export const DEFAULT_THRESHOLDS = Object.freeze({
  maxCodingCouncils: 3,
  maxDeliberatingCouncils: 2,
  recallTargetPct: 80,
  minHeadroomPct: 25,
  maxSweepAgeHours: 24,
  maxCommitsSinceSweep: 20,
  minApps: 4,
  wave0CrossedPct: 70,
  rejectClusterMin: 5,
  rejectClusterMinApps: 2,
  lowRecallPct: 60,
  highCamPct: 75,
  lowConversionPct: 25,
  zeroClassMin: 2,
  maxNetLocDelta: 3000,
  /** Consecutive completed councils with non-increasing recallPct that recommend a trajectory audit. */
  plateauCouncils: 2,
  /** Headless headroom (%) at which a full council pipeline backfills BL audits (`AUTO_BL_AUDIT`). */
  minBlAuditHeadroomPct: 30,
})
/** Repo-relative trajectory-audit skill path: `.agents/room-skills/` wins when present, else `.agents/skills/`. */
export function resolveTrajectoryAuditSkill(root = fileURLToPath(new URL('..', import.meta.url))) {
  const roomSkill = '.agents/room-skills/trajectory-audit/SKILL.md'
  return existsSync(join(root, roomSkill)) ? roomSkill : '.agents/skills/trajectory-audit/SKILL.md'
}
export const TRAJECTORY_AUDIT_SKILL = resolveTrajectoryAuditSkill()
const TOP_N = 3
const LOC_WINDOW_COUNCILS = 3
const SCRIPTS_DIR = dirname(fileURLToPath(import.meta.url))
const STATE_DIR = resolveKovoStateDir()
// The red lock lives where merge-stream.sh writes it: `gate` never follows KOVO_STATE_DIR.
const GATE_DIR = resolveKovoStatePath('gate')

const ANTI_FP = Object.freeze({
  FUNNEL_CLIFF:
    'Unblock premises only; every new confirmation still clears the untouched kernel at 0 clean-twin FP.',
  BREADTH_CONVERSION_GAP:
    'Class lift must ship a vulnerable + clean-twin loopback pair; 0 FP on held-out twins before any flip.',
  ARCH_DEBT_TRIPWIRE:
    'Behavior-preserving simplification: parity corpus + clean twins must stay byte-identical.',
  RUNWAY_PIPELINING:
    'Read-only deliberation; any resulting stream is gated by the 0-FP clean-twin sweep.',
})

const sanitizeTopicPart = s =>
  String(s)
    .replace(/[^A-Za-z0-9_.:/-]/g, '_')
    .slice(0, 96)

// ---------------------------------------------------------------------------------------------
// Telemetry projection (death-map, pool, pulse)
// ---------------------------------------------------------------------------------------------

const ceilingOf = t => {
  const ub = finiteOrNull(t.ubCeiling)
  const gt = finiteOrNull(t.groundTruthCeiling)
  return ub === null && gt === null ? null : Math.max(ub ?? 0, gt ?? 0)
}

/**
 * Project a `kovo.recall-death-map/v1` report into gate signals. Held-out targets never feed triggers: a target is
 * tunable only when it is not firewalled AND the one fail-closed predicate (`resolveLabelCohort`) clears its label.
 */
export function deathMapSignals(report, manifest) {
  const targets = Array.isArray(report?.targets) ? report.targets.filter(isObj) : []
  // Explicit metadata (`pairRole` / `cohort` / pack markers) OR the `-twin`/`-clean` suffix marks a clean twin;
  // older reports omit both, so a manifest `clean_twin` cohort still identifies their declared controls.
  // Contradicting markers are `unknown`: excluded from recall and fail-closed for FP (never guessed as 0).
  const roleOf = t => {
    if (t.pairRole === PAIR_ROLES.cleanTwin || t.pairRole === PAIR_ROLES.unknown) return t.pairRole
    const declared = resolveLabelCohort(manifest, String(t.target)).cohort
    const cohort = t.cohort ?? (declared === PAIR_ROLES.cleanTwin ? declared : undefined)
    return classifyPairMember({ ...t, cohort, target: String(t.target) })
  }
  const live = targets.filter(t => roleOf(t) === PAIR_ROLES.target)
  const twins = targets.filter(t => roleOf(t) === PAIR_ROLES.cleanTwin)
  const tunable = live.filter(
    t => !t.firewalled && !resolveLabelCohort(manifest, String(t.target)).heldOut,
  )
  const clusters = new Map()
  for (const t of tunable) {
    for (const r of Array.isArray(t.top3Rejections) ? t.top3Rejections : []) {
      if (typeof r?.reasonCode !== 'string' || !finiteOrNull(r.count)) continue
      const c = clusters.get(r.reasonCode) ?? {
        reasonCode: r.reasonCode,
        total: 0,
        apps: new Set(),
      }
      c.total += r.count
      c.apps.add(baseApp(t.target))
      clusters.set(r.reasonCode, c)
    }
  }
  // Fleet recall sums tunable targets only; an uncohorted top-level `recallPct` is never trusted (fail closed).
  const withCeiling = tunable.filter(t => ceilingOf(t) !== null && ceilingOf(t) > 0)
  const ceilingSum = withCeiling.reduce((a, t) => a + ceilingOf(t), 0)
  const hitSum = withCeiling.reduce((a, t) => a + Math.min(t.confirmed ?? 0, ceilingOf(t)), 0)
  return {
    appsCovered: [...new Set(targets.map(t => baseApp(String(t.target).toLowerCase())))].sort(),
    ...cleanTwinFpOf(report, twins, targets.length - live.length - twins.length),
    recallPct: ceilingSum > 0 ? round1((100 * hitSum) / ceilingSum) : null,
    rejectionClusters: [...clusters.values()]
      .map(c => ({ reasonCode: c.reasonCode, total: c.total, apps: [...c.apps].sort() }))
      .sort((a, b) => b.total - a.total || cmpStr(a.reasonCode, b.reasonCode)),
    ubGaps: tunable
      .filter(t => ceilingOf(t) !== null && ceilingOf(t) > (t.confirmed ?? 0))
      .map(t => ({ app: baseApp(t.target), ceiling: ceilingOf(t), confirmed: t.confirmed ?? 0 })),
    camCompletionPct: finiteOrNull(report?.camCompletionPct),
    confirmationConversionPct: finiteOrNull(report?.confirmationConversionPct),
    confirmedByVulnClass: isObj(report?.confirmedByVulnClass) ? report.confirmedByVulnClass : null,
    generatedAt: isoMs(report?.generatedAt) === null ? null : report.generatedAt,
  }
}

/**
 * Clean-twin FP fails closed: a report `fp_safety` that is not `pass`, an unreadable twin count (null / non-finite /
 * negative), or an `unknown`-role cell leaves FP unestablished (`null`, flagged so the ledger never backfills 0).
 * A failed report's `fp_cells` are authoritative; otherwise any twin confirmation is counted, never dropped.
 */
function cleanTwinFpOf(report, twins, unknownCells) {
  const fpSafety = report?.fp_safety
  const fpCells = Array.isArray(fpSafety?.fp_cells) ? fpSafety.fp_cells.length : 0
  if (fpSafety?.status === 'fail' && fpCells > 0)
    return { cleanTwinFp: fpCells, cleanTwinFpUnavailable: false }
  const counts = twins.map(t => finiteOrNull(t.confirmed))
  const fp = counts.reduce((a, c) => a + (c !== null && c > 0 ? c : 0), 0)
  if (fp > 0) return { cleanTwinFp: fp, cleanTwinFpUnavailable: false }
  const established =
    unknownCells === 0 && counts.every(c => c !== null && c >= 0) && fpSafety?.status === 'pass'
  return established
    ? { cleanTwinFp: 0, cleanTwinFpUnavailable: false }
    : { cleanTwinFp: null, cleanTwinFpUnavailable: true }
}

/** Max effective free headroom (%) across online headless (non-interactive) pool nodes. */
export function headlessHeadroomPct(pool) {
  if (!isObj(pool) || !Array.isArray(pool.nodes)) return null
  const ratios = pool.nodes
    .filter(n => isObj(n) && n.online && !n.interactive)
    .map(n => finiteOrNull(n.headroom?.effectiveFreeRatio))
    .filter(v => v !== null)
  return ratios.length ? round1(Math.max(...ratios) * 100) : 0
}

/**
 * Consumed % of the weekly Claude quota from `pool-scheduler.mjs status --json`: an explicit
 * `claudeQuotaWeeklyPct` (consumed) wins, else `100 - usageQuota.weeklyPct` (pool reports remaining);
 * non-CLI `agy-usage-non-cli` snapshots never count. The next-council gate reports this as telemetry.
 */
export function claudeQuotaWeeklyUsedPct(pool) {
  if (!isObj(pool)) return null
  const used = finiteOrNull(pool.claudeQuotaWeeklyPct)
  if (used !== null) return used
  // Antigravity IDE snapshots track the IDE's own quota, not `claude` CLI sessions (pool-disk-quota.mjs).
  if (pool.usageQuota?.source === 'agy-usage-non-cli') return null
  const remaining = finiteOrNull(pool.usageQuota?.weeklyPct)
  return remaining === null ? null : round1(100 - remaining)
}

/** Net non-test LOC over the last 3 completed councils; a simplification pass resets the window. */
export function netLocAcrossCouncils(ledger) {
  const done = ledger.proposals
    .filter(p => p.status === 'completed')
    .sort((a, b) =>
      cmpStr(String(a.updatedAt ?? a.createdAt ?? ''), String(b.updatedAt ?? b.createdAt ?? '')),
    )
    .slice(-LOC_WINDOW_COUNCILS)
  if (done.some(p => p.simplificationPass === true)) return 0
  const deltas = done.map(p => finiteOrNull(p.netLocDelta)).filter(v => v !== null)
  return deltas.length ? deltas.reduce((a, b) => a + b, 0) : null
}

// ---------------------------------------------------------------------------------------------
// Pure evaluation
// ---------------------------------------------------------------------------------------------

function leaseStatusFor(candidate, s) {
  const activeText = (s.activePlanTitles ?? []).join(' \n ')
  const key = candidate.topic.split(':').slice(1).join(':')
  // Only coding councils hold file leases; read-only deliberation never blocks a cutover.
  const coding = s.codingCouncils ?? 0
  if (
    coding > 0 &&
    (candidate.trigger === 'ARCH_DEBT_TRIPWIRE' || (key && activeText.includes(key)))
  )
    return 'WAIT_FOR_CUTOVER'
  return coding === 0 ? 'SAFE_TO_CODE_NOW' : 'SAFE_TO_PLAN_NOW'
}

/** Slate titles by topic kind (`<kind>:<key>`). */
const TITLES = Object.freeze({
  reject: k => `Collapse the ${k} rejection wall`,
  conversion: k =>
    k === 'cam'
      ? 'Turn completed CAM coverage into kernel confirmations'
      : 'Convert upper-bound-confirmable cases into live confirmations',
  recall: () => 'Lift fleet recall floor across the warm farm',
  class: k => `First live ${k} confirmations across the fleet`,
  debt: k =>
    k === 'simplification-pass'
      ? 'Simplification pass over the last 3 councils'
      : `Systemic refactor of repeat-patched ${k}`,
  runway: () => 'Pipeline the next recall blueprint from the latest death-map',
})

/** Every candidate the signals support (pre-snooze); `trigger` names the objective rule it evidences. */
function candidatePool(s, t, fired) {
  const covered = (s.appsCovered ?? []).filter(a => CANONICAL_APPS.includes(a))
  const out = []
  const add = (trigger, topic, impact, evidence, targetApps = covered) => {
    const [kind, ...rest] = topic.split(':')
    const title = TITLES[kind](rest.join(':'))
    const impactScore = Math.min(100, Math.round(impact))
    out.push({ topic, title, impactScore, trigger, evidence, targetApps })
  }
  if (fired.FUNNEL_CLIFF) {
    for (const c of s.rejectionClusters ?? []) {
      if (c.total < t.rejectClusterMin || c.apps.length < t.rejectClusterMinApps) continue
      const ev = [`${c.reasonCode}: ${c.total} rejections across ${c.apps.length} apps`]
      const topic = `reject:${sanitizeTopicPart(c.reasonCode)}`
      add('FUNNEL_CLIFF', topic, 20 + 2 * c.total + 10 * c.apps.length, ev, c.apps)
    }
    const gaps = s.ubGaps ?? []
    if (gaps.length) {
      const gapTotal = gaps.reduce((a, g) => a + (g.ceiling - g.confirmed), 0)
      const ev = gaps.map(g => `${g.app}: ubCeiling ${g.ceiling} > confirmed ${g.confirmed}`)
      const apps = [...new Set(gaps.map(g => g.app))].sort()
      add('FUNNEL_CLIFF', 'conversion:ub-gap', 30 + 8 * gapTotal, ev, apps)
    }
    if (s.recallPct !== null && s.recallPct < t.lowRecallPct) {
      const ev = [`fleet recallPct ${s.recallPct} < ${t.lowRecallPct}`]
      add('FUNNEL_CLIFF', 'recall:fleet-floor', 30 + t.lowRecallPct - s.recallPct, ev)
    }
  }
  if (fired.BREADTH_CONVERSION_GAP) {
    const n = (s.zeroClasses ?? []).length
    for (const cls of s.zeroClasses ?? []) {
      add('BREADTH_CONVERSION_GAP', `class:${cls}`, 40 + 5 * n, [
        `${cls}: 0 live confirmations (${n} core classes at 0)`,
      ])
    }
    if (s.camGap) {
      const [cam, conv] = [s.camCompletionPct, s.confirmationConversionPct]
      const ev = [`CAM completion ${cam}% vs confirmation conversion ${conv}%`]
      add('BREADTH_CONVERSION_GAP', 'conversion:cam', cam - conv, ev)
    }
  }
  if (fired.ARCH_DEBT_TRIPWIRE) {
    for (const e of s.repeatPatchEscalations ?? []) {
      const file = String(e?.file ?? 'unknown')
      const reasons = Array.isArray(e?.reasons) ? e.reasons.map(String) : []
      const why = reasons.length ? ` (${reasons.join('; ')})` : ''
      const ev = [`ESCALATE ARCHITECTURE MOVE: ${file}${why}`]
      add('ARCH_DEBT_TRIPWIRE', `debt:${sanitizeTopicPart(file)}`, 35 + 5 * reasons.length, ev, [])
    }
    const over = (s.netLocDelta ?? 0) - t.maxNetLocDelta
    if (over > 0) {
      const ev = [`net non-test LOC +${s.netLocDelta} across last ${LOC_WINDOW_COUNCILS} councils`]
      add('ARCH_DEBT_TRIPWIRE', 'debt:simplification-pass', 30 + over / 100, ev, [])
    }
  }
  if (fired.RUNWAY_PIPELINING) {
    const ev = [
      `active council Wave 0 at ${s.activeWave0Pct}%, ${s.queuedBlueprints} queued blueprints`,
    ]
    add('RUNWAY_PIPELINING', 'runway:next-blueprint', 25, ev)
  }
  return out
}

/** Deterministic top-N slate: impact desc, then topic asc; snoozed topics are excluded. */
export function rankCouncilCandidates(
  candidates,
  { snoozedTopics = {}, nowMs, signals = {}, limit = TOP_N } = {},
) {
  const snoozed = topic => (isoMs(snoozedTopics[topic]) ?? 0) > nowMs
  return candidates
    .filter(c => !snoozed(c.topic) && c.evidence.length > 0)
    .sort((a, b) => b.impactScore - a.impactScore || cmpStr(a.topic, b.topic))
    .slice(0, limit)
    .map((c, i) => ({
      rank: i + 1,
      ...c,
      leaseStatus: leaseStatusFor(c, signals),
      antiFpNote: ANTI_FP[c.trigger],
    }))
}

/**
 * Pure gate. `signals` is the normalized projection of every input (see `collectSignals`); the action
 * branches strictly in the order YIELD -> REFRESH_DATA_FIRST -> RECOMMEND_TRAJECTORY_AUDIT ->
 * PROPOSE_NEXT_COUNCIL -> YIELD.
 */
export function evaluateNextCouncilGate(signals, thresholds = {}) {
  const t = { ...DEFAULT_THRESHOLDS, ...thresholds }
  const s = { ...signals }
  const nowMs = Date.parse(s.now)
  const base = { schema: SCHEMA, now: s.now }
  const coding = s.codingCouncils ?? 0
  const deliberating = s.deliberatingCouncils ?? 0
  const summary = {
    activeCouncils: coding + deliberating,
    codingCouncils: coding,
    deliberatingCouncils: deliberating,
    staleLaunchedCouncils: s.staleLaunchedCouncils ?? [],
    claudeQuotaWeeklyPct: finiteOrNull(s.claudeQuotaWeeklyPct),
    activeWave0Pct: s.activeWave0Pct ?? null,
    queuedBlueprints: s.queuedBlueprints ?? 0,
    headroomPct: s.headroomPct ?? null,
    recallPct: s.recallPct ?? null,
    cleanTwinFp: s.cleanTwinFp ?? null,
    appsCovered: (s.appsCovered ?? []).length,
    sweepAgeHours: s.sweepAgeHours ?? null,
    nonTestCommitsSinceSweep: s.nonTestCommitsSinceSweep ?? null,
    netLocDelta: s.netLocDelta ?? null,
    blAuditCandidates: s.blAuditCandidates ?? [],
  }
  const yieldOn = reason => ({ ...base, action: 'YIELD', reason, signals: summary, candidates: [] })
  if (s.redLock?.present)
    return { ...yieldOn('main_red_lock'), redLockReason: s.redLock.reason ?? null }
  // A failed live pool probe leaves headroom unknown, so fail closed.
  if (s.poolUnavailable) return yieldOn('pool_status_unavailable')
  const full = coding >= t.maxCodingCouncils || deliberating >= t.maxDeliberatingCouncils
  const blAuto =
    full && autoBlAudit(summary.blAuditCandidates, s.headroomPct, t.minBlAuditHeadroomPct)
  if (blAuto) return { ...yieldOn('council_pipeline_full'), action: 'AUTO_BL_AUDIT', ...blAuto }
  if (full) return yieldOn('council_pipeline_full')
  const covered = (s.appsCovered ?? []).filter(a => CANONICAL_APPS.includes(a))
  if (
    (s.recallPct ?? -1) >= t.recallTargetPct &&
    s.cleanTwinFp === 0 &&
    CANONICAL_APPS.length > 0 &&
    covered.length >= CANONICAL_APPS.length
  )
    return yieldOn('recall_target_met')
  if (s.headroomPct !== null && s.headroomPct !== undefined && s.headroomPct < t.minHeadroomPct)
    return yieldOn('low_cluster_headroom')

  const stale = []
  if (!s.hasTelemetry) stale.push('no_death_map_data')
  if (s.sweepAgeHours === null || s.sweepAgeHours === undefined) stale.push('sweep_age_unknown')
  else if (s.sweepAgeHours > t.maxSweepAgeHours) stale.push('sweep_age_exceeded')
  if ((s.nonTestCommitsSinceSweep ?? 0) > t.maxCommitsSinceSweep)
    stale.push('commits_since_sweep_exceeded')
  if (s.sweepShaUnreachable) stale.push('sweep_sha_unreachable')
  if (covered.length < t.minApps) stale.push('apps_covered_below_min')
  if (stale.length) {
    const missingApps = CANONICAL_APPS.filter(a => !covered.includes(a))
    const refreshApps = stale.some(r => r !== 'apps_covered_below_min')
      ? [...CANONICAL_APPS]
      : missingApps
    return {
      ...base,
      action: 'REFRESH_DATA_FIRST',
      reason: stale[0],
      staleReasons: stale,
      missingApps,
      refreshPlan: refreshApps.map(app => ({ app, node: s.homeNodes?.[app] ?? null })),
      signals: summary,
      candidates: [],
    }
  }

  const classes = isObj(s.confirmedByVulnClass) ? s.confirmedByVulnClass : null
  s.zeroClasses = classes ? CORE_VULN_CLASSES.filter(c => !(finiteOrNull(classes[c]) > 0)) : []
  s.camGap =
    finiteOrNull(s.camCompletionPct) !== null &&
    finiteOrNull(s.confirmationConversionPct) !== null &&
    s.camCompletionPct >= t.highCamPct &&
    s.confirmationConversionPct < t.lowConversionPct
  const fired = {
    RUNWAY_PIPELINING:
      (s.activeWave0Pct ?? -1) >= t.wave0CrossedPct && (s.queuedBlueprints ?? 0) === 0,
    FUNNEL_CLIFF:
      (s.rejectionClusters ?? []).some(
        c => c.total >= t.rejectClusterMin && c.apps.length >= t.rejectClusterMinApps,
      ) ||
      (s.ubGaps ?? []).length > 0 ||
      (s.recallPct !== null && s.recallPct !== undefined && s.recallPct < t.lowRecallPct),
    BREADTH_CONVERSION_GAP: s.camGap || s.zeroClasses.length >= t.zeroClassMin,
    ARCH_DEBT_TRIPWIRE:
      (s.repeatPatchEscalations ?? []).length > 0 || (s.netLocDelta ?? 0) > t.maxNetLocDelta,
  }
  if (s.zeroClasses.length < t.zeroClassMin) s.zeroClasses = []
  const all = candidatePool(s, t, fired)
  const snoozedTopics = s.snoozedTopics ?? {}
  const trajectoryAudit = evaluateTrajectoryAudit({
    trajectory: s.councilTrajectory,
    plateauCouncils: t.plateauCouncils,
    recallPct: s.recallPct ?? null,
    netLocDelta: s.netLocDelta ?? null,
    archDebt: fired.ARCH_DEBT_TRIPWIRE,
    confirmedByVulnClass: classes,
    nonAuthzClasses: CORE_VULN_CLASSES.filter(c => c !== 'authz'),
    snoozeUntil: snoozedTopics[TRAJECTORY_AUDIT_TOPIC] ?? null,
    nowMs,
  })
  const candidates = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s })
  const live = rankCouncilCandidates(all, { snoozedTopics, nowMs, signals: s, limit: Infinity })
  // A trigger fires only while it still has a non-snoozed candidate; runway pipelines any live topic.
  const triggers = Object.keys(fired).filter(
    k =>
      fired[k] && (k === 'RUNWAY_PIPELINING' ? live.length > 0 : live.some(c => c.trigger === k)),
  )
  const snoozed = [...new Set([...all.map(c => c.topic), TRAJECTORY_AUDIT_TOPIC])]
    .filter(tp => (isoMs(snoozedTopics[tp]) ?? 0) > nowMs)
    .sort()
  if (trajectoryAudit.recommended)
    return {
      ...base,
      action: 'RECOMMEND_TRAJECTORY_AUDIT',
      reason: trajectoryAudit.reasons[0],
      skill: TRAJECTORY_AUDIT_SKILL,
      instruction: `Run ${TRAJECTORY_AUDIT_SKILL}; hold incremental seam councils (candidates are context only).`,
      trajectoryAudit,
      triggers,
      candidates,
      snoozedTopics: snoozed,
      signals: summary,
    }
  if (!triggers.length)
    return { ...yieldOn('no_triggers_fired'), snoozedTopics: snoozed, trajectoryAudit }
  return {
    ...base,
    action: 'PROPOSE_NEXT_COUNCIL',
    reason: triggers[0],
    triggers,
    candidates,
    snoozedTopics: snoozed,
    signals: summary,
    trajectoryAudit,
  }
}

// ---------------------------------------------------------------------------------------------
// IO collection
// ---------------------------------------------------------------------------------------------

function readJsonFile(path, flag) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw fail(`${flag}: cannot read JSON ${path} (${err.message})`, 2)
  }
}

/** Live pool probe with a short timeout; unavailability is reported, never silently treated as headroom. */
function probePool(probeErrors) {
  const script = join(SCRIPTS_DIR, 'pool-scheduler.mjs')
  try {
    const out = execFileSync(
      process.execPath,
      [script, 'status', '--json', '--ssh-timeout-ms', '1500'],
      {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        timeout: 6000,
      },
    )
    return JSON.parse(out)
  } catch (err) {
    probeErrors.push(`pool_status_unavailable:${err.code ?? 'error'}`)
    return null
  }
}

async function loadDeathMap(o, sources) {
  if (o.deathMapJson) {
    sources.deathMap = 'json'
    return { report: readJsonFile(o.deathMapJson, '--death-map-json'), mtimeMs: null }
  }
  if (!o.runsDir || o.skipProbe) return { report: null, mtimeMs: null }
  const { buildReport, discoverSqlite } = await import('./recall-death-map.mjs')
  const { found } = discoverSqlite(resolve(o.runsDir))
  if (!found.length) {
    sources.deathMap = 'runs-dir-empty'
    return { report: null, mtimeMs: null }
  }
  sources.deathMap = 'runs-dir'
  const mtimeMs = Math.max(...found.map(f => statSync(f.path).mtimeMs))
  const report = await buildReport({ runsDir: o.runsDir, corpusManifest: o.corpusManifestPath })
  return { report, mtimeMs }
}

/** Council load signals; a `--coding-councils` override wins over the counted coding councils. */
function councilLoad(ov, counted) {
  return { ...counted, codingCouncils: ov.codingCouncils ?? counted.codingCouncils }
}

/** Gather every gate input from host state; overrides (`o.overrides`) win for hermetic tests. */
export async function collectSignals(o) {
  const now = nowIso(o.now)
  const nowMs = Date.parse(now)
  const sources = { deathMap: 'none', pool: 'none', pulse: 'none', priorities: 'none' }
  const probeErrors = []
  const redLockText = readRedLock(o.redLockPath)?.text ?? null
  const redLock =
    redLockText !== null
      ? { present: true, reason: redLockText.split('\n')[0].trim().slice(0, 200) || null }
      : { present: false, reason: null }
  if (redLock.present) return { now, redLock, sources, probeErrors }
  const ledger = loadLedger(o.ledgerPath)
  let prioritiesText = ''
  if (existsSync(o.prioritiesPath)) {
    prioritiesText = readFileSync(o.prioritiesPath, 'utf8')
    sources.priorities = 'file'
  }
  const pri = parsePrioritiesCouncilState(prioritiesText)
  const { report, mtimeMs } = await loadDeathMap(o, sources)
  const dm = report ? deathMapSignals(report, loadManifest(o.corpusManifestPath)) : null
  let pool = null
  if (o.poolJson) {
    pool = readJsonFile(o.poolJson, '--pool-json')
    sources.pool = 'json'
  } else if (!o.skipProbe) {
    pool = probePool(probeErrors)
    sources.pool = pool ? 'live' : 'unavailable'
  }
  let pulse = null
  if (o.pulseJson) {
    pulse = readJsonFile(o.pulseJson, '--pulse-json')
    sources.pulse = 'json'
  }
  const sweepCandidates = [isoMs(ledger.lastSweepAt), isoMs(dm?.generatedAt), mtimeMs].filter(
    v => v !== null,
  )
  const sweepMs = sweepCandidates.length ? Math.max(...sweepCandidates) : null
  let commits = null
  let sweepShaUnreachable = false
  if (o.overrides.nonTestCommitsSinceSweep === undefined && ledger.lastSweepSha) {
    try {
      commits = computeDelta(o.repo, ledger.lastSweepSha).nonTestCommits
    } catch (err) {
      sweepShaUnreachable = true
      probeErrors.push(`sweep_sha_unreachable:${err.exitCode ?? 'error'}`)
    }
  }
  const apps = [...new Set([...(dm?.appsCovered ?? []), ...ledger.appsCovered])].sort()
  const pick = (a, b) => (a !== null && a !== undefined ? a : (b ?? null))
  const topology = loadWarmFarmTopology()
  const ov = o.overrides
  return {
    now,
    redLock,
    ...councilLoad(ov, countCouncils(pri, ledger, nowMs)),
    poolUnavailable: sources.pool === 'unavailable',
    claudeQuotaWeeklyPct: claudeQuotaWeeklyUsedPct(pool),
    activePlanTitles: pri.plans.filter(p => !p.complete).map(p => `${p.id} ${p.title}`),
    activeWave0Pct: pri.activeWave0Pct,
    queuedBlueprints: pri.queuedBlueprints,
    headroomPct: headlessHeadroomPct(pool),
    hasTelemetry: dm !== null || ledger.lastSweepAt !== null,
    sweepAgeHours: sweepMs === null ? null : round1((nowMs - sweepMs) / HOUR_MS),
    nonTestCommitsSinceSweep: ov.nonTestCommitsSinceSweep ?? commits,
    sweepShaUnreachable,
    appsCovered: apps,
    // A loaded death map owns both recall and FP safety, including unknown values.
    recallPct: dm ? dm.recallPct : finiteOrNull(ledger.recallPct),
    // An unestablished death-map clean-twin FP stays null: never backfilled from the ledger (fail closed).
    cleanTwinFp: dm?.cleanTwinFpUnavailable
      ? null
      : pick(dm?.cleanTwinFp, finiteOrNull(ledger.cleanTwinFp)),
    rejectionClusters: dm?.rejectionClusters ?? [],
    ubGaps: dm?.ubGaps ?? [],
    camCompletionPct: pick(dm?.camCompletionPct, finiteOrNull(ledger.camCompletionPct)),
    confirmationConversionPct: pick(
      dm?.confirmationConversionPct,
      finiteOrNull(ledger.confirmationConversionPct),
    ),
    confirmedByVulnClass:
      dm?.confirmedByVulnClass ??
      (isObj(ledger.confirmedByVulnClass) ? ledger.confirmedByVulnClass : null),
    repeatPatchEscalations: Array.isArray(pulse?.repeatPatchEscalations)
      ? pulse.repeatPatchEscalations
      : [],
    netLocDelta: netLocAcrossCouncils(ledger),
    councilTrajectory: councilTrajectory(ledger),
    snoozedTopics: pruneSnoozes(ledger.snoozedTopics, nowMs),
    blAuditCandidates: collectBlAuditCandidates({ ...o.blAudit, probeErrors }),
    // Operator-pinned home node, else null: that app is placed at sweep time by warm-farm-placement's anyNode
    // peak-RSS lease (rendered `app@any_node`), never by a static home.
    homeNodes: Object.fromEntries(CANONICAL_APPS.map(a => [a, homeNodeFor(topology, a)])),
    sources,
    probeErrors,
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

export function renderSummary(r) {
  const lines = [`next-council-gate: ${r.action} (${r.reason})`]
  if (r.action === 'REFRESH_DATA_FIRST') {
    lines.push(`  stale: ${r.staleReasons.join(', ')}`)
    lines.push(`  refresh: ${r.refreshPlan.map(p => `${p.app}@${p.node ?? 'any_node'}`).join(' ')}`)
  }
  const staleLaunched = r.signals?.staleLaunchedCouncils ?? []
  if (staleLaunched.length)
    lines.push(`  stale launched (not in priorities.md): ${staleLaunched.join(' ')}`)
  if (r.action === 'AUTO_BL_AUDIT')
    lines.push(`  bl-audit: src/server/${r.recommendedCluster} -> ${r.researchRoom}`)
  if (r.action === 'RECOMMEND_TRAJECTORY_AUDIT')
    lines.push(`  trajectory-audit: ${r.trajectoryAudit.reasons.join(', ')} -> ${r.instruction}`)
  for (const c of r.candidates ?? []) {
    lines.push(
      `  #${c.rank} [${c.impactScore}] ${c.topic} — ${c.title} (${c.trigger}, ${c.leaseStatus})`,
    )
    for (const e of c.evidence.slice(0, 3)) lines.push(`      · ${e}`)
  }
  return lines.join('\n')
}

function numFlag(raw, flag, { min = 0, int = true } = {}) {
  if (raw === undefined) return undefined
  const n = Number(raw)
  if (!Number.isFinite(n) || (int && !Number.isInteger(n)) || n < min)
    throw fail(`${flag} must be ${int ? 'an integer' : 'a number'} >= ${min}`)
  return n
}

const MUTATION_FLAGS = ['record-proposal', 'snooze', 'mark-sweep', 'record-bl-audit']
const OPTIONS = {
  json: { type: 'boolean', default: false },
  ledger: { type: 'string', default: join(STATE_DIR, 'next-council-ledger.json') },
  'red-lock': { type: 'string', default: join(GATE_DIR, 'main-red.lock') },
  priorities: { type: 'string', default: join(STATE_DIR, 'priorities.md') },
  'death-map-json': { type: 'string' },
  'runs-dir': { type: 'string' },
  'corpus-manifest': { type: 'string', default: DEFAULT_MANIFEST },
  'pool-json': { type: 'string' },
  'pulse-json': { type: 'string' },
  now: { type: 'string' },
  'skip-telemetry-probe': { type: 'boolean', default: false },
  'non-test-commits-since-sweep': { type: 'string' },
  'coding-councils': { type: 'string' },
  'max-coding-councils': { type: 'string' },
  'max-deliberating-councils': { type: 'string' },
  'max-sweep-age-hours': { type: 'string' },
  'max-commits-since-sweep': { type: 'string' },
  'min-apps': { type: 'string' },
  'plateau-councils': { type: 'string' },
  'record-proposal': { type: 'string' },
  snooze: { type: 'string' },
  hours: { type: 'string', default: '24' },
  'mark-sweep': { type: 'string' },
  'record-bl-audit': { type: 'string' },
  sha: { type: 'string' },
  'bl-audit-ledger': { type: 'string', default: join(STATE_DIR, 'bl-audit-ledger.json') },
  'bl-audit-root': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
}

export async function main(argv = process.argv.slice(2), out = s => process.stdout.write(s)) {
  try {
    const { values: v } = parseArgs({ args: argv, options: OPTIONS, strict: true })
    if (v.help) {
      out(`${readFileSync(fileURLToPath(import.meta.url), 'utf8').split('*/')[0]}*/\n`)
      return 0
    }
    const ledgerPath = resolve(v.ledger)
    const mutations = MUTATION_FLAGS.filter(k => v[k] !== undefined)
    const blAudit = { repo: process.cwd(), ledgerPath: resolve(v['bl-audit-ledger']) }
    if (mutations.length > 1) throw fail(`--${mutations.join(' / --')} are mutually exclusive`)
    let result
    if (v['record-proposal'] !== undefined) {
      const proposal = jsonObject(v['record-proposal'], '--record-proposal')
      result = recordProposal({ ledgerPath, proposal, now: v.now })
    } else if (v.snooze !== undefined) {
      const hours = numFlag(v.hours, '--hours', { min: 0, int: false })
      result = snoozeTopic({ ledgerPath, topic: v.snooze, hours, now: v.now })
    } else if (v['mark-sweep'] !== undefined) {
      const sweep = jsonObject(v['mark-sweep'], '--mark-sweep')
      result = markSweep({ ledgerPath, sweep, now: v.now })
    } else if (v['record-bl-audit'] !== undefined) {
      const at = { ...blAudit, now: nowIso(v.now), sha: v.sha }
      result = recordBlAudit({ ...at, subdir: v['record-bl-audit'] })
    } else {
      const num = (flag, o) => numFlag(v[flag], `--${flag}`, o)
      const overrides = {
        nonTestCommitsSinceSweep: num('non-test-commits-since-sweep'),
        codingCouncils: num('coding-councils'),
      }
      const thresholds = Object.fromEntries(
        Object.entries({
          maxSweepAgeHours: num('max-sweep-age-hours', { int: false }),
          maxCommitsSinceSweep: num('max-commits-since-sweep'),
          minApps: num('min-apps'),
          plateauCouncils: num('plateau-councils', { min: 2 }),
          maxCodingCouncils: num('max-coding-councils', { min: 1 }),
          maxDeliberatingCouncils: num('max-deliberating-councils', { min: 1 }),
        }).filter(([, n]) => n !== undefined),
      )
      const opt = p => (p === undefined ? undefined : resolve(p))
      const signals = await collectSignals({
        now: v.now,
        repo: process.cwd(),
        ledgerPath,
        redLockPath: resolve(v['red-lock']),
        prioritiesPath: resolve(v.priorities),
        deathMapJson: opt(v['death-map-json']),
        runsDir: opt(v['runs-dir']),
        corpusManifestPath: resolve(v['corpus-manifest']),
        poolJson: opt(v['pool-json']),
        pulseJson: opt(v['pulse-json']),
        skipProbe: v['skip-telemetry-probe'],
        blAudit: { ...blAudit, root: resolve(v['bl-audit-root'] ?? join('src', 'server')) },
        overrides,
      })
      result = {
        ...evaluateNextCouncilGate(signals, thresholds),
        sources: signals.sources,
        probeErrors: signals.probeErrors,
        ledger: ledgerPath,
      }
      if (!v.json) {
        out(`${renderSummary(result)}\n`)
        return 0
      }
    }
    out(`${JSON.stringify(result)}\n`)
    return 0
  } catch (err) {
    process.stderr.write(`next-council-gate: ${err.message}\n`)
    return err.exitCode ?? (String(err.code).startsWith('ERR_PARSE_ARGS') ? 1 : 2)
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().then(code => {
    process.exitCode = code
  })
}
