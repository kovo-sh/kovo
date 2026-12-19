/**
 * Real-world recall for `~/runs/kovo-north-star.md` (rendered by `scripts/sync-priorities.mjs`): blind aggregates from
 * the death-map / `recall-cliff-detector.mts` Stage 0–6 funnel plus the live org-bench scoreboard headline
 * (Foundry `scripts/org-bench-scoreboard.mjs` `<pino-facts>` line), spliced into `<pino-facts>` and Section 1.
 * On a coordinator host whose local scoreboard is absent or empty, `KOVO_NORTH_STAR_SCOREBOARD_HOST=<ssh host>` reads
 * the farm host's `~/runs/org-bench-scoreboard.md` read-only (`ssh -o BatchMode=yes … cat`) under a hard wall-clock
 * timeout; a failure renders an explicit note, never a stale or guessed number.
 * The `$0` Gate-0 Proof-GT ceiling (newest of `~/runs/proof-gt-latest.json` and Foundry's `proof-gt-org-bench`
 * `scorecard.md` run dirs) renders beside the live org-bench Exact with the Live/Gate-0 conversion ratio, so a
 * discovery/adoption gap (Stages 1–4) is never hidden behind the kernel ceiling (Stage 5). The ratio only divides
 * matched cohorts (`benchmark-cohort-integrity.mts`): a live/Gate-0 app-count mismatch renders
 * `unavailable (incompatible cohorts)`, and Gate-0 decoys split into explicit clean-twin rejections vs unresolved ones.
 */
import { execFile } from 'node:child_process'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { basename, join } from 'node:path'
import { readRecallFunnelSnapshot, renderRecallFunnelLines } from '../recall-cliff-detector.mts'
import {
  decoyDispositions,
  decoyDispositionsOfJson,
  matchedCohortConversion,
  renderCohortConversion,
  renderDecoyDispositions,
} from './benchmark-cohort-integrity.mts'
import type { DecoyDispositions } from './benchmark-cohort-integrity.mts'

// Real-world recall North Star: 10x the strict-0-FP org-bench baseline (8/280 = 2.9%).
const RECALL_GOAL_PCT = 29
const RECALL_MD_BYTES = 4 * 1024 * 1024
/** Remote scoreboard read: hard wall clock (the board refresh never hangs on an unreachable farm host). */
const SCOREBOARD_SSH_TIMEOUT_MS = 2_000
const ZERO_DAY_HEADING = '## 1. North Star — Kovo-Confirmed Zero-Days'
export const ORG_BENCH_SCOREBOARD = 'org-bench-scoreboard.md'
export const GATE0_LATEST = 'proof-gt-latest.json'
/**
 * PROOF-GT-10X-RESET d: the canonical `proof-gt-latest.json` is a full / rep12 cohort (>= 12 apps). A partial micro-loop
 * slice written over it never becomes the North Star ceiling: the next-newest full summary wins (else `invalid`), so a
 * 3-app slice is never mixed into a 12- or 45-app denominator. Slices belong in `proof-gt-micro-latest.json`.
 */
const GATE0_CANONICAL_MIN_APPS = 12
const GATE0_DIR = /^proof-gt-/
const GATE0_SCORECARD = 'scorecard.md'
export const SCOREBOARD_HOST_ENV = 'KOVO_NORTH_STAR_SCOREBOARD_HOST'
const SSH_HOST = /^[A-Za-z0-9_][A-Za-z0-9_.@-]*$/
const STAGE_CELL = /^Stage (?:\d|4\/5) [a-z]+(?:-[a-z]+)*(?: \([a-z ]+\))?$/
// The hand-written death map's Section 1 rows: `| 1. Unreachable in lab | 1 | … |`, closed by `| **Total** | **280** |`.
const NUMBERED_STAGE_CELL = /^([0-6])\. [A-Z][a-z]*(?:,? [a-z]+)*$/
const FUNNEL_HEAD = /^\| Stage \| (?:All )?Bugs \|/
const CANARY_ROW = /^\| Canary-10 [^|]*\| [^|]*?(\d+)\/(\d+) exact · (\d+) decoy FP/m
// The scoreboard producer's first line: `<pino-facts>N org-bench apps · C completed · Exact X/Y (Z%)… · D Decoy FP · …`.
const SCOREBOARD_FACTS =
  /^<pino-facts>(\d+) org-bench apps · (\d+) completed · Exact (\d+)\/(\d+)(?: \([\d.]+%\))?(?: · [^·]*)*? · (\d+) Decoy FP · /
const pct1 = (n: number, d: number) => (d ? `${((100 * n) / d).toFixed(1)}%` : 'n/a')
const cells = (line: string) => line.split('|').map(c => c.trim())

type Stage = { name: string; bugs: number }
type Funnel = { total: number; confirmed: number; stages: Stage[] }
export type RealWorldRecall = { source: string } & (Funnel | { error: string })
export type OrgBenchRecall =
  | { kind: 'absent' }
  | { kind: 'invalid'; source: string; reason: string }
  | {
      kind: 'ok'
      source: string
      apps: number
      completed: number
      exact: number
      expected: number
      decoyFp: number
    }

/** The `$0` Gate-0 Proof-GT ceiling: PROVABLE_0FP findings over all main-recall findings (decoys excluded). */
export type Gate0Ceiling =
  | { kind: 'absent' }
  | { kind: 'invalid'; source: string; reason: string }
  | {
      kind: 'ok'
      source: string
      provable0fp: number
      totalFindings: number
      ceilingPct: number
      fpP0: number
      appCount: number
      updatedAt: string | null
      /** Explicit clean-twin rejections vs unresolved decoy dispositions (`unreported` when the summary has none). */
      decoys: Extract<DecoyDispositions, { kind: 'unreported' | 'ok' }>
    }

/**
 * Blind-safe aggregates from the one Stage 0–6 funnel table only (never per-target rows): the recall-cliff-detector
 * `| Stage | Bugs |` table, or the death map's `| Stage | All Bugs | … |` Stages (0)1–6 table with its `**Total**` row.
 */
function parseRecallFunnel(text: string): Funnel {
  const lines = text.split('\n')
  const at = lines.flatMap((l, i) => (FUNNEL_HEAD.test(l) ? [i] : []))
  if (at.length !== 1) throw new Error(`${at.length} Stage 0–6 funnel tables (expected 1)`)
  if (text.includes('discovery truncated')) throw new Error('death-map discovery truncated')
  const numbered = !lines[at[0]].startsWith('| Stage | Bugs |')
  const stages: Stage[] = []
  let confirmed: number | undefined
  let footer: number | undefined
  for (const line of lines.slice(at[0] + 2)) {
    if (!line.startsWith('|')) break
    const [, name = '', bugs = ''] = cells(line)
    if (footer !== undefined) throw new Error('funnel row after its total')
    if (numbered && name === '**Total**' && /^\*\*\d+\*\*$/.test(bugs)) {
      footer = Number(bugs.slice(2, -2))
      continue
    }
    const stage = numbered ? NUMBERED_STAGE_CELL.exec(name)?.[1] : STAGE_CELL.test(name) && name[6]
    const prev = numbered && stages.length ? stages[stages.length - 1].name[0] : '/' // numbered stages ascend
    if (!stage || stage <= prev || !/^\d+$/.test(bugs)) throw new Error('malformed funnel row')
    stages.push({ name, bugs: Number(bugs) })
    if (stage === '6') confirmed = Number(bugs)
  }
  const total = stages.reduce((n, s) => n + s.bugs, 0)
  const header = numbered ? null : /missed \d+ of (\d+) bug/.exec(text)
  if (confirmed === undefined || !total) throw new Error('funnel has no Stage 6 row or no bugs')
  if (numbered && footer === undefined) throw new Error('funnel has no Total row')
  if ((footer ?? Number(header?.[1] ?? total)) !== total)
    throw new Error('funnel rows disagree with its total')
  return { total, confirmed, stages }
}

/** The newer of the death-map Markdown and the funnel snapshot; `null` (board untouched) when both are absent. */
export function readRealWorldRecall(
  deathMap: string,
  snapshotPath: string,
): RealWorldRecall | null {
  const mtime = (p: string) => (existsSync(p) ? statSync(p).mtimeMs : -1)
  if (mtime(deathMap) < 0 && mtime(snapshotPath) < 0) return null
  const source = mtime(deathMap) >= mtime(snapshotPath) ? deathMap : snapshotPath
  try {
    if (source === snapshotPath) {
      const read = readRecallFunnelSnapshot(snapshotPath)
      if (read.kind !== 'ok') throw new Error(read.kind === 'invalid' ? read.reason : 'absent')
      return { source, ...parseRecallFunnel(renderRecallFunnelLines(read).join('\n')) }
    }
    if (statSync(source).size > RECALL_MD_BYTES) throw new Error(`exceeds ${RECALL_MD_BYTES} bytes`)
    return { source, ...parseRecallFunnel(readFileSync(source, 'utf8')) }
  } catch (err) {
    return { source, error: err instanceof Error ? err.message : String(err) }
  }
}

function parseScoreboard(source: string, text: string): OrgBenchRecall {
  const m = SCOREBOARD_FACTS.exec(text.split('\n', 1)[0])
  if (!m) return { kind: 'invalid', source, reason: 'no org-bench <pino-facts> headline' }
  const [apps, completed, exact, expected, decoyFp] = m.slice(1).map(Number)
  return { kind: 'ok', source, apps, completed, exact, expected, decoyFp }
}

function sshCat(
  host: string,
  path: string,
): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
  const args = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=2', host, 'cat', path]
  return new Promise(done =>
    execFile(
      'ssh',
      args,
      { timeout: SCOREBOARD_SSH_TIMEOUT_MS, maxBuffer: RECALL_MD_BYTES, killSignal: 'SIGKILL' },
      (err, stdout) => {
        if (!err) return done({ ok: true, text: stdout })
        const e = err as NodeJS.ErrnoException & { killed?: boolean; code?: unknown }
        if (e.killed)
          return done({ ok: false, reason: `ssh timed out after ${SCOREBOARD_SSH_TIMEOUT_MS}ms` })
        done({ ok: false, reason: `ssh exit ${String(e.code)}` })
      },
    ),
  )
}

/**
 * The local org-bench scoreboard; when it is absent or has 0 apps and `KOVO_NORTH_STAR_SCOREBOARD_HOST` names the
 * farm host, that host's `~/runs/org-bench-scoreboard.md` (read-only `cat`, bounded by SCOREBOARD_SSH_TIMEOUT_MS).
 */
export async function readOrgBenchRecall(
  localPath: string,
  env: NodeJS.ProcessEnv,
): Promise<OrgBenchRecall> {
  const src = `\`${basename(localPath)}\``
  let local: OrgBenchRecall = { kind: 'absent' }
  if (existsSync(localPath)) {
    local =
      statSync(localPath).size > RECALL_MD_BYTES
        ? { kind: 'invalid', source: src, reason: `exceeds ${RECALL_MD_BYTES} bytes` }
        : parseScoreboard(src, readFileSync(localPath, 'utf8'))
  }
  const host = env[SCOREBOARD_HOST_ENV]?.trim()
  if (!host || (local.kind === 'ok' && local.apps > 0)) return local
  if (!SSH_HOST.test(host))
    return { kind: 'invalid', source: src, reason: `${SCOREBOARD_HOST_ENV} is not an ssh host` }
  const remote = `\`${host}:runs/${ORG_BENCH_SCOREBOARD}\``
  const r = await sshCat(host, `runs/${ORG_BENCH_SCOREBOARD}`)
  return r.ok
    ? parseScoreboard(remote, r.text)
    : { kind: 'invalid', source: remote, reason: r.reason }
}

const count = (v: unknown) => (Number.isSafeInteger(v) && (v as number) >= 0 ? (v as number) : null)

/** `proof-gt-latest.json`: `{ provable0fp, totalFindings, ceilingPct, fpP0, appCount, updatedAt }`; counts are authoritative. */
function parseGate0Json(source: string, text: string): Gate0Ceiling {
  let doc: Record<string, unknown>
  try {
    doc = JSON.parse(text) as Record<string, unknown>
  } catch (err) {
    return { kind: 'invalid', source, reason: `not JSON (${(err as Error).message})` }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc))
    return { kind: 'invalid', source, reason: 'not a JSON object' }
  const [provable0fp, totalFindings, fpP0, appCount] = [
    doc.provable0fp,
    doc.totalFindings,
    doc.fpP0,
    doc.appCount,
  ].map(count)
  if (provable0fp === null || totalFindings === null || fpP0 === null || appCount === null)
    return { kind: 'invalid', source, reason: 'provable0fp/totalFindings/fpP0/appCount not counts' }
  if (provable0fp > totalFindings)
    return { kind: 'invalid', source, reason: 'provable0fp exceeds totalFindings' }
  const ceilingPct = totalFindings ? (100 * provable0fp) / totalFindings : 0
  // A stated ceilingPct that disagrees with its own counts is never trusted over them.
  if (typeof doc.ceilingPct !== 'number' || Math.abs(doc.ceilingPct - ceilingPct) > 0.05)
    return {
      kind: 'invalid',
      source,
      reason: 'ceilingPct disagrees with provable0fp/totalFindings',
    }
  const updatedAt = typeof doc.updatedAt === 'string' ? doc.updatedAt : null
  const decoys = decoyDispositionsOfJson(doc)
  if (decoys.kind === 'invalid') return { kind: 'invalid', source, reason: decoys.reason }
  return {
    kind: 'ok',
    source,
    ...{ provable0fp, totalFindings, ceilingPct, fpP0, appCount, updatedAt, decoys },
  }
}

/** Foundry `formatOrgBenchScorecard` Markdown: the Totals rows, the Run stamp, and the Per app table's rows. */
function parseGate0Scorecard(source: string, text: string): Gate0Ceiling {
  const lines = text.split('\n')
  const one = (re: RegExp) => {
    const hits = lines.filter(l => re.test(l))
    return hits.length === 1 ? re.exec(hits[0]) : null
  }
  const totals = one(/^\| Findings PROVABLE_0FP \/ total \| (\d+)\/(\d+) \(\d+%\) \|$/)
  const fp = one(/^\| `FP_P0` \| (\d+) \|$/)
  const decoyRow = one(/^\| Decoys rejected \/ total \| (\d+)\/(\d+) \|$/)
  if (!totals || !fp || !decoyRow)
    return { kind: 'invalid', source, reason: 'no single Gate-0 Totals table' }
  const decoys = decoyDispositions(Number(decoyRow[1]), Number(decoyRow[2]))
  if (decoys.kind !== 'ok') return { kind: 'invalid', source, reason: decoys.reason }
  const [provable0fp, totalFindings, fpP0] = [totals[1], totals[2], fp[1]].map(Number)
  if (provable0fp > totalFindings)
    return { kind: 'invalid', source, reason: 'PROVABLE_0FP exceeds findings' }
  const head = lines.findIndex(l => l.startsWith('| App | Boot | Findings |'))
  if (head < 0) return { kind: 'invalid', source, reason: 'no Per app table' }
  const end = lines.findIndex((l, i) => i > head + 1 && !l.startsWith('|'))
  const appCount = (end < 0 ? lines.length : end) - head - 2
  const updatedAt = one(/^- \*\*Run:\*\* (\S+)/)?.[1] ?? null
  const ceilingPct = totalFindings ? (100 * provable0fp) / totalFindings : 0
  return {
    kind: 'ok',
    source,
    ...{ provable0fp, totalFindings, ceilingPct, fpP0, appCount, updatedAt, decoys },
  }
}

/** One named Gate-0 JSON summary (`proof-gt-latest.json` schema), e.g. a cohort file; `absent` when missing. */
export function readGate0JsonFile(path: string, source: string): Gate0Ceiling {
  try {
    if (!existsSync(path)) return { kind: 'absent' }
    if (statSync(path).size > RECALL_MD_BYTES)
      return { kind: 'invalid', source, reason: `exceeds ${RECALL_MD_BYTES} bytes` }
    return parseGate0Json(source, readFileSync(path, 'utf8'))
  } catch (err) {
    return { kind: 'invalid', source, reason: (err as Error).message }
  }
}

/**
 * The newest Gate-0 Proof-GT summary under `runsDir`: `proof-gt-latest.json`, or `scorecard.md` in a `proof-gt-*` dir
 * or one of its run subdirs (Foundry `--run-dir ~/runs/proof-gt-org-bench/<ts>`). `absent` when none exists.
 */
export function readGate0Ceiling(runsDir: string): Gate0Ceiling {
  try {
    return newestGate0(runsDir)
  } catch (err) {
    return { kind: 'invalid', source: '`proof-gt-*`', reason: (err as Error).message }
  }
}

function newestGate0(runsDir: string): Gate0Ceiling {
  const found: { path: string; mtime: number }[] = []
  const consider = (path: string) => {
    if (existsSync(path) && statSync(path).isFile())
      found.push({ path, mtime: statSync(path).mtimeMs })
  }
  const dirs = (dir: string) =>
    readdirSync(dir, { withFileTypes: true }).flatMap(e =>
      e.isDirectory() ? [join(dir, e.name)] : [],
    )
  if (!existsSync(runsDir)) return { kind: 'absent' }
  consider(join(runsDir, GATE0_LATEST))
  for (const dir of dirs(runsDir).filter(d => GATE0_DIR.test(basename(d)))) {
    consider(join(dir, GATE0_SCORECARD))
    for (const run of dirs(dir)) consider(join(run, GATE0_SCORECARD))
  }
  if (!found.length) return { kind: 'absent' }
  let partial: Gate0Ceiling | null = null
  for (const { path } of found.sort((a, b) => b.mtime - a.mtime)) {
    const g = parseGate0At(runsDir, path)
    if (
      g.kind !== 'ok' ||
      path !== join(runsDir, GATE0_LATEST) ||
      g.appCount >= GATE0_CANONICAL_MIN_APPS
    )
      return g
    partial = {
      kind: 'invalid',
      source: g.source,
      reason: `partial ${g.appCount}-app slice (< ${GATE0_CANONICAL_MIN_APPS} apps) is not a canonical cohort`,
    }
  }
  return partial ?? { kind: 'absent' }
}

function parseGate0At(runsDir: string, path: string): Gate0Ceiling {
  const rel = path.slice(runsDir.length + 1)
  const source = `\`${rel}\``
  if (statSync(path).size > RECALL_MD_BYTES)
    return { kind: 'invalid', source, reason: `exceeds ${RECALL_MD_BYTES} bytes` }
  const text = readFileSync(path, 'utf8')
  return rel === GATE0_LATEST ? parseGate0Json(source, text) : parseGate0Scorecard(source, text)
}

const note = (src: string, why: string) =>
  `_Real-world recall unavailable (${src}: ${why.replace(/[|\r\n]/g, ' ')})._`

function orgBenchLines(org: OrgBenchRecall): { fact: string[]; section: string[] } {
  switch (org.kind) {
    case 'absent':
      return { fact: [], section: [] }
    case 'invalid':
      return { fact: ['Org-bench recall unavailable'], section: [note(org.source, org.reason)] }
    case 'ok': {
      const exact = `Exact ${org.exact}/${org.expected} (${pct1(org.exact, org.expected)})`
      return {
        fact: [`Org-bench ${exact} · ${org.apps} apps · ${org.decoyFp} Decoy FP`],
        section: [
          `**Org-Bench Scoreboard** · ${exact} · ${org.apps} apps (${org.completed} completed) · ` +
            `${org.decoyFp} Decoy FP · ${org.source}\n`,
        ],
      }
    }
  }
}

/** Gate-0 `$0` ceiling + Live/Gate-0 conversion (live org-bench Exact % over the Gate-0 ceiling %, matched cohorts only). */
function gate0Lines(
  gate0: Gate0Ceiling,
  org: OrgBenchRecall,
): { fact: string[]; section: string[] } {
  switch (gate0.kind) {
    case 'absent':
      return { fact: [], section: [] }
    case 'invalid':
      return {
        fact: ['Gate-0 ceiling unavailable'],
        section: [
          `_Gate-0 \`$0\` ceiling unavailable (${gate0.source}: ${gate0.reason.replace(/[|\r\n]/g, ' ')})._\n`,
        ],
      }
    case 'ok': {
      const ceil = `${gate0.ceilingPct.toFixed(1)}%`
      const fpWarn = gate0.fpP0 ? ` · ⚠ ${gate0.fpP0} FP_P0` : ''
      const ratio = renderCohortConversion(
        matchedCohortConversion(org.kind === 'ok' ? org : null, { ...gate0, apps: gate0.appCount }),
      )
      const updated = gate0.updatedAt ? ` · updated ${gate0.updatedAt}` : ''
      return {
        fact: [`Gate-0 $0 ceiling ${ceil}${fpWarn} · Live/Gate-0 ${ratio}`],
        section: [
          `**Gate-0 \`$0\` Proof-GT Ceiling** · ${gate0.provable0fp}/${gate0.totalFindings} PROVABLE_0FP = ${ceil} · ` +
            `${gate0.fpP0} FP_P0${renderDecoyDispositions(gate0.decoys)} · ${gate0.appCount} apps${updated} · ` +
            `${gate0.source}\n`,
          `**Live / Gate-0 Conversion** · ${ratio} — the gap below 100% is discovery/adoption (Stages 1–4), ` +
            'not the kernel ceiling (Stage 5)\n',
        ],
      }
    }
  }
}

function funnelLines(recall: RealWorldRecall): { fact: string; section: string[] } {
  const src = `\`${basename(recall.source)}\``
  if ('error' in recall)
    return { fact: 'Real-world recall unavailable', section: [note(src, recall.error)] }
  const { confirmed: hit, total } = recall
  const goal = Math.ceil((RECALL_GOAL_PCT * total) / 100)
  return {
    fact: `Real-world recall ${pct1(hit, total)} (${hit}/${total} · 10x goal ≥${RECALL_GOAL_PCT}%)`,
    section: [
      '| Current | 10x Target | Clean-Twin FP Gate | Source |\n| ---: | ---: | ---: | --- |',
      `| ${hit} / ${total} = ${pct1(hit, total)} | ≥ ${goal} / ${total} = ${pct1(goal, total)} | ` +
        `0.0% (strict) | ${src} |`,
      '\n| Death-map stage | Bugs | Share of all bugs |\n| --- | ---: | ---: |',
      ...recall.stages.map(s => `| ${s.name} | ${s.bugs} | ${pct1(s.bugs, total)} |`),
    ],
  }
}

/**
 * Splice org-bench + Gate-0 ceiling/conversion + funnel real-world recall (+ the rendered Canary-10 exact counts) into
 * `<pino-facts>` and Section 1.
 */
export function withRealWorldRecall(
  text: string,
  recall: RealWorldRecall | null,
  org: OrgBenchRecall,
  gate0: Gate0Ceiling,
): string {
  const none = !recall && org.kind === 'absent' && gate0.kind === 'absent'
  if (none || !text.includes(ZERO_DAY_HEADING)) return text
  const [, exact, expected, decoyFp] = CANARY_ROW.exec(text)?.map(Number) ?? []
  const c10 = expected ? pct1(exact, expected) : null
  const bench = orgBenchLines(org)
  const g0 = gate0Lines(gate0, org)
  const funnel = recall ? funnelLines(recall) : null
  const facts = [
    ...bench.fact,
    ...g0.fact,
    ...(funnel ? [funnel.fact] : []),
    ...(c10 ? [`Canary-10 ${c10} (${exact}/${expected} · ${decoyFp} FP)`] : []),
  ]
  const canary = c10
    ? `${exact} / ${expected} exact = ${c10} · ${decoyFp} decoy FP`
    : '_no loop summary_'
  const section = [
    '## 1. North Star — Real-World Recall % & Kovo-Confirmed Zero-Days\n',
    '### Org-Bench Real-World Recall\n',
    ...bench.section,
    ...g0.section,
    ...(funnel?.section ?? []),
    `\n**Canary-10 Real-OSS Recall** · ${canary}\n`,
    '### Kovo-Confirmed Zero-Days',
  ].join('\n')
  return text
    .replace('<pino-facts>', () => `<pino-facts>${facts.join(' · ')} · `)
    .replace(ZERO_DAY_HEADING, () => section)
}
