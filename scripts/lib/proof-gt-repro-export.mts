/**
 * `proof-gt-distill --export-repros <dir>`: the off-git recall-repro export.
 *
 * Streams a Proof-GT archive one record at a time, replays every snapshot through THIS worktree's untouched kernel, and
 * keeps each kernel-REJECTED finding (`app` + `findingId` + `oracleId`) together with the clean-twin decoys of its `app` +
 * `oracleId` pool as one bundle `<dir>/<archive>/repros/<reproId>.jsonl.gz` (raw cassette lines). A bundle replays through
 * the one replay path, `scripts/proof-gt-replay.mts`: every target in it was rejected at export, so a confirmation there
 * is a flip. `manifest.json` (mode 0600) maps the opaque repro ids to case ids; the output root must be off-git.
 *
 * Any confirming decoy is a clean-twin FP (`cleanTwinFp`; the CLI exits 1). With no decoy replayed (none recorded, or all
 * unreplayable) 0 FP is unproven: the gate is `unverified` and the CLI exits 1 too. Rendered text carries closed-vocabulary keys
 * (oracle ids, reject reasons) and opaque repro ids only.
 */
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { gzipSync } from 'node:zlib'
import { projectKisToScenario, type ShapeAxis } from './kis-shape.mts'
import { decodeCassetteRecord, replayCassette } from './proof-gt-cassette.mts'
import { ProofGtCassetteError, streamProofGtCassetteRecords } from './proof-gt-cassette-stream.mts'
import { isInsideRepo } from './public-summary.mts'

const MANIFEST_SCHEMA = 'c103_recall_repro_manifest_v1'

/** An export refusal whose message is built from fixed strings only (safe to print). */
export class ReproExportError extends Error {
  override name = 'ReproExportError'
}

interface TargetEntry {
  readonly caseId: string
  readonly oracleId: string
  readonly vulnClass: string
  readonly rejectReason: string
  /** The closed axis the scenario projection stops on (`null`: it maps, so the distiller owns it). */
  readonly unmappedAxis: ShapeAxis | null
}

interface DecoyEntry {
  readonly caseId: string
  readonly confirmed: boolean
}

interface ReproEntry {
  readonly reproId: string
  readonly file: string
  readonly targets: readonly TargetEntry[]
  readonly decoys: readonly DecoyEntry[]
}

/** One rejected finding and its staged raw cassette lines. */
interface TargetGroup {
  readonly reproId: string
  readonly pairKey: string
  readonly stage: string
  readonly targets: TargetEntry[]
}

/** The clean-twin decoys of one `app` + `oracleId` pool. */
interface DecoyPool {
  readonly stage: string
  readonly decoys: DecoyEntry[]
}

/** `unverified`: no decoy got a kernel verdict, so there is no FP rate to report. */
type CleanTwinGate = 'ok' | 'fail' | 'unverified'

export interface ReproExportReport {
  readonly archive: string
  readonly dir: string
  readonly cassettes: number
  readonly targets: number
  readonly rejected: number
  readonly confirmed: number
  /** Targets without a kernel verdict (decoys are counted apart, in `decoysUnreplayable`). */
  readonly unreplayable: number
  /** Every recorded decoy: `decoysReplayed` + `decoysUnreplayable`. */
  readonly decoys: number
  /** Decoys the kernel confirmed or rejected: the denominator of `cleanTwinFpPct`. */
  readonly decoysReplayed: number
  readonly decoysUnreplayable: number
  readonly cleanTwinFp: number
  /** `null` exactly when `cleanTwinGate` is `unverified`. */
  readonly cleanTwinFpPct: string | null
  readonly cleanTwinGate: CleanTwinGate
  readonly repros: number
  readonly unpairedRepros: number
  readonly clusters: readonly {
    readonly oracleId: string
    readonly rejectReason: string
    readonly targets: number
    readonly repros: number
    readonly mapped: number
  }[]
  /** Replay of the first repro of the largest reject cluster (`null`: nothing was rejected). */
  readonly replayCommand: string | null
}

const hex16 = (s: string): string => createHash('sha256').update(s).digest('hex').slice(0, 16)
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const byCaseId = (a: { readonly caseId: string }, b: { readonly caseId: string }): number =>
  byString(a.caseId, b.caseId)

function archiveStem(path: string): string {
  const stem = basename(resolve(path)).replace(/\.(jsonl|json)(\.gz)?$/, '')
  if (stem === '' || stem.startsWith('.')) throw new ReproExportError('unusable archive name')
  return stem
}

/** Shell-friendly path: `$HOME/...` when under the home dir (portable replay command). */
function portablePath(p: string): string {
  const home = homedir()
  return p.startsWith(`${home}/`) ? `"$HOME${p.slice(home.length)}"` : JSON.stringify(p)
}

function isExportDir(dir: string): boolean {
  const path = join(dir, 'manifest.json')
  if (!existsSync(path)) return false
  try {
    return Reflect.get(Object(JSON.parse(readFileSync(path, 'utf8'))), 'schema') === MANIFEST_SCHEMA
  } catch (err) {
    if (err instanceof SyntaxError) return false
    throw err
  }
}

/** Replace a previous export; refuse to delete any other non-empty directory. */
function publish(staging: string, finalDir: string): void {
  if (existsSync(finalDir)) {
    if (readdirSync(finalDir).length > 0 && !isExportDir(finalDir))
      throw new ReproExportError('output dir exists and is not a repro export')
    rmSync(finalDir, { recursive: true, force: true })
  }
  renameSync(staging, finalDir)
}

function clustersOf(repros: readonly ReproEntry[]): ReproExportReport['clusters'] {
  const clusters = new Map<
    string,
    { oracleId: string; rejectReason: string; targets: number; mapped: number; ids: Set<string> }
  >()
  for (const r of repros)
    for (const t of r.targets) {
      const key = `${t.oracleId}\0${t.rejectReason}`
      const c = clusters.get(key) ?? {
        oracleId: t.oracleId,
        rejectReason: t.rejectReason,
        targets: 0,
        mapped: 0,
        ids: new Set<string>(),
      }
      c.targets += 1
      if (t.unmappedAxis === null) c.mapped += 1
      c.ids.add(r.reproId)
      clusters.set(key, c)
    }
  return [...clusters.values()]
    .map(({ ids, ...c }) => ({ ...c, repros: ids.size }))
    .sort(
      (a, b) =>
        b.targets - a.targets ||
        byString(a.oracleId, b.oracleId) ||
        byString(a.rejectReason, b.rejectReason),
    )
}

function replayCommandOf(
  dir: string,
  repros: readonly ReproEntry[],
  clusters: ReproExportReport['clusters'],
): string | null {
  const top = clusters[0]
  const first = repros.find(r =>
    r.targets.some(t => t.oracleId === top?.oracleId && t.rejectReason === top.rejectReason),
  )
  if (first === undefined) return null
  const gate = first.decoys.length > 0 ? ' --fail-on-fp' : ''
  const bundle = portablePath(join(dir, 'repros', first.file))
  return `node scripts/proof-gt-replay.mts --cassettes ${bundle}${gate}`
}

function cleanTwinOf(
  replayed: number,
  fp: number,
): Pick<ReproExportReport, 'cleanTwinFpPct' | 'cleanTwinGate'> {
  if (replayed === 0) return { cleanTwinFpPct: null, cleanTwinGate: 'unverified' }
  const cleanTwinFpPct = `${((fp / replayed) * 100).toFixed(1)}%`
  return { cleanTwinFpPct, cleanTwinGate: fp === 0 ? 'ok' : 'fail' }
}

export async function exportRecallRepros(
  cassettesPath: string,
  outRoot: string,
): Promise<ReproExportReport> {
  if (isInsideRepo(outRoot))
    throw new ReproExportError('--export-repros must be outside the repository (off-git)')
  if (!existsSync(cassettesPath))
    throw new ReproExportError(
      'cassette archive not found (run scripts/sync-proof-gt-cassettes.sh or pass --cassettes)',
    )
  const archive = archiveStem(cassettesPath)
  mkdirSync(outRoot, { recursive: true, mode: 0o700 })
  const finalDir = join(outRoot, archive)
  const staging = join(outRoot, `.${archive}.staging-${process.pid}`)
  rmSync(staging, { recursive: true, force: true })
  mkdirSync(join(staging, 'stage'), { recursive: true, mode: 0o700 })
  try {
    const groups = new Map<string, TargetGroup>()
    const pools = new Map<string, DecoyPool>()
    const seen = new Set<string>()
    const n = {
      targets: 0,
      confirmed: 0,
      unreplayable: 0,
      decoys: 0,
      decoysUnreplayable: 0,
      cleanTwinFp: 0,
    }
    for await (const rec of streamProofGtCassetteRecords(cassettesPath)) {
      const c = decodeCassetteRecord(rec)
      if (seen.has(c.caseId)) throw new ProofGtCassetteError('duplicate cassette caseId')
      seen.add(c.caseId)
      const { snapshot, verdict } = replayCassette(c)
      const pairKey = hex16(`${c.app}\0${c.oracleId}`)
      const line = Buffer.concat([rec.bytes, Buffer.from('\n')])
      if (c.isDecoy) {
        const confirmed = verdict.kind === 'confirmed'
        n.decoys += 1
        if (confirmed) n.cleanTwinFp += 1
        if (verdict.kind === 'unreplayable') n.decoysUnreplayable += 1
        const pool: DecoyPool = pools.get(pairKey) ?? {
          stage: join(staging, 'stage', `d-${pairKey}.jsonl`),
          decoys: [],
        }
        pools.set(pairKey, pool)
        pool.decoys.push({ caseId: c.caseId, confirmed })
        appendFileSync(pool.stage, line, { mode: 0o600 })
        continue
      }
      n.targets += 1
      if (verdict.kind !== 'rejected') {
        n[verdict.kind] += 1
        continue
      }
      const p = projectKisToScenario(snapshot, verdict)
      const reproId = hex16(`${c.app}\0${c.findingId}\0${c.oracleId}`)
      const group: TargetGroup = groups.get(reproId) ?? {
        reproId,
        pairKey,
        stage: join(staging, 'stage', `t-${reproId}.jsonl`),
        targets: [],
      }
      groups.set(reproId, group)
      group.targets.push({
        caseId: c.caseId,
        oracleId: c.oracleId,
        vulnClass: c.vulnClass,
        rejectReason: verdict.rejectReason,
        unmappedAxis: p.kind === 'unmapped' ? p.axis : null,
      })
      appendFileSync(group.stage, line, { mode: 0o600 })
    }

    mkdirSync(join(staging, 'repros'), { mode: 0o700 })
    const repros = [...groups.values()]
      .sort((a, b) => byString(a.reproId, b.reproId))
      .map((g): ReproEntry => {
        const pool = pools.get(g.pairKey)
        const stages = [g.stage, ...(pool === undefined ? [] : [pool.stage])]
        const file = `${g.reproId}.jsonl.gz`
        const bytes = gzipSync(Buffer.concat(stages.map(s => readFileSync(s))))
        writeFileSync(join(staging, 'repros', file), bytes, { mode: 0o600 })
        return {
          reproId: g.reproId,
          file,
          targets: g.targets.toSorted(byCaseId),
          decoys: (pool?.decoys ?? []).toSorted(byCaseId),
        }
      })
    rmSync(join(staging, 'stage'), { recursive: true, force: true })
    writeFileSync(
      join(staging, 'manifest.json'),
      `${JSON.stringify({ schema: MANIFEST_SCHEMA, archive, repros }, null, 2)}\n`,
      { mode: 0o600 },
    )
    publish(staging, finalDir)
    const clusters = clustersOf(repros)
    const decoysReplayed = n.decoys - n.decoysUnreplayable
    return {
      archive,
      dir: finalDir,
      cassettes: seen.size,
      rejected: n.targets - n.confirmed - n.unreplayable,
      ...n,
      decoysReplayed,
      ...cleanTwinOf(decoysReplayed, n.cleanTwinFp),
      repros: repros.length,
      unpairedRepros: repros.filter(r => r.decoys.length === 0).length,
      clusters,
      replayCommand: replayCommandOf(finalDir, repros, clusters),
    }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
}

function cleanTwinText(r: ReproExportReport): string {
  switch (r.cleanTwinGate) {
    case 'ok':
      return 'OK (0.0%)'
    case 'fail':
      return `FAIL (${r.cleanTwinFpPct})`
    case 'unverified':
      return `UNVERIFIED (0 of ${r.decoys} decoys replayed; 0 FP is unproven)`
    default: {
      const unhandled: never = r.cleanTwinGate
      throw new Error(`unhandled clean-twin gate ${String(unhandled)}`)
    }
  }
}

export function renderReproExport(r: ReproExportReport): string {
  const lines = [
    `export-repros: archive=${r.archive} cassettes=${r.cassettes} targets=${r.targets} rejected=${r.rejected} ` +
      `confirmed=${r.confirmed} unreplayable=${r.unreplayable} decoys=${r.decoys} ` +
      `decoysUnreplayable=${r.decoysUnreplayable} cleanTwinFp=${r.cleanTwinFp} ` +
      `(${r.cleanTwinFpPct ?? 'unverified'}) repros=${r.repros} unpaired=${r.unpairedRepros}`,
    'reject clusters (targets  oracle  reject-reason  repros  mapped):',
    ...r.clusters.map(
      c =>
        `  ${c.targets}  ${c.oracleId}  ${c.rejectReason}  repros=${c.repros}  mapped=${c.mapped}`,
    ),
    `clean-twin FP: ${cleanTwinText(r)}`,
    ...(r.replayCommand === null ? [] : [`replay: ${r.replayCommand}`]),
  ]
  return `${lines.join('\n')}\n`
}
