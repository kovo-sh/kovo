#!/usr/bin/env node
// @coord-callable: distill Proof-GT reject cassettes into <5s C103 scenarios
/**
 * C103-RECALL-HUNT stream A: Proof-GT -> C103 recall-repro distiller + `<5s` replay runner.
 *
 * Distill (default mode): streams a Proof-GT cassette archive (`$HOME/.cache/kovo/proof-gt-cassettes/rep12-latest.jsonl.gz`
 * by default, `--cassettes <path>` to override) one record at a time, replays every snapshot through THIS worktree's
 * untouched kernel (`replayCassette`), and keeps each kernel-REJECTED target case together with the clean-twin decoys
 * paired to the same finding (`app` + `findingId`). Every finding group becomes one off-git repro bundle
 * `<out>/<archive>/repros/<reproId>.jsonl.gz` (raw cassette lines, loadable by `scripts/proof-gt-replay.mts` too); every
 * rejected target is projected onto the closed TP-scenario vocabulary (`projectKisToScenario`) and each mapped
 * projection is written as a canonical registry-ready `<out>/<archive>/tp-scenarios/<bodyHash16>.json`. A
 * deterministic `manifest.json` records per-repro expectations (target reject reasons, decoy verdicts). The output root
 * must be outside the repository: giant cassette blobs never enter git.
 *
 * Replay (`--replay <dir>`): re-evaluates every bundle in a distilled directory against the current kernel and reports
 * flips (`rejected -> confirmed`), reject-reason shifts, and clean-twin false positives.
 *
 * Both modes enforce `0.0%` clean-twin FP: any confirming decoy exits 1. Stdout carries closed-vocabulary keys (oracle
 * ids, kernel reject reasons) and opaque repro ids only; case ids / app slugs stay in the off-git mode-0600 manifest.
 *
 * CLI: node scripts/c103-distill-recall-repros.mts [--cassettes <path>] [--out <off-git dir>] [--format text|json]
 *      node scripts/c103-distill-recall-repros.mts --replay <distilled dir> [--repro <id,...>] [--bucket <reason>]
 *        [--format text|json]
 * Exit 0 ok, 1 clean-twin FP, 2 usage / fail-closed cassette error.
 */
import { createHash } from 'node:crypto'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { gzipSync } from 'node:zlib'
import { projectKisToScenario } from './lib/kis-shape.mts'
import {
  parseProofGtCassette,
  type ProofGtReplayVerdict,
  readProofGtCassettes,
  replayCassette,
} from './lib/proof-gt-cassette.mts'
import {
  ProofGtCassetteError,
  streamProofGtCassetteRecords,
} from './lib/proof-gt-cassette-stream.mts'
import { isInsideRepo } from './lib/public-summary.mts'
import { bodyHash16, serializeCanonical } from './lib/tp-scenario.ts'

const MANIFEST_SCHEMA = 'c103_recall_repro_manifest_v1'
const SCRIPT = 'scripts/c103-distill-recall-repros.mts'

/** A runner error whose message is built from fixed strings / closed vocabulary only (safe to print). */
class ReproError extends Error {
  override name = 'ReproError'
}

const defaultCassettes = (): string =>
  join(homedir(), '.cache', 'kovo', 'proof-gt-cassettes', 'rep12-latest.jsonl.gz')
const defaultOut = (): string => join(homedir(), '.cache', 'kovo', 'c103-distilled-repros')

// ---- manifest ---------------------------------------------------------------------------------------------------------

type ScenarioRef =
  | { readonly kind: 'mapped'; readonly stem: string }
  | { readonly kind: 'unmapped'; readonly axis: string }

interface TargetEntry {
  readonly caseId: string
  readonly oracleId: string
  readonly vulnClass: string
  readonly rejectReason: string
  readonly scenario: ScenarioRef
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

interface Manifest {
  readonly schema: typeof MANIFEST_SCHEMA
  readonly archive: string
  readonly repros: readonly ReproEntry[]
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

function readManifest(dir: string): Manifest {
  const path = join(dir, 'manifest.json')
  if (!existsSync(path)) throw new ReproError('c103-distill: --replay dir has no manifest.json')
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    throw new ReproError('c103-distill: manifest.json is not valid JSON')
  }
  if (!isRec(doc) || doc.schema !== MANIFEST_SCHEMA || !Array.isArray(doc.repros))
    throw new ReproError(`c103-distill: manifest.json is not a ${MANIFEST_SCHEMA} document`)
  const archive = doc.archive
  if (typeof archive !== 'string') throw malformedManifest()
  return { schema: MANIFEST_SCHEMA, archive, repros: doc.repros.map(parseReproEntry) }
}

const malformedManifest = (): ReproError =>
  new ReproError('c103-distill: manifest.json has a malformed repro entry')

function str(o: Record<string, unknown>, key: string): string {
  const v = o[key]
  if (typeof v !== 'string') throw malformedManifest()
  return v
}

function list<T>(v: unknown, each: (o: Record<string, unknown>) => T): T[] {
  if (!Array.isArray(v)) throw malformedManifest()
  return v.map(x => {
    if (!isRec(x)) throw malformedManifest()
    return each(x)
  })
}

function parseScenarioRef(v: unknown): ScenarioRef {
  if (!isRec(v)) throw malformedManifest()
  if (v.kind === 'mapped') return { kind: 'mapped', stem: str(v, 'stem') }
  if (v.kind === 'unmapped') return { kind: 'unmapped', axis: str(v, 'axis') }
  throw malformedManifest()
}

function parseReproEntry(v: unknown): ReproEntry {
  if (!isRec(v)) throw malformedManifest()
  return {
    reproId: str(v, 'reproId'),
    file: str(v, 'file'),
    targets: list(v.targets, t => ({
      caseId: str(t, 'caseId'),
      oracleId: str(t, 'oracleId'),
      vulnClass: str(t, 'vulnClass'),
      rejectReason: str(t, 'rejectReason'),
      scenario: parseScenarioRef(t.scenario),
    })),
    decoys: list(v.decoys, d => {
      if (typeof d.confirmed !== 'boolean') throw malformedManifest()
      return { caseId: str(d, 'caseId'), confirmed: d.confirmed }
    }),
  }
}

// ---- distill ------------------------------------------------------------------------------------------------------------

/** One rejected target finding (`app` + `findingId` + `oracleId`); its staged raw cassette lines. */
interface TargetGroup {
  readonly reproId: string
  readonly pairKey: string
  readonly stage: string
  readonly targets: TargetEntry[]
}

/** The clean-twin decoys of one `app` + `oracleId` pool (Proof-GT decoys are per-app, not per-finding). */
interface DecoyPool {
  readonly stage: string
  readonly decoys: DecoyEntry[]
}

interface Cluster {
  readonly oracleId: string
  readonly rejectReason: string
  targets: number
  mapped: number
  readonly repros: Set<string>
}

interface DistillReport {
  readonly mode: 'distill'
  readonly archive: string
  readonly dir: string
  readonly cassettes: number
  readonly targets: number
  readonly rejected: number
  readonly confirmed: number
  readonly unreplayable: number
  readonly decoys: number
  readonly cleanTwinFp: number
  readonly cleanTwinFpPct: string
  readonly repros: number
  readonly unpairedRepros: number
  readonly tpScenarios: number
  readonly clusters: readonly {
    readonly oracleId: string
    readonly rejectReason: string
    readonly targets: number
    readonly repros: number
    readonly mapped: number
  }[]
  readonly replayCommand: string
  /** `--bucket` replay of the largest reject cluster and `--repro` replay of its first repro (`<5s` inner loop). */
  readonly focusCommands: readonly string[]
}

const hex16 = (s: string): string => createHash('sha256').update(s).digest('hex').slice(0, 16)
const fpPct = (fp: number, decoys: number): string =>
  `${(decoys === 0 ? 0 : (fp / decoys) * 100).toFixed(1)}%`
const byString = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function archiveStem(path: string): string {
  const stem = basename(resolve(path)).replace(/\.(jsonl|json)(\.gz)?$/, '')
  if (stem === '' || stem.startsWith('.'))
    throw new ReproError('c103-distill: unusable archive name')
  return stem
}

function decodeRecord(bytes: Uint8Array, where: string) {
  let value: unknown
  try {
    value = JSON.parse(
      Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8'),
    )
  } catch {
    throw new ProofGtCassetteError(`${where}: malformed JSON`)
  }
  return parseProofGtCassette(value, where)
}

/** Shell-friendly path: `$HOME/...` when under the home dir (portable replay command). */
function portablePath(p: string): string {
  const home = homedir()
  return p === home || p.startsWith(`${home}/`)
    ? `"$HOME${p.slice(home.length)}"`
    : JSON.stringify(p)
}

/** Replace a previously distilled dir; refuse to delete anything that is not one of ours. */
function publish(staging: string, finalDir: string): void {
  if (existsSync(finalDir)) {
    const entries = readdirSync(finalDir)
    if (entries.length > 0) {
      let ours = false
      try {
        ours = readManifest(finalDir).schema === MANIFEST_SCHEMA
      } catch (err) {
        if (!(err instanceof ReproError)) throw err
      }
      if (!ours)
        throw new ReproError('c103-distill: output dir exists and is not a distilled repro dir')
    }
    rmSync(finalDir, { recursive: true, force: true })
  }
  renameSync(staging, finalDir)
}

async function distill(cassettesPath: string, outRoot: string): Promise<DistillReport> {
  if (isInsideRepo(outRoot))
    throw new ReproError('c103-distill: --out must be outside the repository (off-git)')
  if (!existsSync(cassettesPath))
    throw new ReproError(
      'c103-distill: cassette archive not found (run scripts/sync-proof-gt-cassettes.sh or pass --cassettes)',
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
    const scenarios = new Map<string, string>()
    const seen = new Set<string>()
    let cassettes = 0
    let targets = 0
    let confirmed = 0
    let unreplayable = 0
    let decoys = 0
    let cleanTwinFp = 0
    for await (const rec of streamProofGtCassetteRecords(cassettesPath)) {
      const c = decodeRecord(rec.bytes, rec.where)
      if (seen.has(c.caseId)) throw new ProofGtCassetteError('duplicate cassette caseId')
      seen.add(c.caseId)
      cassettes += 1
      const { snapshot, verdict } = replayCassette(c)
      const pairKey = hex16(`${c.app}\0${c.oracleId}`)
      const line = Buffer.concat([rec.bytes, Buffer.from('\n')])
      if (c.isDecoy) {
        decoys += 1
        const isFp = verdict.kind === 'confirmed'
        if (isFp) cleanTwinFp += 1
        const pool: DecoyPool = pools.get(pairKey) ?? {
          stage: join(staging, 'stage', `d-${pairKey}.jsonl`),
          decoys: [],
        }
        pools.set(pairKey, pool)
        pool.decoys.push({ caseId: c.caseId, confirmed: isFp })
        appendFileSync(pool.stage, line, { mode: 0o600 })
        continue
      }
      targets += 1
      if (verdict.kind === 'confirmed') {
        confirmed += 1
        continue
      }
      if (verdict.kind === 'unreplayable') {
        unreplayable += 1
        continue
      }
      const p = projectKisToScenario(snapshot, verdict)
      let scenario: ScenarioRef
      if (p.kind === 'mapped') {
        const stem = bodyHash16(p.scenario)
        scenarios.set(stem, serializeCanonical(p.scenario))
        scenario = { kind: 'mapped', stem }
      } else scenario = { kind: 'unmapped', axis: p.axis }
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
        scenario,
      })
      appendFileSync(group.stage, line, { mode: 0o600 })
    }

    mkdirSync(join(staging, 'repros'), { mode: 0o700 })
    mkdirSync(join(staging, 'tp-scenarios'), { mode: 0o700 })
    const repros: ReproEntry[] = []
    const clusters = new Map<string, Cluster>()
    for (const g of [...groups.values()].sort((a, b) => byString(a.reproId, b.reproId))) {
      const pool = pools.get(g.pairKey)
      const bundle = [
        readFileSync(g.stage),
        ...(pool === undefined ? [] : [readFileSync(pool.stage)]),
      ]
      const file = `${g.reproId}.jsonl.gz`
      writeFileSync(join(staging, 'repros', file), gzipSync(Buffer.concat(bundle)), { mode: 0o600 })
      const tgt = [...g.targets].sort((a, b) => byString(a.caseId, b.caseId))
      const dec = [...(pool?.decoys ?? [])].sort((a, b) => byString(a.caseId, b.caseId))
      repros.push({ reproId: g.reproId, file, targets: tgt, decoys: dec })
      for (const t of tgt) {
        const key = `${t.oracleId}\0${t.rejectReason}`
        const cl = clusters.get(key) ?? {
          oracleId: t.oracleId,
          rejectReason: t.rejectReason,
          targets: 0,
          mapped: 0,
          repros: new Set<string>(),
        }
        cl.targets += 1
        if (t.scenario.kind === 'mapped') cl.mapped += 1
        cl.repros.add(g.reproId)
        clusters.set(key, cl)
      }
    }
    rmSync(join(staging, 'stage'), { recursive: true, force: true })
    for (const [stem, bytes] of [...scenarios.entries()].sort((a, b) => byString(a[0], b[0])))
      writeFileSync(join(staging, 'tp-scenarios', `${stem}.json`), bytes, { mode: 0o600 })
    const manifest: Manifest = { schema: MANIFEST_SCHEMA, archive, repros }
    writeFileSync(join(staging, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`, {
      mode: 0o600,
    })
    publish(staging, finalDir)
    return {
      mode: 'distill',
      archive,
      dir: finalDir,
      cassettes,
      targets,
      rejected: targets - confirmed - unreplayable,
      confirmed,
      unreplayable,
      decoys,
      cleanTwinFp,
      cleanTwinFpPct: fpPct(cleanTwinFp, decoys),
      repros: repros.length,
      unpairedRepros: repros.filter(r => r.decoys.length === 0).length,
      tpScenarios: scenarios.size,
      clusters: [...clusters.values()]
        .map(c => ({
          oracleId: c.oracleId,
          rejectReason: c.rejectReason,
          targets: c.targets,
          repros: c.repros.size,
          mapped: c.mapped,
        }))
        .sort(
          (a, b) =>
            b.targets - a.targets ||
            byString(a.oracleId, b.oracleId) ||
            byString(a.rejectReason, b.rejectReason),
        ),
      replayCommand: `node ${SCRIPT} --replay ${portablePath(finalDir)}`,
      focusCommands: focusCommands(finalDir, repros),
    }
  } finally {
    rmSync(staging, { recursive: true, force: true })
  }
}

function focusCommands(dir: string, repros: readonly ReproEntry[]): string[] {
  const sizes = new Map<string, number>()
  for (const r of repros)
    for (const t of r.targets) sizes.set(t.rejectReason, (sizes.get(t.rejectReason) ?? 0) + 1)
  const top = [...sizes.entries()].sort((a, b) => b[1] - a[1] || byString(a[0], b[0]))[0]
  if (top === undefined) return []
  const first = repros.find(r => r.targets.some(t => t.rejectReason === top[0]))
  const base = `node ${SCRIPT} --replay ${portablePath(dir)}`
  return [
    `${base} --bucket ${top[0]}`,
    ...(first === undefined ? [] : [`${base} --repro ${first.reproId}`]),
  ]
}

function renderDistill(r: DistillReport): string {
  const lines = [
    `c103-distill: archive=${r.archive} cassettes=${r.cassettes} targets=${r.targets} rejected=${r.rejected} ` +
      `confirmed=${r.confirmed} unreplayable=${r.unreplayable} decoys=${r.decoys} ` +
      `cleanTwinFp=${r.cleanTwinFp} (${r.cleanTwinFpPct}) repros=${r.repros} unpaired=${r.unpairedRepros} ` +
      `tpScenarios=${r.tpScenarios}`,
    'reject clusters (targets  oracle  reject-reason  repros  mapped):',
    ...r.clusters.map(
      c =>
        `  ${c.targets}  ${c.oracleId}  ${c.rejectReason}  repros=${c.repros}  mapped=${c.mapped}`,
    ),
    `clean-twin FP: ${r.cleanTwinFp === 0 ? 'OK (0.0%)' : `FAIL (${r.cleanTwinFpPct})`}`,
    `replay: ${r.replayCommand}`,
    ...r.focusCommands.map(c => `focus:  ${c}`),
  ]
  return `${lines.join('\n')}\n`
}

// ---- replay -------------------------------------------------------------------------------------------------------------

type TargetStatus = 'flipped' | 'still_rejected' | 'reason_shifted' | 'unreplayable'

interface ReplayReport {
  readonly mode: 'replay'
  readonly repros: number
  readonly targets: number
  readonly flipped: number
  readonly stillRejected: number
  readonly reasonShifted: number
  readonly unreplayable: number
  readonly decoys: number
  readonly cleanTwinFp: number
  readonly cleanTwinFpPct: string
  readonly elapsedMs: number
  readonly flips: readonly {
    readonly reproId: string
    readonly oracleId: string
    readonly was: string
  }[]
  readonly fpRepros: readonly string[]
}

function statusOf(was: string, v: ProofGtReplayVerdict): TargetStatus {
  switch (v.kind) {
    case 'confirmed':
      return 'flipped'
    case 'rejected':
      return v.rejectReason === was ? 'still_rejected' : 'reason_shifted'
    case 'unreplayable':
      return 'unreplayable'
    default:
      return assertNever(v)
  }
}

function assertNever(x: never): never {
  throw new ReproError(`c103-distill: unhandled verdict variant ${typeof x}`)
}

/** `--repro` / `--bucket` selection; `null` selects everything. */
interface ReplayFilter {
  readonly repros: readonly string[] | null
  readonly bucket: string | null
}

function replay(dir: string, filter: ReplayFilter): ReplayReport {
  const startedAt = Date.now()
  const manifest = readManifest(dir)
  const selected = manifest.repros
    .filter(r => filter.repros === null || filter.repros.includes(r.reproId))
    .filter(r => filter.bucket === null || r.targets.some(t => t.rejectReason === filter.bucket))
  if (filter.repros !== null && selected.length !== filter.repros.length)
    throw new ReproError(
      'c103-distill: --repro names an id absent from the manifest (or outside --bucket)',
    )
  // A decoy pool is shared by every repro of its app + oracle: evaluate each decoy once.
  const decoyConfirmed = new Map<string, boolean>()
  const counts: Record<TargetStatus, number> = {
    flipped: 0,
    still_rejected: 0,
    reason_shifted: 0,
    unreplayable: 0,
  }
  const flips: { reproId: string; oracleId: string; was: string }[] = []
  const fpRepros: string[] = []
  let targets = 0
  for (const r of selected) {
    const file = join(dir, 'repros', basename(r.file))
    if (!existsSync(file))
      throw new ReproError('c103-distill: manifest names a missing repro bundle')
    const byId = new Map(readProofGtCassettes(file).map(c => [c.caseId, c]))
    const load = (caseId: string) => {
      const c = byId.get(caseId)
      if (c === undefined) throw new ReproError('c103-distill: repro bundle lacks a manifest case')
      return c
    }
    for (const t of r.targets) {
      if (filter.bucket !== null && t.rejectReason !== filter.bucket) continue
      targets += 1
      const status = statusOf(t.rejectReason, replayCassette(load(t.caseId)).verdict)
      counts[status] += 1
      if (status === 'flipped')
        flips.push({ reproId: r.reproId, oracleId: t.oracleId, was: t.rejectReason })
    }
    for (const d of r.decoys) {
      const hit =
        decoyConfirmed.get(d.caseId) ?? replayCassette(load(d.caseId)).verdict.kind === 'confirmed'
      decoyConfirmed.set(d.caseId, hit)
      if (hit && !fpRepros.includes(r.reproId)) fpRepros.push(r.reproId)
    }
  }
  const decoys = decoyConfirmed.size
  const cleanTwinFp = [...decoyConfirmed.values()].filter(Boolean).length
  return {
    mode: 'replay',
    repros: selected.length,
    targets,
    flipped: counts.flipped,
    stillRejected: counts.still_rejected,
    reasonShifted: counts.reason_shifted,
    unreplayable: counts.unreplayable,
    decoys,
    cleanTwinFp,
    cleanTwinFpPct: fpPct(cleanTwinFp, decoys),
    elapsedMs: Date.now() - startedAt,
    flips,
    fpRepros,
  }
}

function renderReplay(r: ReplayReport): string {
  const lines = [
    `c103-replay: repros=${r.repros} targets=${r.targets} flipped=${r.flipped} still_rejected=${r.stillRejected} ` +
      `reason_shifted=${r.reasonShifted} unreplayable=${r.unreplayable} decoys=${r.decoys} ` +
      `cleanTwinFp=${r.cleanTwinFp} (${r.cleanTwinFpPct}) elapsedMs=${r.elapsedMs}`,
    ...r.flips.map(f => `  flipped rejected->confirmed  ${f.reproId}  ${f.oracleId}  was=${f.was}`),
    ...r.fpRepros.map(id => `  clean-twin FP  ${id}`),
    `clean-twin FP: ${r.cleanTwinFp === 0 ? 'OK (0.0%)' : `FAIL (${r.cleanTwinFpPct})`}`,
  ]
  return `${lines.join('\n')}\n`
}

// ---- CLI ----------------------------------------------------------------------------------------------------------------

type Format = 'text' | 'json'
type Cli =
  | {
      readonly kind: 'distill'
      readonly cassettes: string
      readonly out: string
      readonly format: Format
    }
  | {
      readonly kind: 'replay'
      readonly dir: string
      readonly filter: ReplayFilter
      readonly format: Format
    }

function parseCli(argv: readonly string[]): Cli {
  let cassettes: string | null = null
  let out: string | null = null
  let dir: string | null = null
  let repros: string[] | null = null
  let bucket: string | null = null
  let format: Format = 'text'
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i]
    const value = argv[i + 1]
    if (value === undefined || value.startsWith('--'))
      throw new ReproError(`c103-distill: missing value for ${flag}`)
    if (flag === '--cassettes') cassettes = value
    else if (flag === '--out') out = value
    else if (flag === '--replay') dir = value
    else if (flag === '--repro') repros = value.split(',').filter(id => id !== '')
    else if (flag === '--bucket') bucket = value
    else if (flag === '--format') {
      if (value !== 'text' && value !== 'json')
        throw new ReproError('c103-distill: --format must be text|json')
      format = value
    } else throw new ReproError('c103-distill: unknown argument')
  }
  if (dir !== null) {
    if (cassettes !== null || out !== null)
      throw new ReproError('c103-distill: --replay excludes --cassettes/--out')
    return { kind: 'replay', dir: resolve(dir), filter: { repros, bucket }, format }
  }
  if (repros !== null || bucket !== null)
    throw new ReproError('c103-distill: --repro/--bucket require --replay')
  return {
    kind: 'distill',
    cassettes: resolve(cassettes ?? defaultCassettes()),
    out: resolve(out ?? defaultOut()),
    format,
  }
}

async function main(argv: readonly string[]): Promise<number> {
  try {
    const cli = parseCli(argv)
    const report =
      cli.kind === 'replay' ? replay(cli.dir, cli.filter) : await distill(cli.cassettes, cli.out)
    const text =
      cli.format === 'json'
        ? `${JSON.stringify(report, null, 2)}\n`
        : report.mode === 'replay'
          ? renderReplay(report)
          : renderDistill(report)
    process.stdout.write(text)
    return report.cleanTwinFp === 0 ? 0 : 1
  } catch (err) {
    // Cassette loader / replay errors can quote record bytes (case ids, JSON excerpts): print only their class.
    const msg =
      err instanceof ReproError
        ? err.message
        : `c103-distill: failed (${err instanceof Error ? err.name : 'unknown'})`
    process.stderr.write(`${msg}\n`)
    return 2
  }
}

const entry = process.argv[1]
if (entry && existsSync(entry) && pathToFileURL(realpathSync(entry)).href === import.meta.url) {
  void main(process.argv.slice(2)).then(code => {
    process.exitCode = code
  })
}
