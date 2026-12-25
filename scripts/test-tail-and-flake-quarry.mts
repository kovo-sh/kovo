#!/usr/bin/env node
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs, stripVTControlCharacters } from 'node:util'
import { main as coordBacklog } from './coord-backlog.mts'
import { defaultBacklogPath, readBacklog, type BacklogItem } from './lib/coord-backlog.mts'
import { SAFE_TEST_PATH_RE } from './lib/gate-shard-balance.mts'
import { resolveKovoStatePath } from './lib/kovo-state-dir.mts'
import './lib/script-beacon.mts' // [stale-watch]

const USAGE = `usage: node scripts/test-tail-and-flake-quarry.mts [--logs-dir <dir>] [--since-hours 24]
       [--slow-ms 5000] [--min-flakes 2] [--json] [--dry-run] [--file-backlog]
Scans merge-batch logs by modification time. --file-backlog files findings unless --dry-run is set.
`
const HOUR_MS = 60 * 60 * 1000
const TIMING_PREFIX = 'GATE_FILE_MS '
const RETRY_FAIL = /^(?:\[affected-first\]\s+)?FLAKE_RETRY_FAIL:\s+(\S+)/
const AUTO_REMERGE =
  /^(?:\[kovo-dispatch\]\s+)?AUTO_REPAIR_REMERGE_FLAKE job=([\w.-]+) files=(\S+)$/
const BATCH_LOG = /^(merge-batch-(?:spec-)?\d+-([\w.-]+))-\d+\.log$/
const SOURCE = 'test-tail-and-flake-quarry'

interface Observations {
  timings: number[]
  branches: Map<string, boolean>
}

interface Finding {
  testFile: string
  p95Ms: number | null
  maxMs: number | null
  samples: number
  flakeHits: number
  slow: boolean
  flaky: boolean
}

const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === 'ENOENT'

function recentLogs(dir: string, cutoffMs: number): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter(entry => entry.isFile() && /^merge-batch.*\.log$/.test(entry.name))
      .map(entry => entry.name)
      .sort()
      .filter(name => {
        const stat = statSync(join(dir, name), { throwIfNoEntry: false })
        return stat !== undefined && stat.mtimeMs >= cutoffMs
      })
  } catch (error) {
    if (missing(error)) return []
    throw error
  }
}

function readLog(path: string): string {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    // The merge-log retention sweep can remove a file after it was listed.
    if (missing(error)) return ''
    throw error
  }
}

function readTimings(json: string, location: string): [string, unknown][] {
  try {
    const timings: unknown = JSON.parse(json)
    if (!timings || typeof timings !== 'object' || Array.isArray(timings)) {
      throw new Error('expected a file-to-milliseconds object')
    }
    return Object.entries(timings)
  } catch (error) {
    // Keep other records from a log whose stdout/stderr interleaved or whose final write is incomplete.
    const reason = error instanceof SyntaxError ? 'invalid JSON' : (error as Error).message
    console.error(`${location}: GATE_FILE_MS ${reason}`)
    return []
  }
}

function distinctBranches(branches: ReadonlyMap<string, boolean>): number {
  const keys = [...branches.keys()].sort()
  // Normal and speculative batches clip their labels at 60 characters. An observed longer key can
  // account for a clipped prefix of the same branch. Count extra branches only when the keys differ.
  return keys.filter((key, index) => !branches.get(key) || !keys[index + 1]?.startsWith(key)).length
}

function scan(dir: string, cutoffMs: number, slowMs: number, minFlakes: number): Finding[] {
  const observations = new Map<string, Observations>()
  const suite = (file: string): Observations => {
    const existing = observations.get(file)
    if (existing) return existing
    const entry: Observations = { timings: [], branches: new Map() }
    observations.set(file, entry)
    return entry
  }
  const safeTestPath = (file: string) =>
    SAFE_TEST_PATH_RE.test(file) &&
    !file.split('/').some(part => !part || part === '.' || part === '..')
  const recordFlake = (file: string, key: string, clipped: boolean) => {
    if (!safeTestPath(file)) return
    const { branches } = suite(file)
    branches.set(key, clipped && branches.get(key) !== false)
  }

  for (const name of recentLogs(dir, cutoffMs)) {
    const path = join(dir, name)
    const batch = BATCH_LOG.exec(name)
    for (const [index, raw] of readLog(path).split('\n').entries()) {
      const line = stripVTControlCharacters(raw).trim()
      if (line.startsWith(TIMING_PREFIX)) {
        for (const [file, ms] of readTimings(
          line.slice(TIMING_PREFIX.length),
          `${path}:${index + 1}`,
        )) {
          if (safeTestPath(file) && typeof ms === 'number' && Number.isFinite(ms) && ms >= 0) {
            suite(file).timings.push(ms)
          }
        }
      } else {
        const retry = RETRY_FAIL.exec(line)
        // A gate filename identifies the lead branch only, even when the gate tested a batch.
        if (retry && batch) recordFlake(retry[1], batch[2], batch[1].length === 60)
        const remerge = AUTO_REMERGE.exec(line)
        if (remerge) {
          for (const file of remerge[2].split(',')) recordFlake(file, `agents_${remerge[1]}`, false)
        }
      }
    }
  }

  const findings: Finding[] = []
  for (const testFile of [...observations.keys()].sort()) {
    const { timings, branches } = suite(testFile)
    timings.sort((a, b) => a - b)
    const samples = timings.length
    const p95Ms = timings[Math.ceil(0.95 * samples) - 1] ?? null
    const maxMs = timings.at(-1) ?? null
    const flakeHits = distinctBranches(branches)
    const slow = samples >= 2 && p95Ms !== null && p95Ms > slowMs
    const flaky = flakeHits >= minFlakes
    if (slow || flaky) findings.push({ testFile, p95Ms, maxMs, samples, flakeHits, slow, flaky })
  }
  return findings
}

function metrics(finding: Finding): string {
  const { p95Ms, maxMs, samples, flakeHits } = finding
  return `p95Ms=${p95Ms} maxMs=${maxMs} samples=${samples} flakeHits=${flakeHits}`
}

function fileBacklog(findings: Finding[], sinceHours: number, json: boolean): void {
  if (findings.length === 0) return
  const file = defaultBacklogPath(process.env)
  const existing = new Map(readBacklog(file).map(item => [item.id, item]))
  for (const finding of findings) {
    const { testFile, slow, flaky } = finding
    const hash = createHash('sha256').update(testFile).digest('hex').slice(0, 32)
    for (const kind of ['slow', 'flake'] as const) {
      if (kind === 'slow' ? !slow : !flaky) continue
      const id = `${kind}-test-${hash}`
      const alreadyFiled = (item: BacklogItem | undefined) =>
        item?.id === id &&
        item.ref === id &&
        item.track === 'systemic' &&
        item.files.length === 1 &&
        item.files[0] === testFile
      if (alreadyFiled(existing.get(id))) continue

      const action =
        kind === 'slow'
          ? 'Reduce merge-gate runtime for'
          : 'Investigate repeat merge-gate flakes in'
      const summary = `${action} ${testFile}. Last ${sinceHours}h of merge logs (${metrics(finding)}).`
      let diagnostic = ''
      const status = coordBacklog(
        [
          'add',
          '--file',
          file,
          '--id',
          id,
          '--ref',
          id,
          '--source',
          SOURCE,
          '--track',
          'systemic',
          '--priority',
          'p2',
          '--urgency',
          'pull',
          '--files',
          testFile,
          '--summary',
          summary,
        ],
        {
          stdout: json ? process.stderr : process.stdout,
          stderr: { write: chunk => (diagnostic += chunk) },
        },
      )
      // A concurrent add is deduplicated under the backlog lock. A concurrent add and close can
      // instead reject the ID, so check the authoritative row before treating that as a failure.
      if (
        status !== 0 &&
        !readBacklog(file).some(item => item.status === 'done' && alreadyFiled(item))
      ) {
        throw new Error(diagnostic.trim())
      }
    }
  }
}

function numberOption(name: string, raw: string, min: number, integer = false): number {
  const value = Number(raw)
  if (
    !raw.trim() ||
    !Number.isFinite(value) ||
    value < min ||
    (integer && !Number.isInteger(value))
  ) {
    throw new Error(`${name} must be a ${integer ? 'whole number' : 'number'} >= ${min}`)
  }
  return value
}

function main(): void {
  const { values } = parseArgs({
    options: {
      'logs-dir': { type: 'string' },
      'since-hours': { type: 'string', default: '24' },
      'slow-ms': { type: 'string', default: '5000' },
      'min-flakes': { type: 'string', default: '2' },
      json: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
      'file-backlog': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(USAGE)
    return
  }
  const dir =
    values['logs-dir'] ??
    (process.env.KOVO_MERGE_LOG_DIR?.trim() || join(resolveKovoStatePath('gate'), 'merge-logs'))
  const sinceHours = numberOption('--since-hours', values['since-hours'], 0)
  const slowMs = numberOption('--slow-ms', values['slow-ms'], 0)
  const minFlakes = numberOption('--min-flakes', values['min-flakes'], 1, true)
  const findings = scan(dir, Date.now() - sinceHours * HOUR_MS, slowMs, minFlakes)
  if (values['file-backlog'] && !values['dry-run']) fileBacklog(findings, sinceHours, !!values.json)
  if (values.json) {
    console.log(JSON.stringify(findings, null, 2))
  } else if (findings.length === 0) {
    console.log('No qualifying slow suites or repeat flakes.')
  } else {
    for (const finding of findings) {
      const label = finding.slow ? (finding.flaky ? 'slow, flake' : 'slow') : 'flake'
      console.log(`${finding.testFile} (${label}) ${metrics(finding)}`)
    }
  }
}

if (import.meta.main) {
  try {
    main()
  } catch (error) {
    console.error(`test-tail-and-flake-quarry: ${(error as Error).message}`)
    process.exitCode = 1
  }
}
