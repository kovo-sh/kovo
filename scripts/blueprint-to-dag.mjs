#!/usr/bin/env node
/**
 * blueprint-to-dag: compile an approved council blueprint into worker briefs + a runnable
 * `kovo-dispatch.mjs --dag` manifest, deterministically and with zero LLM calls (FLEET-LEVERAGE-AUTOMATIONS: a).
 *
 *   node scripts/blueprint-to-dag.mjs <blueprint.md> --out <dir> [--target-branch <ref>] [--priority p1] [--check]
 *
 * Input: exactly one fenced ```json kovo-dag block holding a JSON array of streams
 *   { stream, wave, title, why, goal, verification, lease[], dependsOn[], kernel?, allowRawSecurityTerms? }.
 * The blueprint's first `# ` heading becomes the DAG wave title.
 *
 * Validation (every finding is collected, then the compile fails closed with exit 1):
 *   - the compiled jobs go through kovo-dispatch's OWN `normalizeJob` + `parseDagManifest` (stream names,
 *     missing / cyclic `dependsOn`, overlapping leases between streams with no dependency path between them),
 *     so this compiler can never accept a manifest the dispatcher would refuse;
 *   - a `dependsOn` upstream must sit in an earlier `wave`;
 *   - running workers in `${KOVO_STATE_DIR:-~/.config/kovo}/worker-registry.json` (dead PIDs reconciled): the same
 *     stream / `agents/<stream>` branch, or an overlapping declared `lease`, is a collision;
 *   - literal lease paths vs `git ls-files`: a missing path whose basename exists elsewhere and whose parent
 *     directory does not exist is a typo (error, with the candidates); a literal directory needs `<dir>/**`;
 *   - a stream without `kernel: true` may not lease a confirmation-kernel lane file (scripts/kernel-manifest.json);
 *   - each brief is <= BRIEF_MAX_BYTES and passes scripts/check-worker-brief.mjs (unless allowRawSecurityTerms).
 *
 * Output (skipped with --check): `<out>/<stream>.md` per stream + `<out>/dag.json`; prints the wave plan and the
 * exact `node scripts/kovo-dispatch.mjs --dag ...` command. Exit 0 ok, 1 validation failure, 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { isAbsolute, join, posix, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BRANCH_PREFIX, normalizeJob } from './kovo-dispatch.mjs'
import { formatDagPlan, parseDagManifest } from './lib/kovo-dispatch-dag.mjs'
import { fileInLease, leaseGlobsOverlap } from './lib/kovo-dispatch-greening.mjs'
import { targetBranchProblem } from './lib/kovo-dispatch-helpers.mjs'
import {
  KERNEL_DIR_PREFIX,
  KERNEL_MANIFEST_REL,
  loadKernelManifest,
} from './lib/kovo-dispatch-kernel-review.mjs'
import { KovoDispatchUsageError } from './lib/kovo-dispatch-results.mjs'
import { formatBriefLintFailure, lintDispatchJobs } from './check-worker-brief.mjs'
import { reconcileRegistry } from './sync-priorities.mjs'
import { workerRegistryPath } from './lib/worker-registry.mjs'

const TAG = '[blueprint-to-dag]'
/** Brief size budget from the FLEET-LEVERAGE-AUTOMATIONS council spec (human-set): briefs stay terse. */
export const BRIEF_MAX_BYTES = 1536
export const DAG_FILE = 'dag.json'
const FENCE_RE = /^```json[ \t]+kovo-dag[ \t]*\r?\n([\s\S]*?)^```[ \t]*$/gm
const STREAM_KEYS = new Set([
  'stream',
  'wave',
  'title',
  'why',
  'goal',
  'verification',
  'lease',
  'dependsOn',
  'kernel',
  'allowRawSecurityTerms',
])
const GLOB_META_RE = /[*?{]/
const KERNEL_LANE_GLOBS = Object.freeze([`${KERNEL_DIR_PREFIX}**`, KERNEL_MANIFEST_REL])

export class BlueprintDagError extends Error {
  constructor(errors, warnings = []) {
    super(`${errors.length} blueprint error(s):\n${errors.map(e => `  - ${e}`).join('\n')}`)
    this.errors = errors
    this.warnings = warnings
  }
}

/** The single ```json kovo-dag block, JSON-decoded (fail closed on none / several / bad JSON). */
export function extractDagBlock(markdown) {
  const blocks = [...String(markdown ?? '').matchAll(FENCE_RE)]
  if (blocks.length === 0)
    throw new BlueprintDagError(['no ```json kovo-dag fenced block found in the blueprint'])
  if (blocks.length > 1)
    throw new BlueprintDagError([`expected exactly one kovo-dag block, found ${blocks.length}`])
  try {
    return JSON.parse(blocks[0][1])
  } catch (err) {
    throw new BlueprintDagError([`kovo-dag block is not valid JSON: ${err.message}`])
  }
}

const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.length > 0 && v.every(isText)

function checkStreamShape(raw, i, errors) {
  const where = `streams[${i}]${raw && isText(raw.stream) ? ` (${raw.stream})` : ''}`
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    return void errors.push(`${where} must be an object`)
  const unknown = Object.keys(raw).filter(k => !STREAM_KEYS.has(k))
  if (unknown.length)
    errors.push(
      `${where}: unknown key(s) ${unknown.join(', ')} (allowed: ${[...STREAM_KEYS].join(', ')})`,
    )
  for (const k of ['stream', 'title', 'why', 'goal'])
    if (!isText(raw[k])) errors.push(`${where}: ${k} must be a non-empty string`)
  if (!Number.isInteger(raw.wave) || raw.wave < 1)
    errors.push(`${where}: wave must be a positive integer`)
  if (!isText(raw.verification) && !isTextList(raw.verification))
    errors.push(`${where}: verification must be a non-empty string or string array`)
  if (!isTextList(raw.lease))
    errors.push(`${where}: lease must be a non-empty array of repo-relative globs`)
  if (raw.dependsOn !== undefined && !(Array.isArray(raw.dependsOn) && raw.dependsOn.every(isText)))
    errors.push(`${where}: dependsOn must be an array of stream names`)
  for (const k of ['kernel', 'allowRawSecurityTerms'])
    if (raw[k] !== undefined && typeof raw[k] !== 'boolean')
      errors.push(`${where}: ${k} must be a boolean`)
}

function checkWaveOrder(streams, errors, warnings) {
  const waveOf = new Map(streams.map(s => [s.stream, s.wave]))
  for (const s of streams) {
    for (const d of s.dependsOn ?? []) {
      if (waveOf.has(d) && waveOf.get(d) >= s.wave)
        errors.push(
          `${s.stream} (wave ${s.wave}) dependsOn ${d} (wave ${waveOf.get(d)}): an upstream must be in an earlier wave`,
        )
    }
    if (s.wave > 1 && !(s.dependsOn ?? []).length)
      warnings.push(
        `${s.stream} is wave ${s.wave} but has no dependsOn: kovo-dispatch launches it immediately`,
      )
  }
}

/** Literal lease paths vs the repo tree: directory leases and basename-matched typos. */
function checkLeasePaths(streams, repoFiles, errors, warnings) {
  const files = new Set(repoFiles)
  const dirs = new Set()
  const byBase = new Map()
  for (const f of repoFiles) {
    for (let d = posix.dirname(f); d !== '.'; d = posix.dirname(d)) dirs.add(d)
    const b = posix.basename(f)
    if (!byBase.has(b)) byBase.set(b, [])
    byBase.get(b).push(f)
  }
  for (const s of streams) {
    for (const g of s.lease) {
      if (GLOB_META_RE.test(g)) {
        if (!repoFiles.some(f => fileInLease(f, [g])))
          warnings.push(`${s.stream}: lease glob ${g} matches no tracked file yet`)
        continue
      }
      if (files.has(g)) continue
      if (dirs.has(g)) {
        errors.push(
          `${s.stream}: lease ${g} is a directory; lease ${g}/** (or the exact files) instead`,
        )
        continue
      }
      const near = byBase.get(posix.basename(g)) ?? []
      if (!near.length) continue // a brand-new file
      const hint = `did you mean ${near.slice(0, 3).join(', ')}${near.length > 3 ? ` (+${near.length - 3} more)` : ''}?`
      const parent = posix.dirname(g)
      if (parent === '.' || dirs.has(parent))
        warnings.push(`${s.stream}: lease ${g} is not tracked yet (new file?); ${hint}`)
      else
        errors.push(
          `${s.stream}: lease ${g} does not exist (directory ${parent}/ is not in the repo); ${hint}`,
        )
    }
  }
}

function checkKernelLane(streams, kernelFiles, errors) {
  for (const s of streams) {
    if (s.kernel) continue
    const hits = kernelFiles.filter(f => fileInLease(f, s.lease))
    const lane = s.lease.filter(g => KERNEL_LANE_GLOBS.some(k => leaseGlobsOverlap(g, k)))
    if (!hits.length && !lane.length) continue
    const what = [...new Set([...hits, ...lane])].slice(0, 5).join(', ')
    errors.push(
      `${s.stream}: lease covers confirmation-kernel lane path(s) ${what}; set "kernel": true (R3-05 lane) or narrow it`,
    )
  }
}

/** `activeLeases`: running registry workers `{ stream, branch?, lease? }`. */
function checkActiveLeases(streams, activeLeases, errors, warnings) {
  let unleased = 0
  for (const a of activeLeases) {
    const lease = Array.isArray(a.lease) ? a.lease.filter(isText) : []
    if (!lease.length) unleased++
    for (const s of streams) {
      if (a.stream === s.stream || a.branch === `${BRANCH_PREFIX}${s.stream}`) {
        errors.push(
          `${s.stream}: a worker for this stream is already running (registry stream ${a.stream})`,
        )
        continue
      }
      const pair = s.lease.flatMap(x =>
        lease.filter(y => leaseGlobsOverlap(x, y)).map(y => [x, y]),
      )[0]
      if (pair)
        errors.push(
          `${s.stream}: lease ${pair[0]} overlaps running worker ${a.stream}'s lease ${pair[1]}; serialize or narrow it`,
        )
    }
  }
  if (unleased)
    warnings.push(
      `${unleased} running worker(s) record no lease in the registry: only stream/branch collisions were checked for them`,
    )
}

export function renderBrief(s) {
  const verification = Array.isArray(s.verification) ? s.verification : [s.verification]
  const lines = [
    `# Stream \`${s.stream}\` — ${s.title.trim()}`,
    '',
    `Why: ${s.why.trim()}`,
    '',
    '## Goal',
    s.goal.trim(),
    '',
    '## Strictly Scoped File Lease',
    ...s.lease.map(g => `- \`${g}\``),
    '',
    '## Verification',
    ...verification.map(v => `- ${v.trim()}`),
  ]
  if (s.dependsOn?.length)
    lines.push('', `Starts after: ${s.dependsOn.map(d => `\`${d}\``).join(', ')} (wave ${s.wave}).`)
  if (s.kernel) lines.push('', 'Kernel lane: R3-05 independent kernel review applies before merge.')
  return `${lines.join('\n')}\n`
}

function toJob(s, priority) {
  return {
    stream: s.stream,
    promptFile: `./${s.stream}.md`,
    title: s.title,
    why: s.why,
    lease: s.lease,
    ...(s.dependsOn?.length ? { dependsOn: s.dependsOn } : {}),
    ...(priority ? { priority } : {}),
    ...(s.kernel ? { kernelReview: true, allowKernel: true } : {}),
    ...(s.allowRawSecurityTerms ? { allowRawSecurityTerms: true } : {}),
  }
}

/** Run kovo-dispatch's own manifest parser over the compiled jobs; returns the parsed nodes or null. */
function dispatchParse(jobs, outDir, errors) {
  try {
    return parseDagManifest(jobs, {
      baseDir: resolve(outDir),
      normalizeJob,
      UsageError: KovoDispatchUsageError,
    })
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    errors.push(err.message)
    return null
  }
}

function dispatchCommand(dagPath, targetBranch) {
  const rel = relative(process.cwd(), resolve(dagPath))
  const shown = rel && !rel.startsWith('..') && !isAbsolute(rel) ? rel : resolve(dagPath)
  return `node scripts/kovo-dispatch.mjs --dag ${shown}${targetBranch ? ` --target-branch ${targetBranch}` : ''}`
}

/**
 * Compile `blueprintMarkdown` into briefs + a `--dag` manifest under `outDir`. Throws `BlueprintDagError`
 * (every finding in `.errors`) before writing anything. `check: true` validates only.
 */
export function compileBlueprintToDag({
  blueprintMarkdown,
  repoFiles,
  activeLeases,
  kernelFiles,
  outDir,
  targetBranch = null,
  priority = null,
  check = false,
}) {
  const parsed = extractDagBlock(blueprintMarkdown)
  if (!Array.isArray(parsed) || parsed.length === 0)
    throw new BlueprintDagError(['kovo-dag block must be a non-empty JSON array of streams'])
  const errors = []
  const warnings = []
  parsed.forEach((raw, i) => checkStreamShape(raw, i, errors))
  if (errors.length) throw new BlueprintDagError(errors, warnings)
  const streams = [...parsed].sort((a, b) => a.wave - b.wave)
  const waveTitle = /^#[ \t]+(.+)$/m.exec(blueprintMarkdown)?.[1].trim() ?? ''
  if (targetBranch !== null) {
    const problem = targetBranchProblem(targetBranch)
    if (problem) errors.push(`--target-branch: ${problem}`)
    const clash = streams.find(s => `${BRANCH_PREFIX}${s.stream}` === targetBranch)
    if (clash)
      errors.push(`--target-branch ${targetBranch} is also stream ${clash.stream}'s own branch`)
  }
  checkWaveOrder(streams, errors, warnings)
  checkLeasePaths(streams, repoFiles, errors, warnings)
  checkKernelLane(streams, kernelFiles, errors)
  checkActiveLeases(streams, activeLeases, errors, warnings)
  const jobs = streams.map(s => toJob(s, priority))
  const nodes = dispatchParse(jobs, outDir, errors)
  const briefs = streams.map(s => {
    const text = renderBrief(s)
    const path = join(resolve(outDir), `${s.stream}.md`)
    const bytes = Buffer.byteLength(text)
    if (bytes > BRIEF_MAX_BYTES)
      errors.push(
        `${s.stream}: brief is ${bytes} bytes (> ${BRIEF_MAX_BYTES}); tighten goal/verification`,
      )
    return { stream: s.stream, path, bytes, text }
  })
  if (nodes) {
    const textByPath = new Map(briefs.map(b => [b.path, b.text]))
    const lint = lintDispatchJobs(
      nodes.map(n => n.job),
      { readFile: p => textByPath.get(p) },
    )
    for (const r of lint.jobs)
      if (r.status === 'fail') errors.push(formatBriefLintFailure(r, { prefix: TAG }).trimEnd())
  }
  if (errors.length) throw new BlueprintDagError(errors, warnings)
  const dagPath = join(outDir, DAG_FILE)
  const manifest = { ...(waveTitle ? { title: waveTitle } : {}), jobs }
  if (!check) {
    mkdirSync(outDir, { recursive: true })
    for (const b of briefs) writeFileSync(b.path, b.text)
    writeFileSync(dagPath, `${JSON.stringify(manifest, null, 2)}\n`)
  }
  return {
    manifest,
    briefs: briefs.map(({ stream, path, bytes }) => ({ stream, path, bytes })),
    dagPath,
    plan: formatDagPlan(nodes, { autoMerge: true, waveTitle }),
    command: dispatchCommand(dagPath, targetBranch),
    warnings,
  }
}

// --- CLI ---------------------------------------------------------------------------------------------

const USAGE = `usage: node scripts/blueprint-to-dag.mjs <blueprint.md> --out <dir> [--target-branch <ref>] [--priority <p>] [--check]`

class UsageError extends Error {}

export function parseArgs(argv) {
  const opts = { blueprint: null, out: null, targetBranch: null, priority: null, check: false }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    const take = () => {
      if (!argv[i + 1] || argv[i + 1].startsWith('--')) throw new UsageError(`${a} needs a value`)
      return argv[++i]
    }
    if (a === '--out') opts.out = take()
    else if (a === '--target-branch') opts.targetBranch = take()
    else if (a === '--priority') opts.priority = take()
    else if (a === '--check') opts.check = true
    else if (a === '-h' || a === '--help') opts.help = true
    else if (a.startsWith('-')) throw new UsageError(`unknown option ${a}`)
    else if (opts.blueprint) throw new UsageError(`unexpected argument ${JSON.stringify(a)}`)
    else opts.blueprint = a
  }
  if (!opts.help && (!opts.blueprint || !opts.out))
    throw new UsageError('need <blueprint.md> and --out <dir>')
  return opts
}

function git(cwd, args) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 256 << 20 })
  if (r.status !== 0)
    throw new UsageError(
      `git ${args.join(' ')} failed in ${cwd}: ${(r.stderr || r.error?.message || '').trim()}`,
    )
  return r.stdout
}

/** Running workers from the registry (dead PIDs reconciled away). Missing file = none; unreadable = fail closed. */
export function readActiveLeases(env = process.env) {
  const path = workerRegistryPath(env)
  if (!existsSync(path)) return []
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(`worker registry ${path} is unreadable: ${err.message}`)
  }
  return Object.entries(reconcileRegistry(raw).workers)
    .filter(([, w]) => w.status === 'running')
    .map(([key, w]) => ({
      stream: w.stream ?? key,
      branch: w.branch ?? null,
      lease: w.lease ?? null,
    }))
}

function readKernelFiles(root, warnings) {
  if (!existsSync(join(root, KERNEL_MANIFEST_REL))) {
    warnings.push(
      `${KERNEL_MANIFEST_REL} not found in ${root}: only ${KERNEL_DIR_PREFIX}** is treated as kernel lane`,
    )
    return []
  }
  return [...loadKernelManifest(root)]
}

export function main(
  argv = process.argv.slice(2),
  { stdout = process.stdout, stderr = process.stderr, env = process.env } = {},
) {
  let opts
  try {
    opts = parseArgs(argv)
    if (opts.help) {
      stdout.write(`${USAGE}\n`)
      return 0
    }
    const markdown = readFileSync(resolve(opts.blueprint), 'utf8')
    const root = git(process.cwd(), ['rev-parse', '--show-toplevel']).trim()
    const repoFiles = git(root, ['ls-files', '-z']).split('\0').filter(Boolean)
    const preWarnings = []
    const result = compileBlueprintToDag({
      blueprintMarkdown: markdown,
      repoFiles,
      activeLeases: readActiveLeases(env),
      kernelFiles: readKernelFiles(root, preWarnings),
      outDir: opts.out,
      targetBranch: opts.targetBranch,
      priority: opts.priority,
      check: opts.check,
    })
    for (const w of [...preWarnings, ...result.warnings]) stderr.write(`${TAG} WARN ${w}\n`)
    stdout.write(result.plan)
    for (const b of result.briefs)
      stdout.write(`${TAG} brief ${b.stream} ${b.bytes}B${opts.check ? '' : ` -> ${b.path}`}\n`)
    stdout.write(
      opts.check
        ? `${TAG} CHECK_OK streams=${result.briefs.length} (nothing written)\n`
        : `${TAG} wrote ${result.dagPath}\n`,
    )
    stdout.write(`${result.command}\n`)
    return 0
  } catch (err) {
    if (err instanceof BlueprintDagError) {
      for (const w of err.warnings) stderr.write(`${TAG} WARN ${w}\n`)
      for (const e of err.errors) stderr.write(`${TAG} ERROR ${e}\n`)
      return 1
    }
    if (err instanceof UsageError || err?.code === 'ENOENT') {
      stderr.write(`${TAG} ${err.message}\n${USAGE}\n`)
      return 2
    }
    throw err
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main()
  } catch (err) {
    process.stderr.write(`${TAG} fatal: ${err?.stack ?? err}\n`)
    process.exitCode = 1
  }
}
