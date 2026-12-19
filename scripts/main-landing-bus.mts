#!/usr/bin/env node
/**
 * main-landing-bus CLI (GENERALIZED-LANDING-BUS: a) over scripts/lib/main-landing-bus.mts.
 *
 *   node scripts/main-landing-bus.mts publish --sha <sha> --branch <b> [--stream <s>] [--priority p0|p1|p2|p3|normal]
 *       [--files a,b] [--batch-id <id>] [--merged-at <iso>] [--dry-run]
 *       Appends one event to <queue dir>/main-landings.jsonl and fires matching subscribers (detached).
 *       `touchesKernel` is derived from scripts/kernel-manifest.json. `--dry-run` prints the event and the
 *       subscribers it would fire, writing and spawning nothing.
 *   node scripts/main-landing-bus.mts tail [--since <sha>] [--limit <n>] [--json]
 *       Events after the cursor sha (the most recent <n> when --limit is given).
 *   node scripts/main-landing-bus.mts hooks --list [--json]
 *       Subscribers from <queue dir>/main-landing-hooks.json.
 *
 * Exit: 0 ok, 1 publish could not append, 2 usage / invalid input / unreadable kernel manifest.
 */
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  type LandingPriority,
  LANDING_PRIORITIES,
  loadMainLandingSubscribers,
  type MainLandingEvent,
  parseMainLandingEvent,
  publishMainLanding,
  readMainLandingEventsSince,
  streamOfBranch,
  subscriberMatches,
} from './lib/main-landing-bus.mts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const USAGE =
  'usage: main-landing-bus.mts publish --sha <sha> --branch <b> [--stream <s>] [--priority p0|p1|p2|p3|normal] ' +
  '[--files a,b] [--batch-id <id>] [--merged-at <iso>] [--dry-run]\n' +
  '       main-landing-bus.mts tail [--since <sha>] [--limit <n>] [--json]\n' +
  '       main-landing-bus.mts hooks --list [--json]'

class UsageError extends Error {}

function kernelManifestFiles(): ReadonlySet<string> {
  const path = join(REPO_ROOT, 'scripts/kernel-manifest.json')
  let parsed: unknown
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new UsageError(
      `kernel manifest ${path} unreadable: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  const files = (parsed as { files?: unknown }).files
  if (!Array.isArray(files) || !files.every(f => typeof f === 'string')) {
    throw new UsageError(`kernel manifest ${path} has no files[] string list`)
  }
  return new Set(files)
}

function publish(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      sha: { type: 'string' },
      branch: { type: 'string' },
      stream: { type: 'string' },
      priority: { type: 'string', default: 'normal' },
      files: { type: 'string', default: '' },
      'batch-id': { type: 'string' },
      'merged-at': { type: 'string' },
      'dry-run': { type: 'boolean', default: false },
    },
    strict: true,
  })
  if (values.sha === undefined || values.branch === undefined)
    throw new UsageError('publish needs --sha and --branch')
  if (!(LANDING_PRIORITIES as readonly string[]).includes(values.priority)) {
    throw new UsageError(`--priority must be one of ${LANDING_PRIORITIES.join('|')}`)
  }
  const changedFiles = values.files
    .split(',')
    .map(f => f.trim())
    .filter(f => f.length > 0)
  const kernel = kernelManifestFiles()
  const decoded = parseMainLandingEvent({
    schemaVersion: 1,
    sha: values.sha,
    branch: values.branch,
    stream: values.stream ?? streamOfBranch(values.branch),
    priority: values.priority as LandingPriority,
    changedFiles,
    touchesKernel: changedFiles.some(f => kernel.has(f)),
    mergedAt: values['merged-at'] ?? new Date().toISOString(),
    ...(values['batch-id'] === undefined ? {} : { batchId: values['batch-id'] }),
  })
  if (decoded.kind === 'invalid') throw new UsageError(`invalid event: ${decoded.detail}`)
  const event: MainLandingEvent = decoded.value
  if (values['dry-run']) {
    const loaded = loadMainLandingSubscribers()
    const wouldFire = loaded.subscribers
      .filter(s => s.enabled && subscriberMatches(s.match, event))
      .map(s => s.id)
    process.stdout.write(
      `${JSON.stringify({ dryRun: true, event, hooks: loaded.source, wouldFire })}\n`,
    )
    return 0
  }
  const report = publishMainLanding(event)
  process.stdout.write(`${JSON.stringify(report)}\n`)
  return report.append.kind === 'appended' ? 0 : 1
}

function tail(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      since: { type: 'string' },
      limit: { type: 'string' },
      json: { type: 'boolean', default: false },
    },
    strict: true,
  })
  let limit: number | null = null
  if (values.limit !== undefined) {
    limit = Number(values.limit)
    if (!Number.isInteger(limit) || limit < 1)
      throw new UsageError('--limit must be a positive integer')
  }
  const result = readMainLandingEventsSince(values.since)
  if (result.cursor === 'missing') {
    process.stderr.write(
      `main-landing-bus: cursor ${values.since} not in the log; showing every event\n`,
    )
  }
  if (result.malformedLines.length > 0) {
    process.stderr.write(
      `main-landing-bus: skipped malformed line(s) ${result.malformedLines.join(', ')}\n`,
    )
  }
  const events = limit === null ? result.events : result.events.slice(-limit)
  if (values.json) {
    const shown = { cursor: result.cursor, malformedLines: result.malformedLines, events }
    process.stdout.write(`${JSON.stringify(shown)}\n`)
    return 0
  }
  for (const e of events) {
    const kernel = e.touchesKernel ? ' kernel' : ''
    process.stdout.write(
      `${e.mergedAt} ${e.sha} ${e.priority} ${e.stream}${kernel} files=${e.changedFiles.length}\n`,
    )
  }
  return 0
}

function hooks(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      list: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
    },
    strict: true,
  })
  if (!values.list) throw new UsageError('hooks needs --list')
  const loaded = loadMainLandingSubscribers()
  if (values.json) {
    process.stdout.write(`${JSON.stringify(loaded)}\n`)
    return 0
  }
  process.stdout.write(
    `hooks: ${loaded.source.kind} ${'path' in loaded.source ? loaded.source.path : ''}\n`,
  )
  if (loaded.source.kind === 'unreadable')
    process.stdout.write(`  error: ${loaded.source.detail}\n`)
  for (const s of loaded.subscribers) {
    const cooldown = s.cooldownSec === undefined ? '' : ` cooldown=${s.cooldownSec}s`
    process.stdout.write(
      `  ${s.enabled ? 'on ' : 'off'} ${s.id} match=${JSON.stringify(s.match)}${cooldown} cmd=${s.command.join(' ')}\n`,
    )
  }
  for (const bad of loaded.invalid) process.stdout.write(`  invalid #${bad.index}: ${bad.detail}\n`)
  return 0
}

function main(argv: readonly string[]): number {
  const [cmd, ...rest] = argv
  try {
    switch (cmd) {
      case 'publish':
        return publish(rest)
      case 'tail':
        return tail(rest)
      case 'hooks':
        return hooks(rest)
      default:
        throw new UsageError(cmd === undefined ? 'missing subcommand' : `unknown subcommand ${cmd}`)
    }
  } catch (err) {
    if (!(err instanceof UsageError) && !(err instanceof TypeError && 'code' in err)) throw err
    process.stderr.write(`main-landing-bus: ${err.message}\n${USAGE}\n`)
    return 2
  }
}

process.exitCode = main(process.argv.slice(2))
