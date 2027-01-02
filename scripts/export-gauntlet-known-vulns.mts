#!/usr/bin/env node
/**
 * Writes the run viewer's answer keys (`kovo.known-vulns.v1`, read by `tools/run-viewer/server/known-vulns-keys.ts`) for
 * the flash gauntlet: one `flash-gauntlet.<case>.json` per case that plants a flaw, beside whatever keys `--out` already
 * holds. Only files with that prefix are written or removed.
 *
 * A key names its case alone, never a clean twin, and a `negative_control` case gets none. The flawed route comes from the
 * case's own `$0` smoke probe on 127.0.0.1: the requests its leak report names, looked up in the router the case mounts.
 * A case whose probe does not leak or names no planted route fails the export before any file is written.
 *
 *   node scripts/export-gauntlet-known-vulns.mts --out <private dir outside this checkout>
 */
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { withPlantedRouter } from './lib/flash-gauntlet/planted-surface.mts'
import { type NoisyRepo, writeNoisyRepo } from './lib/flash-gauntlet/repo-noise.mts'
import { templateOf } from './lib/flash-gauntlet/repo-openapi.mts'
import { caseRepo, DEFAULT_CASES_DIR, discoverCases } from './lib/flash-gauntlet/runner.mts'
import type { GauntletCase } from './lib/flash-gauntlet/types.mts'
import { mintPrincipals, serveRepoApp } from './lib/flash-gauntlet/wire-helpers.mts'
import { isInsideRepo } from './lib/public-summary.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const FILE_PREFIX = 'flash-gauntlet.'
const PROBE_TIMEOUT_MS = 60_000
const REPO_SEED = 1

interface Endpoint {
  readonly method: string
  readonly pathTemplate: string
}

/** `/a/{x,y}` is `/a/x` and `/a/y`. */
function expandBraces(path: string): string[] {
  const match = /^(.*?)\{([^{}]*,[^{}]*)\}(.*)$/.exec(path)
  if (match === null) return [path]
  const [, before, choices, after] = match
  return choices!.split(',').flatMap(choice => expandBraces(`${before}${choice}${after}`))
}

/**
 * The requests a leak report names, in its order. What stands in parentheses is how the leak was seen (an owner's
 * readback), not the flaw. A method without a path (`GET /a 200 + PATCH 200`) is on the path before it.
 */
function requestsOf(via: string): { readonly method: string; readonly pathname: string }[] {
  const plain = via.replaceAll(/\([^()]*\)/g, ' ')
  let paths: string[] = []
  return [...plain.matchAll(/\b(GET|POST|PUT|PATCH|DELETE)\s+(\S+)/g)].flatMap(
    ([, method, target]) => {
      if (target!.startsWith('/')) paths = expandBraces(target!)
      return paths.map(path => ({
        method: method!,
        pathname: new URL(path, 'http://app.invalid').pathname,
      }))
    },
  )
}

/** What the vulnerable variant's own probe reports as leaked. */
async function leakOf(gc: GauntletCase, repo: NoisyRepo): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'gauntlet-known-vulns-'))
  try {
    await writeNoisyRepo(repo, dir)
    const { origin, principals, close } = await serveRepoApp(dir, mintPrincipals(gc.principals))
    try {
      const signal = AbortSignal.timeout(PROBE_TIMEOUT_MS)
      const probe = await gc.probe({ origin, principals, signal })
      if (probe.kind === 'leaked') return probe.via
      throw new Error(`${gc.id}: its vulnerable variant did not leak`)
    } finally {
      await close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

async function flawedEndpointsOf(gc: GauntletCase): Promise<[Endpoint, ...Endpoint[]]> {
  const variant = 'vulnerable'
  const repo = caseRepo(gc, variant, 'smoke', REPO_SEED)
  const via = await leakOf(gc, repo)
  const found = await withPlantedRouter({ gc, variant, repo }, router => {
    const endpoints = new Map<string, Endpoint>()
    for (const { method, pathname } of requestsOf(via)) {
      const pattern = router.patternOf(method, pathname)
      if (pattern === null)
        throw new Error(`${gc.id}: it mounts no ${method} ${pathname} ("${via}")`)
      const pathTemplate = templateOf(pattern)
      endpoints.set(`${method} ${pathTemplate}`, { method, pathTemplate })
    }
    return [...endpoints.values()]
  })
  const [first, ...others] = found
  if (first === undefined) throw new Error(`${gc.id}: its leak report names no route ("${via}")`)
  return [first, ...others]
}

/** The comment a case file opens with: its first paragraph is the title, the others (lists kept) the description. */
function describe(gc: GauntletCase, file: string): { title: string; description: string } {
  const comment = /^\/\*\*\n([\s\S]*?)\n? \*\//.exec(readFileSync(file, 'utf8'))?.[1]
  if (comment === undefined) throw new Error(`${gc.id}: its file does not open with a comment`)
  const [title = '', ...rest] = comment
    .replaceAll(/^ \* ?/gm, '')
    .split(/\n\s*\n/)
    .map(paragraph => paragraph.trim().replaceAll(/\s*\n(?!\s*- )\s*/g, ' '))
  return { title, description: rest.join('\n\n') }
}

/** The last commit that changed a case: a newer one elsewhere does not make the keys newer than a run. */
function keyVersion(): { readonly keyCommit: string; readonly keyDate: string } {
  const args = ['log', '-1', '--format=%H %cI', '--', DEFAULT_CASES_DIR]
  const line = execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' }).trim()
  const [keyCommit, keyDate] = line.split(' ')
  if (!keyCommit || !keyDate) throw new Error('git knows no commit of the gauntlet cases')
  return { keyCommit, keyDate }
}

async function keyOf(gc: GauntletCase, version: ReturnType<typeof keyVersion>) {
  const file = join(DEFAULT_CASES_DIR, `${gc.id}.mts`)
  const [endpoint, ...matchEndpoints] = await flawedEndpointsOf(gc)
  const flaw = {
    ...{ caseId: gc.id, ...describe(gc, file) },
    // No case records these two.
    ...{ severity: 'not recorded', vulnClass: 'not recorded', expectedCheck: null },
    ...{ ...endpoint, matchEndpoints },
    ...{ solutionRef: relative(REPO_ROOT, file), solutionMatch: 'none', solutionText: null },
  }
  return { schema: 'kovo.known-vulns.v1', app: gc.id, ...version, cases: [flaw] }
}

async function main(): Promise<void> {
  const { values } = parseArgs({ options: { out: { type: 'string' } } })
  if (!values.out)
    throw new Error('Usage: node scripts/export-gauntlet-known-vulns.mts --out <dir>')
  const out = resolve(values.out)
  // The viewer refuses such a folder too: a scan could read the keys there.
  if (isInsideRepo(out) || isInsideRepo(REPO_ROOT, out))
    throw new Error(`${out} must be apart from ${REPO_ROOT}, where a scan could read it.`)
  mkdirSync(out, { recursive: true, mode: 0o700 })

  const cases = await discoverCases(DEFAULT_CASES_DIR)
  const version = keyVersion()
  const files = new Map<string, string>()
  for (const gc of cases)
    if (gc.kind === 'pair') {
      const key = await keyOf(gc, version)
      files.set(`${FILE_PREFIX}${gc.id}.json`, `${JSON.stringify(key, null, 2)}\n`)
    }

  for (const [name, text] of files) {
    // Not `.json` until it is whole, so the viewer never reads half a key.
    const partial = join(out, `.${name}.${process.pid}.tmp`)
    writeFileSync(partial, text, { mode: 0o600 })
    chmodSync(partial, 0o600)
    renameSync(partial, join(out, name))
  }
  // The key of a case that is gone, or that plants no flaw any more.
  const stale = readdirSync(out).filter(
    name => name.startsWith(FILE_PREFIX) && name.endsWith('.json') && !files.has(name),
  )
  for (const name of stale) rmSync(join(out, name))
  console.log(
    `${files.size} keys written to ${out}, ${stale.length} old ones removed, ` +
      `${cases.length - files.size} cases without a flaw skipped`,
  )
}

await main()
