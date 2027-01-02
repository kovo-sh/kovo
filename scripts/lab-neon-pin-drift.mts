/**
 * lab-neon-pin-drift: are the packages behind a lab's Neon still the right ones? Reads the versions pinned in the
 * lockfile, asks npm's public list of security notices about them, and reads in the changelog of Neon's own library
 * which version of Better Auth Neon names.
 *
 *   node scripts/lab-neon-pin-drift.mts [--lockfile <path>] [--mirror <base url>]
 *
 * Reports a notice for a version we ship and a version at Neon that is newer than ours, nothing else. JSON goes to
 * stdout, a short summary to stderr. Exit 0: both were checked and there is nothing to report; 1: something to report;
 * 2: nothing to report, but a check could not be made (no network, an answer nobody can read). With exit 1 too,
 * `notChecked` in the JSON names a check that could not be made; `regular-look.mts` reads it. It changes no file and
 * needs no key. `--mirror` reads `https://<host>/<path>` from `<base url>/<host>/<path>` instead.
 *
 * It needs the network, so only the weekly timer in `scripts/host-control-plane.json` runs it, never a merge gate:
 * `scripts/regular-look.mts` files what it finds as a backlog item. That host has no `node_modules`: no npm package may be
 * imported here.
 * How to move a pin: the head of `packages/cli/assets/lab-neon/auth.mjs`.
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { compareVersions } from '../packages/cli/src/version.mjs'

/** The time a request gets, as in `idp-shape-drift.mts`. */
const FETCH_TIMEOUT_MS = 30_000
const LOCKFILE = join(
  resolve(import.meta.dirname, '..'),
  'packages/cli/assets/lab-neon-install/package-lock.json',
)
const NOTICES = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk'
const CHANGELOG =
  'https://raw.githubusercontent.com/neondatabase/neon-pkgs/main/packages/auth/CHANGELOG.md'
const LIBRARY = 'better-auth'

type Finding =
  | {
      readonly kind: 'notice'
      readonly package: string
      readonly version: string
      readonly affected: string
      readonly title: string
      readonly url: string
    }
  | {
      readonly kind: 'newer_at_neon'
      readonly package: string
      readonly version: string
      readonly neon: string
    }
type Outcome =
  | { readonly kind: 'checked'; readonly findings: readonly Finding[] }
  | { readonly kind: 'not_checked'; readonly source: string; readonly reason: string }
type Pins = ReadonlyMap<string, readonly string[]>

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

function pinnedVersions(lockfile: string): Pins {
  const lock: unknown = JSON.parse(readFileSync(lockfile, 'utf8'))
  if (!isRecord(lock) || !isRecord(lock.packages)) throw new Error(`${lockfile} has no "packages"`)
  const pins = new Map<string, string[]>()
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === '') continue
    const version = isRecord(entry) ? entry.version : undefined
    // Only a plain release: `releaseVersus` compares nothing else.
    if (typeof version !== 'string' || !/^\d+\.\d+\.\d+$/.test(version))
      throw new Error(`${lockfile} pins no plain x.y.z version for ${path}`)
    const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length)
    pins.set(name, [...new Set([...(pins.get(name) ?? []), version])])
  }
  return pins
}

/** Compares a release with a version that may have a suffix: 1.7.16 comes after 1.7.16-beta.1. */
const releaseVersus = (release: string, other: string): number =>
  compareVersions(release, other) || (other.includes('-') ? 1 : 0)

/** The ranges npm's notices use: comparators that all hold, in groups of which one holds (`>=1.0.0 <1.2.3 || <0.9.0`). */
function isAffected(version: string, range: string): boolean {
  const groups = range.split('||').map(group =>
    group
      .trim()
      .replace(/([<>=])\s+/g, '$1')
      .split(/\s+/)
      .map(comparator => {
        if (comparator === '*') return true
        const parts = /^(<=|>=|<|>|=)?(\d+\.\d+\.\d+(?:-[\w.-]+)?)$/.exec(comparator)
        if (parts === null) throw new Error(`cannot read the range ${JSON.stringify(range)}`)
        const order = releaseVersus(version, parts[2]!)
        switch (parts[1]) {
          case '<':
            return order < 0
          case '<=':
            return order <= 0
          case '>':
            return order > 0
          case '>=':
            return order >= 0
          default:
            return order === 0
        }
      }),
  )
  return groups.some(group => group.every(Boolean))
}

function noticesFor(pins: Pins, answer: unknown): Finding[] {
  if (!isRecord(answer)) throw new Error('the answer is no list of notices by package')
  return Object.entries(answer).flatMap(([name, notices]) => {
    const versions = pins.get(name)
    if (versions === undefined || !Array.isArray(notices))
      throw new Error(
        `the answer has no list of notices for a package we asked about: ${JSON.stringify(name)}`,
      )
    return notices.flatMap((notice: unknown): Finding[] => {
      const { vulnerable_versions: affected, title, url } = isRecord(notice) ? notice : {}
      if (typeof affected !== 'string' || typeof title !== 'string' || typeof url !== 'string')
        throw new Error(`a notice for ${name} lacks its range, title or address`)
      return versions
        .filter(version => isAffected(version, affected))
        .map(version => ({ kind: 'notice', package: name, version, affected, title, url }))
    })
  })
}

/**
 * The version of Better Auth in the newest release of Neon's library that names one, as in "Raise the Better Auth 1.7
 * patch-range floor to 1.7.31" or "`better-auth` is now a `~1.7.12` range". Of "from 1.7.12 to 1.7.16" the second counts.
 * "Better Auth UI" and `@better-auth/utils` are other packages.
 */
function versionNeonNames(changelog: string): string {
  const named =
    /(?<![@/\w-])better[- ]auth\b(?![-/]| ui\b).*?(\d+\.\d+\.\d+(?:-\w+(?:\.\w+)*)?)(?:`? to `?[~^]?(\d+\.\d+\.\d+(?:-\w+(?:\.\w+)*)?))?/i
  for (const release of changelog.split(/^## /m).slice(1)) {
    // A sentence of its own each, so that the version of another package in the next one is not taken.
    for (const sentence of release.replace(/\n(?!\s*[-#\n])\s*/g, ' ').split(/\n|(?<=[.;])\s/)) {
      const match = named.exec(sentence)
      if (match !== null) return match[2] ?? match[1]!
    }
  }
  throw new Error('no release in the changelog names a version of Better Auth')
}

async function read(url: string, mirror: string | undefined, init: RequestInit): Promise<Response> {
  const { host, pathname } = new URL(url)
  const from = mirror === undefined ? url : `${mirror}/${host}${pathname}`
  const response = await fetch(from, { ...init, signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response
}

async function askNpm(pins: Pins, mirror: string | undefined): Promise<Finding[]> {
  const response = await read(NOTICES, mirror, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(Object.fromEntries(pins)),
  })
  return noticesFor(pins, await response.json())
}

async function askNeon(pins: Pins, mirror: string | undefined): Promise<Finding[]> {
  const ours = pins.get(LIBRARY)
  if (ours === undefined) throw new Error(`the lockfile pins no ${LIBRARY}`)
  const neon = versionNeonNames(await (await read(CHANGELOG, mirror, {})).text())
  return ours
    .filter(version => releaseVersus(version, neon) < 0)
    .map(version => ({ kind: 'newer_at_neon', package: LIBRARY, version, neon }))
}

async function check(source: string, ask: Promise<Finding[]>): Promise<Outcome> {
  try {
    return { kind: 'checked', findings: await ask }
  } catch (error) {
    const cause =
      error instanceof Error && error.cause !== undefined ? `: ${String(error.cause)}` : ''
    return { kind: 'not_checked', source, reason: `${String(error)}${cause}` }
  }
}

function findingLine(f: Finding): string {
  switch (f.kind) {
    case 'notice':
      return `NOTICE  ${f.package} ${f.version}: ${JSON.stringify(f.title)}, affects ${f.affected}, ${f.url}`
    case 'newer_at_neon':
      return `NEWER  ${f.package}: Neon names ${f.neon}, we ship ${f.version}`
  }
}

async function main(): Promise<number> {
  const { lockfile, mirror } = parseArgs({
    options: { lockfile: { type: 'string', default: LOCKFILE }, mirror: { type: 'string' } },
  }).values
  const pins = pinnedVersions(lockfile)
  const outcomes = await Promise.all([
    check(NOTICES, askNpm(pins, mirror)),
    check(CHANGELOG, askNeon(pins, mirror)),
  ])
  const findings = outcomes.flatMap(o => (o.kind === 'checked' ? o.findings : []))
  const notChecked = outcomes.flatMap(o => (o.kind === 'not_checked' ? [o] : []))
  process.stdout.write(
    `${JSON.stringify({ ok: findings.length + notChecked.length === 0, findings, notChecked }, null, 2)}\n`,
  )
  for (const finding of findings) process.stderr.write(`${findingLine(finding)}\n`)
  for (const { source, reason } of notChecked)
    process.stderr.write(`NOT CHECKED  ${source}: ${reason}\n`)
  if (findings.length > 0) return 1
  if (notChecked.length > 0) return 2
  process.stderr.write('lab-neon-pin-drift: OK\n')
  return 0
}

try {
  process.exitCode = await main()
} catch (error) {
  process.stderr.write(`lab-neon-pin-drift: NOT CHECKED: ${String(error)}\n`)
  process.exitCode = 2
}
