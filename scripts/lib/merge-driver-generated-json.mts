#!/usr/bin/env node
/**
 * Git merge driver for an explicit, reviewed list of generated / append-only JSON files
 * (`.gitattributes` `merge=kovo-generated-json`; table: GENERATED_JSON_MERGE_FILES below).
 *
 * Invoked by git as `node scripts/lib/merge-driver-generated-json.mts %O %A %B %P` (cwd = worktree top level).
 * Three-way structural merge of base (%O), ours (%A) and theirs (%B):
 *   - a value only one side changed takes that side; identical changes collapse;
 *   - arrays changed on both sides merge as SETS: items either side removed vs base stay removed (a ratchet
 *     never regains a pruned entry), additions from both sides are kept, then stable-sorted when every
 *     input was already sorted (otherwise ours order + theirs additions);
 *   - any other divergence (scalars, object vs array, duplicate items, unparseable JSON) is a conflict.
 * `kernel-manifest` additionally fails closed unless `files` and `entries` stay a consistent 1:1 sorted set.
 * The driver cannot run `gen-kernel-manifest.ts` (merge-ort merges in memory: no merged tree exists while
 * the driver runs), so the merged-tree gate's manifest freshness `--check` remains the authority.
 * On conflict: writes `git merge-file` conflict markers into %A and exits 1 (git reports a normal conflict).
 * Output keeps ours' indentation and trailing newline.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'

export const MERGE_DRIVER_NAME = 'kovo-generated-json'
export const MERGE_DRIVER_COMMAND = 'node scripts/lib/merge-driver-generated-json.mts %O %A %B %P'

export type Strategy = 'append-only' | 'kernel-manifest'

/** Reviewed registry; `.gitattributes` must list exactly these paths (tests/merge-driver-generated-json.test.ts). */
export const GENERATED_JSON_MERGE_FILES: Readonly<Record<string, Strategy>> = Object.freeze({
  'scripts/kernel-manifest.json': 'kernel-manifest',
  'scripts/unwired-baseline.json': 'append-only',
  'scripts/security-optional-baseline.json': 'append-only',
})

type Json = null | boolean | number | string | Json[] | { [k: string]: Json }

class MergeConflict extends Error {}

const isObj = (v: unknown): v is Record<string, Json> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function canonical(v: Json | undefined): string {
  if (v === undefined) return '<absent>'
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`
  if (isObj(v)) {
    const keys = Object.keys(v).sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
  }
  return JSON.stringify(v)
}

const same = (a: Json | undefined, b: Json | undefined) => canonical(a) === canonical(b)
const itemKey = (v: Json) => (typeof v === 'string' ? v : canonical(v))

const COMPARATORS: ReadonlyArray<(a: string, b: string) => number> = [
  (a, b) => (a < b ? -1 : a > b ? 1 : 0),
  (a, b) => a.localeCompare(b),
]

function keySet(arr: Json[], path: string): Set<string> {
  const keys = new Set<string>()
  for (const item of arr) {
    const k = itemKey(item)
    if (keys.has(k))
      throw new MergeConflict(`${path}: duplicate item ${k.slice(0, 120)} (not a set)`)
    keys.add(k)
  }
  return keys
}

function mergeArray(base: Json[], ours: Json[], theirs: Json[], path: string): Json[] {
  const [b, o, t] = [keySet(base, path), keySet(ours, path), keySet(theirs, path)]
  const out = ours.filter(item => t.has(itemKey(item)) || !b.has(itemKey(item)))
  for (const item of theirs) {
    const k = itemKey(item)
    if (!o.has(k) && !b.has(k)) out.push(item)
  }
  const inputs = [base, ours, theirs].map(a => a.map(itemKey))
  const cmp = COMPARATORS.find(c =>
    inputs.every(keys => keys.every((k, i) => i === 0 || c(keys[i - 1]!, k) <= 0)),
  )
  return cmp ? out.sort((x, y) => cmp(itemKey(x), itemKey(y))) : out
}

function mergeValue(
  base: Json | undefined,
  ours: Json | undefined,
  theirs: Json | undefined,
  path: string,
) {
  if (same(ours, theirs)) return ours
  if (base !== undefined && same(base, ours)) return theirs
  if (base !== undefined && same(base, theirs)) return ours
  if (base === undefined && ours === undefined) return theirs
  if (base === undefined && theirs === undefined) return ours
  if (Array.isArray(ours) && Array.isArray(theirs) && (base === undefined || Array.isArray(base)))
    return mergeArray(base ?? [], ours, theirs, path)
  if (isObj(ours) && isObj(theirs) && (base === undefined || isObj(base))) {
    const out: Record<string, Json> = {}
    const keys = [...Object.keys(ours), ...Object.keys(theirs).filter(k => !(k in ours))]
    for (const k of keys) {
      const v = mergeValue(base?.[k], ours[k], theirs[k], `${path}.${k}`)
      if (v !== undefined) out[k] = v
    }
    return out
  }
  throw new MergeConflict(`${path}: both sides changed a non-array value differently`)
}

function checkKernelManifest(merged: Json | undefined): void {
  if (!isObj(merged) || !Array.isArray(merged.files) || !Array.isArray(merged.entries))
    throw new MergeConflict('kernel-manifest: merged value lacks files[]/entries[]')
  const files = merged.files
  if (!files.every(f => typeof f === 'string'))
    throw new MergeConflict('kernel-manifest: non-string files[] item')
  const byFile = new Map<string, Json>()
  for (const e of merged.entries) {
    const f = isObj(e) ? e.file : undefined
    if (typeof f !== 'string' || byFile.has(f))
      throw new MergeConflict(`kernel-manifest: entries[] not keyed 1:1 by file (${String(f)})`)
    byFile.set(f, e)
  }
  if (byFile.size !== files.length || !files.every(f => byFile.has(f as string)))
    throw new MergeConflict('kernel-manifest: files[] and entries[] diverged after merge')
  merged.entries = files.map(f => byFile.get(f as string)!)
}

function indentOf(text: string): string | number {
  const m = /\n([ \t]+)\S/.exec(text)
  return m ? m[1]! : 2
}

export type MergeResult = { ok: true; text: string } | { ok: false; reason: string }

/** Pure three-way merge of the JSON texts for `path` (repo-relative); never throws. */
export function mergeGeneratedJson(
  base: string,
  ours: string,
  theirs: string,
  path: string,
): MergeResult {
  const strategy = GENERATED_JSON_MERGE_FILES[path]
  if (!strategy)
    return { ok: false, reason: `${path} is not a registered generated/append-only JSON file` }
  return mergeJsonByStrategy(base, ours, theirs, strategy)
}

/**
 * Pure three-way merge with an explicit strategy (callers own their own reviewed path registry, e.g. the merge
 * train's generated-JSON conflict resolver); never throws on a merge conflict.
 */
export function mergeJsonByStrategy(
  base: string,
  ours: string,
  theirs: string,
  strategy: Strategy,
): MergeResult {
  try {
    const parse = (label: string, text: string): Json => {
      try {
        return JSON.parse(text) as Json
      } catch (err) {
        throw new MergeConflict(`${label} side is not valid JSON: ${(err as Error).message}`)
      }
    }
    const merged = mergeValue(
      parse('base', base),
      parse('ours', ours),
      parse('theirs', theirs),
      '$',
    )
    if (strategy === 'kernel-manifest') checkKernelManifest(merged)
    const tail = ours.endsWith('\n') ? '\n' : ''
    return { ok: true, text: `${JSON.stringify(merged, null, indentOf(ours))}${tail}` }
  } catch (err) {
    if (err instanceof MergeConflict) return { ok: false, reason: err.message }
    throw err
  }
}

function git(repo: string, args: string[]) {
  return spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
}

/** Idempotently registers the driver in the repo-LOCAL git config (never global). Throws on git failure. */
export function installGeneratedJsonMergeDriver(repo: string): { changed: boolean } {
  const want: Array<[string, string]> = [
    [`merge.${MERGE_DRIVER_NAME}.name`, 'Kovo generated/append-only JSON three-way set merge'],
    [`merge.${MERGE_DRIVER_NAME}.driver`, MERGE_DRIVER_COMMAND],
  ]
  let changed = false
  for (const [key, value] of want) {
    if (git(repo, ['config', '--local', '--get', key]).stdout.replace(/\n$/, '') === value) continue
    const r = git(repo, ['config', '--local', key, value])
    if (r.status !== 0) throw new Error(`git config --local ${key} failed: ${r.stderr.trim()}`)
    changed = true
  }
  return { changed }
}

function main(argv: readonly string[]): number {
  const [basePath, oursPath, theirsPath, path] = argv
  if (!basePath || !oursPath || !theirsPath || !path) {
    process.stderr.write('usage: merge-driver-generated-json.mts <%O> <%A> <%B> <%P>\n')
    return 2
  }
  const r = mergeGeneratedJson(
    readFileSync(basePath, 'utf8'),
    readFileSync(oursPath, 'utf8'),
    readFileSync(theirsPath, 'utf8'),
    path,
  )
  if (r.ok) {
    writeFileSync(oursPath, r.text)
    return 0
  }
  process.stderr.write(`${MERGE_DRIVER_NAME}: CONFLICT ${path}: ${r.reason}\n`)
  const mf = spawnSync(
    'git',
    ['merge-file', '-L', 'ours', '-L', 'base', '-L', 'theirs', oursPath, basePath, theirsPath],
    {
      encoding: 'utf8',
    },
  )
  if (mf.error || (mf.status ?? -1) < 0)
    process.stderr.write(
      `${MERGE_DRIVER_NAME}: git merge-file failed: ${mf.error?.message ?? mf.stderr}\n`,
    )
  return 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  process.exitCode = main(process.argv.slice(2))
}
