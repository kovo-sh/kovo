/**
 * infra-a7057139de: the drainer's kernel-lease classification (gates opus routing, kernel review, allowKernel) moved
 * from "recompile every kernel glob for every file" to a matcher compiled once per manifest version. The old per-pair
 * rule stays here as the oracle: the fast path must agree with it on every live manifest entry, every live backlog
 * row (when a local backlog exists), and fuzzed `**` / `*` / `?` / brace / trailing-`/` lease globs.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  KERNEL_PATHS,
  kernelFileMatcher,
  kernelLeaseOf,
  leaseEntryOverlaps,
} from '../scripts/lib/coord-backlog-drainer-kernel.mts'

const repo = fileURLToPath(new URL('..', import.meta.url))
const manifest: string[] = JSON.parse(
  readFileSync(join(repo, 'scripts/kernel-manifest.json'), 'utf8'),
).files
const kernelPaths = [...KERNEL_PATHS, ...manifest]
const oracle = (file: string) => kernelPaths.some(path => leaseEntryOverlaps(file, path))

function fuzzGlobs(seed: number): string[] {
  let s = seed
  const rand = (n: number) => ((s = (s * 1103515245 + 12345) >>> 0) >>> 8) % n
  const pick = <T>(xs: readonly T[]) => xs[rand(xs.length)]
  const segs = manifest.flatMap(f => f.split('/'))
  const out: string[] = []
  for (let i = 0; i < 400; i++) {
    const base = pick(manifest).split('/')
    const cut = 1 + rand(base.length)
    const parts = base.slice(0, cut).map(seg => {
      switch (rand(7)) {
        case 0:
          return '**'
        case 1:
          return '*'
        case 2:
          return `${seg.slice(0, 1 + rand(Math.max(1, seg.length)))}*`
        case 3:
          return seg.replace(/[a-z]/, '?')
        case 4:
          return `{${seg},${pick(segs)}}`
        case 5:
          return pick(segs)
        default:
          return seg
      }
    })
    out.push(parts.join('/') + (rand(4) === 0 ? '/' : ''))
  }
  return out
}

test('fast kernel matcher agrees with the per-pair oracle on manifest entries, dirs and fuzzed globs', () => {
  const fast = kernelFileMatcher(kernelPaths)
  const cases = [
    ...manifest,
    ...manifest.map(f => f.split('/').slice(0, -1).join('/')).filter(Boolean),
    'src/server/kernel',
    'src/server/kernel/',
    './src/server/proof-kernel/x.ts',
    'src/**',
    '**',
    'scripts/*.json',
    'scripts/lib/coord-backlog-drainer.mts',
    'tests/foo/',
    'src/server/{engine,kernel}/**',
    ...fuzzGlobs(7),
    ...fuzzGlobs(1_000_003),
  ]
  let kernelHits = 0
  for (const file of cases) {
    const want = oracle(file)
    if (want) kernelHits++
    assert.equal(fast(file), want, file)
  }
  assert.ok(kernelHits > 0 && kernelHits < cases.length, 'fuzz covers both verdicts')
})

test('fast matcher fails like the oracle on unsupported glob shapes', () => {
  const fast = kernelFileMatcher(kernelPaths)
  for (const bad of ['src/{a,{b,c}}/x.ts', 'src/a}/x.ts'])
    assert.throws(() => fast(bad), () => (assert.throws(() => oracle(bad)), true))
})

test('kernelLeaseOf agrees with the oracle on every live backlog row', () => {
  const backlog = join(homedir(), '.config/kovo/coord-backlog.jsonl')
  const rows: { files?: string[] }[] = existsSync(backlog)
    ? readFileSync(backlog, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map(line => JSON.parse(line))
    : []
  rows.push({ files: ['src/server/kernel/'] }, { files: ['scripts/lib/a.mts', 'tests/b.test.ts'] })
  const lease = kernelLeaseOf(repo)
  for (const row of rows) {
    const files = row.files ?? []
    assert.equal(lease(files), files.some(oracle), JSON.stringify(files))
  }
})
