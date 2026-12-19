/**
 * Kernel P0 finding ids (`kernel-<review-id>-p0-<digest>`, filed by the async R3-05 kernel review) are P0 ids: the
 * attempt supervisor (post-merge-p0-widen.mts) accepts them instead of exiting 2 on every re-dispatch, and their
 * fix-forward streams resolve back to the id. Each id family keeps its exact grammar: anything else is still refused.
 * Ids are content-addressed (review id + file, line, edge, normalized proof): the same finding re-found maps to one id,
 * two distinct findings on one review to two (even citing one invariant in one file); legacy ordinal ids (`-p0-<n>`) still parse.
 */
import './helpers/subsystem-lock-dir.ts' // before any env spread: a private lock dir
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import * as p0 from '../scripts/lib/post-merge-p0-dispatch.mts'
import { kernelP0Id, parseP0Id } from '../scripts/lib/post-merge-p0-id.mts'
import { DISPATCH_STREAM_RE } from '../scripts/lib/merge-train-stream-key.mts'
import { isWidenedP0Stream, p0IdOfBranch } from '../scripts/lib/post-merge-p0-superseded.mts'
import { p0LogPath } from '../scripts/lib/post-merge-review-ledger.mts'

const GRAPH = 'src/server/kernel/object-binding-graph.ts'
/** A finding anchor with no line or edge: the shape a sanitized finding without a location carries. */
const at = (
  file: string,
  proof: string,
  line: number | null = null,
  edge: string | null = null,
) => ({
  file,
  line,
  edge,
  proof,
})
const KERNEL_ID = kernelP0Id(
  'r305-c106-w0-k2-transcript-utils-93d1244222f8',
  at(GRAPH, 'edge kept'),
)

test('the id parser accepts both families exactly and nothing else', () => {
  assert.match(
    kernelP0Id('r305-short-93d1244222f8', at(GRAPH, 'x')),
    /^kernel-r305-short-93d1244222f8-p0-[0-9a-f]{10}$/,
  )
  assert.deepEqual(parseP0Id(KERNEL_ID), { kind: 'kernel', id: KERNEL_ID })
  assert.deepEqual(parseP0Id('pmr-0a1b2c3d4e5f'), { kind: 'pmr', id: 'pmr-0a1b2c3d4e5f' })
  // Legacy ordinal ids (filed before content ids) keep resolving, so their Fixes-post-merge trailers still close.
  for (const legacy of [
    'kernel-r305-short-93d1244222f8-p0-2',
    'kernel-r305-short-93d1244222f8-p0-12',
  ])
    assert.deepEqual(parseP0Id(legacy), { kind: 'kernel', id: legacy })
  for (const bad of [
    'pmr-0a1b2c3d4e5',
    'pmr-0A1B2C3D4E5F',
    'kernel-r305-x-p0-0',
    'kernel-r305-x-p0-',
    'kernel-tbd-p0-1',
    'kernel-Up-p0-1',
    'kernel--p0-1',
    'kernel-r305-x-p0-0a1b2c3d4g', // 10 chars but not hex
    'kernel-r305-x-p0-0a1b2c3d4', // 9 hex: neither a digest nor an ordinal
    'kernel-r305-x-p0-0A1B2C3D4E',
    'r305-x-p0-1',
    '../kernel-r305-x-p0-1',
    // A verbatim 45-char review id: its widened stream (66 chars) is outside kovo-dispatch's grammar.
    'kernel-r305-c106-w0-k2-transcript-utils-93d1244222f8-p0-1',
  ])
    assert.equal(parseP0Id(bad), null, bad)
})

test('kernel P0 ids are content-addressed: one id per distinct finding, re-finds collapse', () => {
  const rid = 'r305-c106-w0-k2-object-graph-90406b248431'
  const AUDIENCE = 'src/server/kernel/object-binding-audience.ts'
  const inv = 'an audience edge never widens a sealed binding'
  // The same finding twice (reflowed whitespace included) is one id.
  assert.equal(
    kernelP0Id(rid, at(AUDIENCE, inv)),
    kernelP0Id(rid, at(AUDIENCE, `  an audience edge\n never   widens a sealed binding `)),
  )
  // Two different findings on one review: different file or different invariant, different ids.
  const ids = new Set([
    kernelP0Id(rid, at(AUDIENCE, inv)),
    kernelP0Id(rid, at(GRAPH, inv)),
    kernelP0Id(rid, at(AUDIENCE, 'a graph node keeps its tenant')),
    kernelP0Id('r305-other-review-90406b248431', at(AUDIENCE, inv)),
  ])
  assert.equal(ids.size, 4)
})

test('two gaps citing one invariant in one file but at different lines or edges never collapse into one id', () => {
  const rid = 'r305-c106-w0-k2-object-graph-90406b248431'
  const inv = 'invariant: a sealed binding never widens'
  const base = kernelP0Id(rid, at(GRAPH, inv, 41, 'audience-edge'))
  // An identical finding (whitespace-reflowed proof included) is one id: a re-find stays deduped.
  assert.equal(
    base,
    kernelP0Id(
      rid,
      at(GRAPH, `  invariant: a sealed\n binding   never widens `, 41, 'audience-edge'),
    ),
  )
  // Same file + invariant, different line, edge, or a located vs unlocated finding: distinct ids (fail closed).
  const ids = new Set([
    base,
    kernelP0Id(rid, at(GRAPH, inv, 97, 'audience-edge')),
    kernelP0Id(rid, at(GRAPH, inv, 41, 'tenant-edge')),
    kernelP0Id(rid, at(GRAPH, inv, null, 'audience-edge')),
    kernelP0Id(rid, at(GRAPH, inv, 41, null)),
    kernelP0Id(rid, at(GRAPH, `${inv} — summary names a second path`, 41, 'audience-edge')),
  ])
  assert.equal(ids.size, 6)
  for (const id of ids) assert.equal(parseP0Id(id)?.id, id)
})

test('kernel P0 fix-forward streams resolve to their id, first and widened attempt', () => {
  assert.equal(p0IdOfBranch(`agents/${p0.p0Stream(KERNEL_ID)}`), KERNEL_ID)
  assert.equal(p0IdOfBranch(`agents/${p0.p0Stream(KERNEL_ID)}-w`), KERNEL_ID)
  assert.equal(isWidenedP0Stream(`${p0.p0Stream(KERNEL_ID)}-w`), true)
  assert.equal(isWidenedP0Stream(p0.p0Stream(KERNEL_ID)), false)
  assert.equal(p0IdOfBranch('agents/fix-p0-not-an-id'), null)
})

test('every minted kernel P0 id names dispatchable first and widened streams (review ids of 20..64 chars)', () => {
  for (let len = 20; len <= 64; len++) {
    const rid = `r305-${'c106-w0-k2-transcript-utils-and-more-slug-text-0123456789'.repeat(2)}`
      .slice(0, len - 13)
      .replace(/[^a-z0-9]+$/, '')
      .concat('-93d1244222f8')
    for (const invariant of ['one', 'two']) {
      const id = kernelP0Id(rid, at(GRAPH, invariant))
      assert.equal(parseP0Id(id)?.id, id, `${rid} ${invariant}`)
      for (const stream of [p0.p0Stream(id), `${p0.p0Stream(id)}-w`])
        assert.ok(DISPATCH_STREAM_RE.test(stream), `${stream} (${stream.length} chars)`)
      assert.equal(p0IdOfBranch(`agents/${p0.p0Stream(id)}-w`), id)
    }
  }
  // Distinct review ids that share a long prefix keep distinct finding ids (the digest covers the full id).
  const a = kernelP0Id(`r305-${'a'.repeat(50)}-0123456789ab`, at(GRAPH, 'same'))
  const b = kernelP0Id(`r305-${'a'.repeat(50)}-0123456789ac`, at(GRAPH, 'same'))
  assert.notEqual(a, b)
})

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-p0-kernel-id-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const stateDir = join(root, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  const calls = join(root, 'calls.txt')
  // A dispatcher stand-in that runs and exits 0 with no result: the supervisor logs one skip line.
  writeFileSync(
    join(repo, 'scripts', 'kovo-dispatch.mjs'),
    `import { appendFileSync } from 'node:fs'\nappendFileSync(${JSON.stringify(calls)}, 'ran\\n')\n`,
  )
  const run = (id: string) =>
    spawnSync(process.execPath, p0.p0SupervisorArgv(id, stateDir, ['scripts/kovo-dispatch.mjs']), {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
    })
  return { stateDir, calls, run }
}

test('real process: the attempt supervisor runs a kernel P0 id instead of refusing it', t => {
  const s = setup(t)
  const r = s.run(KERNEL_ID)
  assert.equal(r.status, 0, r.stderr)
  assert.doesNotMatch(r.stderr, /is not a pmr id|neither a pmr id/)
  assert.equal(readFileSync(s.calls, 'utf8'), 'ran\n')
  assert.match(readFileSync(p0LogPath(s.stateDir), 'utf8'), new RegExp(`id=${KERNEL_ID} `))
})

test('real process: a string of neither id family still exits 2 before any dispatch', t => {
  const s = setup(t)
  const r = s.run('kernel-tbd-p0-1')
  assert.equal(r.status, 2)
  assert.match(r.stderr, /--id kernel-tbd-p0-1 is neither a pmr id nor a kernel P0 finding id/)
  assert.equal(existsSync(s.calls), false)
})
