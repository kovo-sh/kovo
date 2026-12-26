/**
 * Pure pins of the probe-carried marker reading (`support/prove-probe-marker.ts`) and the full-path marker locator
 * (`findMarkerLeaf` / `readJsonLeafAt`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import {
  carriedMarkerOf,
  probeMarkerOf,
} from '../src/server/verify/coding-prove/support/prove-probe-marker.ts'
import {
  findMarkerLeaf,
  readJsonLeafAt,
} from '../src/server/verify/inline/live-tenancy-baseline-helpers.ts'

const MARK = 'kovo_mark_5f1c9a'
const OLD = 'kovo_ctl_77b0e2'
const mint = (handle: string, kind: ProveCanaryMint['kind'] = 'mutationCanary') => ({
  handle,
  kind,
  plaintext: `plain-${handle}`,
})

describe('probeMarkerOf', () => {
  const mints = [mint('ctl'), mint('probe'), mint('seed', 'victimCanary'), mint('late')]
  test('reads the one mutationCanary the probe carried, whatever its mint position', () => {
    const read = probeMarkerOf(mints, { usedHandles: ['seed', 'probe'] })
    assert.deepEqual(read, { kind: 'carried', marker: 'plain-probe' })
    assert.equal(carriedMarkerOf(read), 'plain-probe')
  })
  test('none and several name no marker', () => {
    for (const probe of [undefined, { usedHandles: [] }, { usedHandles: ['seed'] }])
      assert.deepEqual(probeMarkerOf(mints, probe), { kind: 'none' })
    const several = probeMarkerOf(mints, { usedHandles: ['ctl', 'probe'] })
    assert.deepEqual(several, { kind: 'several', handles: ['ctl', 'probe'] })
    assert.equal(carriedMarkerOf(several), null)
  })
})

describe('findMarkerLeaf', () => {
  test('locates the leaf by full path and reads the displaced value there', () => {
    for (const [wrap, path] of [
      [(v: string) => ({ title: v }), ['title']],
      [(v: string) => ({ data: { project: { title: v } } }), ['data', 'project', 'title']],
      [(v: string) => [{ title: 'x' }, { title: v }], [1, 'title']],
      [(v: string) => ({ rows: [{ title: 'x' }, { title: v }] }), ['rows', 1, 'title']],
    ] as const) {
      const leaf = findMarkerLeaf(wrap(MARK), wrap(OLD), MARK)
      assert.deepEqual(leaf, { path, fieldName: 'title' })
      assert.equal(readJsonLeafAt(wrap(OLD), leaf!.path), OLD)
    }
  })
  test('an array of strings is named by its enclosing property', () => {
    assert.deepEqual(findMarkerLeaf({ tags: ['a', MARK] }, { tags: ['a'] }, MARK), {
      path: ['tags', 1],
      fieldName: 'tags',
    })
  })
  test('an unchanged marker is no new leaf, and never hides a new one beside it', () => {
    const rows = [{ title: 'x' }, { title: MARK }]
    assert.equal(findMarkerLeaf(rows, rows, MARK), null)
    assert.equal(findMarkerLeaf({ data: rows }, { data: rows }, MARK), null)
    assert.deepEqual(findMarkerLeaf({ log: MARK, title: MARK }, { log: MARK, title: OLD }, MARK), {
      path: ['title'],
      fieldName: 'title',
    })
  })
  test('a marker used as a key is located at its holder, whose baseline is no scalar', () => {
    const leaf = findMarkerLeaf({ labels: { [MARK]: true } }, { labels: { a: true } }, MARK)
    assert.equal(leaf?.fieldName, 'labels')
    assert.deepEqual(readJsonLeafAt({ labels: { a: true } }, leaf!.path), { a: true })
  })
  test('a path the baseline does not have, or an inherited property, reads undefined', () => {
    const leaf = findMarkerLeaf({ data: { toString: MARK } }, {}, MARK)!
    assert.equal(readJsonLeafAt({}, leaf.path), undefined)
    assert.equal(readJsonLeafAt({ data: {} }, leaf.path), undefined)
  })
})
