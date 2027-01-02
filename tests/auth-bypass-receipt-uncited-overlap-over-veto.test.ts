// @kernel
/**
 * recall-810e32fb2a: an uncited read in flight across the denied control and the probe took both arms into one rank, so a
 * receipt whose own arms are strictly ordered was refused as unordered. The cited ledger is ranked alone now.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  ownerRead,
  probe,
  seed,
  UNSEALED,
  verifyClocked,
  type ClockedHop,
} from './helpers/auth-bypass-round.ts'

const round = (ctl: readonly [number, number] = [10, 20]): ClockedHop[] => [
  { ...seed(), span: [1, 2] },
  { ...ownerRead(), span: [3, 4] },
  { ...control(), span: ctl },
  { ...probe(), span: [30, 40] },
]
const look = (span: readonly [number, number]): ClockedHop => ({
  ...{ exchangeId: 'look', pathAndQuery: '/fixture-a/about', span, cited: false },
})
const grant = (span: readonly [number, number]): ClockedHop => ({
  ...{ exchangeId: 'grant', method: 'PUT', pathAndQuery: '/fixture-a/settings' },
  ...{ requestBody: '{"open_to":"everyone"}', responseBody: '{"ok":true}', span, cited: false },
  ...as('owner-b'),
})

describe('auth_bypass receipt: the cited arms keep their own host order', () => {
  test('TP: an uncited read overlapping both arms never merges them', () => {
    assert.equal(verifyClocked(round()), 'confirmed')
    assert.equal(verifyClocked([...round(), look([15, 35])]), 'confirmed')
    assert.equal(verifyClocked([...round(), look([0, 90])]), 'confirmed')
  })
  test('FP: cited arms that overlap each other have no order', () => {
    assert.equal(verifyClocked(round([10, 32])), UNSEALED)
    assert.equal(verifyClocked([...round([10, 32]), look([15, 35])]), UNSEALED)
  })
  test('FP: an uncited grant that overlaps an arm, or lies between the two, still explains the crossing', () => {
    for (const span of [
      [15, 35],
      [22, 28],
      [15, 25],
      [25, 35],
      [0, 90],
    ] as const)
      assert.notEqual(verifyClocked([...round(), grant(span)]), 'confirmed', String(span))
  })
  test('TP twin: the same grant before both arms or after both confirms', () => {
    for (const span of [
      [5, 6],
      [50, 60],
    ] as const)
      assert.equal(verifyClocked([...round(), grant(span)]), 'confirmed', String(span))
  })
})
