/**
 * The values a readback credits to the write probe: what the probe sent, and the host mints only it sent. Pure over the
 * sealed facts.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ScalarLeaf } from '../coding-prove/support/json-leaves.ts'
import { isServedOrPrg } from '../coding-prove/support/wire-reading.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { textOf } from './collection-delta.ts'
import { probeOnlyMintsOf, showsMint } from './probe-only-mints.ts'
import type { ReadWindow } from './readback-delta.ts'
import { anonymousServesOf, outcomeExchangeOf, responseLeavesOf } from './wire-facts.ts'

/**
 * A value whose appearance is credited to the probe. `host_mint`: only the probe sent it, so a text that holds it anywhere
 * (`<p>Signed: kovo-mut-…</p>`, the extracted text of an uploaded file) shows the write. `plain_scalar`: anyone may write
 * it, so a leaf must equal it.
 */
type CreditedWriteValue =
  | { readonly kind: 'host_mint'; readonly mint: string }
  | { readonly kind: 'plain_scalar'; readonly path: ScalarLeaf[0]; readonly text: string }

export const pathKey = (path: ScalarLeaf[0]): string => JSON.stringify(path)

/**
 * The text of `after` is searched for the probe's mints. The prober's own view may echo what it just submitted, so only
 * another reader's is. A JSON view must also be private, as far as the wire shows (no anonymous caller was served it), and
 * the probe accepted: a log of refused requests holds the mint too.
 */
function isSearchedForMints(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  after: KisFact,
): boolean {
  if (after.actorPersona === probe.actorPersona) return false
  const { kind } = responseLeavesOf(after)
  if (kind === 'markup') return true
  return (
    kind === 'json' &&
    isServedOrPrg(outcomeExchangeOf(probe)) &&
    anonymousServesOf(snapshot, after).length === 0
  )
}

/** What of the probe's `sent` scalars and its own mints the view `after` may credit to it. */
export function creditedValuesOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  sent: readonly ScalarLeaf[],
  window: ReadWindow,
): readonly CreditedWriteValue[] {
  const { before, after, between } = window
  const isAlone = between.length === 0
  const isSearched = isSearchedForMints(snapshot, probe, after)
  const mints =
    isAlone && !isSearched
      ? []
      : probeOnlyMintsOf(snapshot, probe, window).filter(m => !showsMint(before, m))
  // Beside another write, only a value holding such a mint is surely the probe's.
  const scalars = isAlone ? sent : sent.filter(([, v]) => mints.some(m => textOf(v).includes(m)))
  return [
    ...scalars.map(([path, v]) => ({ kind: 'plain_scalar', path, text: textOf(v) }) as const),
    ...(isSearched ? mints.map(mint => ({ kind: 'host_mint', mint }) as const) : []),
  ]
}

/** The leaves of `after` that changed to a value credited to the probe. */
export function writtenLeavesOf(
  before: readonly ScalarLeaf[],
  after: readonly ScalarLeaf[],
  credited: readonly CreditedWriteValue[],
): string[] {
  const was = new Map(before.map(([path, value]) => [pathKey(path), textOf(value)]))
  const seen = new Set(was.values())
  const wrote = ([path, value]: ScalarLeaf): boolean => {
    const text = textOf(value)
    if (text === '' || was.get(pathKey(path)) === text) return false
    return credited.some(sent => {
      switch (sent.kind) {
        case 'host_mint':
          return text.includes(sent.mint)
        case 'plain_scalar':
          return (
            sent.text === text &&
            // A number or flag under another name may have moved on its own; a new string the probe sent has not.
            (sent.path.at(-1) === path.at(-1) || (typeof value === 'string' && !seen.has(text)))
          )
        default:
          return assertNever(sent, 'CreditedWriteValue')
      }
    })
  }
  return after.filter(wrote).map(([path]) => path.join('.'))
}
