/**
 * Self-describing file-boundary parity pins for `tests/kernel-parity-pin.test.ts` and `tests/path-parity.test.ts`
 * (auto-discovered, never a registry): a corpus case that sets `paths.fileBoundary: true` replays every inline
 * `fileBoundaryPins` variant through the kernel facade `evaluateFileBoundaryOracle`. A case carrying `fileBoundaryPins`
 * without that path keeps its own suite. JSON -> host objects: a `witness` exchange is branded and sealed
 * (`brandWitnessed`); an `attested: true` sentinel, archive canary or directory snapshot goes through the production
 * attester, and `attested: false` stays unattested (the oracle rejects it).
 * An FP case's signature is `file_boundary/<sorted FP reject codes joined by '+'>`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { evaluateFileBoundaryOracle } from '../../src/server/kernel/index.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  type FileBoundaryInput,
} from '../../src/server/kernel/oracles/file-boundary.ts'
import {
  brandWitnessed,
  foldPinVariants,
  type PinCaseVerdict,
  type ReplayedPinVariant,
  type SelfDescribingPinCase,
} from './parity-universal-impact-pin.ts'

export interface FileBoundaryPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: Readonly<Record<string, unknown>>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
interface FileBoundaryPinCase extends SelfDescribingPinCase {
  readonly fileBoundaryPins?: readonly FileBoundaryPin[]
}

export const hasFileBoundaryPins = (c: FileBoundaryPinCase): boolean =>
  c.paths.fileBoundary === true

function hydrate(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(hydrate)
  if (!v || typeof v !== 'object') return v
  const r = v as Record<string, unknown>
  if (typeof r.witness === 'string') return brandWitnessed(r)
  if ('attested' in r) {
    const { attested, ...spec } = r
    if (attested !== true) return spec
    return 'entries' in spec
      ? attestFileBoundaryDirSnapshot(spec as never)
      : attestFileBoundarySentinel(spec as never)
  }
  return Object.fromEntries(Object.entries(r).map(([k, x]) => [k, hydrate(x)]))
}

/** One recorded `fileBoundaryPins` input, hydrated and judged by the kernel facade. */
export const fileBoundaryPinSettlement = (input: Readonly<Record<string, unknown>>) =>
  evaluateFileBoundaryOracle(hydrate(input) as FileBoundaryInput)

/** The case verdict over its replayed pins (module doc); throws on any per-variant drift. */
export function fileBoundaryPinVerdict(c: FileBoundaryPinCase): PinCaseVerdict {
  const pins = c.fileBoundaryPins ?? []
  assert.ok(pins.length > 0, `${c.id}: paths.fileBoundary needs inline fileBoundaryPins`)
  const variants = pins.map(({ id, side, input, expected }): ReplayedPinVariant => {
    const v = fileBoundaryPinSettlement(input)
    return { id, side, expected, got: { confirmed: v.confirmed, rejectedBy: v.rejectedBy } }
  })
  return foldPinVariants(c, 'file-boundary', 'file_boundary/', variants)
}

/** The recorded read / write / archive pins of two existing corpus files, re-authored as one TP and one FP route case. */
export function fileBoundarySampleCases() {
  const fileBoundaryPins = [
    'r3-05-file-boundary-sentinel-fp',
    'c54-k4-archive-entry-traversal-fp',
  ].flatMap(id =>
    (
      JSON.parse(readFileSync(new URL(`../parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
        fileBoundaryPins: Omit<FileBoundaryPin, 'side'>[]
      }
    ).fileBoundaryPins.map((p): FileBoundaryPin => ({
      ...p,
      side: p.expected.confirmed ? 'tp' : 'fp',
    })),
  )
  return (['tp', 'fp'] as const).map(side => ({
    id: `file-boundary-route-sample-${side}`,
    side,
    paths: { fileBoundary: true },
    expected: { confirmed: side === 'tp' },
    fileBoundaryPins,
  }))
}
