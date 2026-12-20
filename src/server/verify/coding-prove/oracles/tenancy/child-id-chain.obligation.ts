/**
 * Tenancy child-ID chaining note (`layer: verify`, pure; a DX note, never a verdict input). A standing
 * `collection_audience_unscoped` rejection means the probe's LISTING served the owner's item, but the kernel could not
 * scope the listing's audience. The strongest next move is the single-item read of that exact item, so this note names
 * the leaked element and its exact identifier leaves instead of letting the worker guess unrelated ids.
 *
 * Structure only (no key names, no wordlists): the leaked element is the array element of the probe's host-sealed JSON
 * listing whose leaves carry the owner's `victimCanary` plaintext (exactly one element, else no note); its identifier
 * leaves (non-empty strings, safe integers) are those whose typed value the owner's create response (`victimSetup`)
 * also holds, i.e. server-issued handles the owner can read back. The worker (the LLM owns ID resolution) picks the
 * one its single-item route takes. Leaves carrying any round mint plaintext never reach the note (mint custody).
 */
import type { CodecPath } from '../../../../kernel/causal/entity-binding.ts'
import {
  type PositionedLeaf,
  positionedLeaves,
  toCodecDocument,
} from '../../prove-causal-codec-paths.ts'
import { sealedOf } from '../../prove-causal-authz-settlement.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'

/** The rejected claim's custody facts the note reads. */
export interface ChildIdChainClaim {
  readonly probe: RecordedProveExchange
  readonly victimSetup: RecordedProveExchange | undefined
  /** The owner's bound `victimCanary` plaintext (`undefined`: no seed mint bound, no note). */
  readonly victimPlaintext: string | undefined
  /** Every round mint plaintext: a leaf carrying one never reaches the note. */
  readonly mintPlaintexts: readonly string[]
}

/** RFC 6901 JSON Pointer of a codec path. */
const pointerOf = (path: CodecPath): string =>
  path
    .map(
      s => `/${s.kind === 'index' ? s.index : s.key.replaceAll('~', '~0').replaceAll('/', '~1')}`,
    )
    .join('')

/** The path up to and including its last array index (the collection element), or `null` outside any array. */
function elementPathOf(path: CodecPath): CodecPath | null {
  const at = path.findLastIndex(s => s.kind === 'index')
  return at < 0 ? null : path.slice(0, at + 1)
}

const isUnder = (path: CodecPath, prefix: CodecPath): boolean =>
  prefix.length <= path.length && pointerOf(path.slice(0, prefix.length)) === pointerOf(prefix)

const identifierText = ({ leaf }: PositionedLeaf): string | null =>
  leaf.kind === 'string' && leaf.value.length > 0
    ? JSON.stringify(leaf.value)
    : leaf.kind === 'number' && Number.isSafeInteger(leaf.value)
      ? String(leaf.value)
      : null

/** The child-ID next-move note of a standing `collection_audience_unscoped` rejection (`''`: no unique leaked element). */
export function listingChildIdNote(claim: ChildIdChainClaim): string {
  const canary = claim.victimPlaintext
  if (canary === undefined || canary.length === 0) return ''
  const walk = positionedLeaves(toCodecDocument(sealedOf(claim.probe)))
  if (!walk.ok) return ''
  const carriers = walk.leaves.filter(
    l => l.leaf.kind === 'string' && l.leaf.value.includes(canary),
  )
  const elements = new Map<string, CodecPath>()
  for (const c of carriers) {
    const el = elementPathOf(c.path)
    if (el === null) return ''
    elements.set(pointerOf(el), el)
  }
  const [element, ...more] = [...elements.values()]
  if (element === undefined || more.length > 0) return ''
  const minted = [canary, ...claim.mintPlaintexts].filter(m => m.length > 0)
  const created = claim.victimSetup
    ? positionedLeaves(toCodecDocument(sealedOf(claim.victimSetup)))
    : null
  const createdTexts = new Set(
    created?.ok ? created.leaves.flatMap(l => identifierText(l) ?? []) : [],
  )
  const ids = walk.leaves.flatMap(l => {
    const text = identifierText(l)
    if (text === null || !isUnder(l.path, element) || !createdTexts.has(text)) return []
    const value = l.leaf.kind === 'string' ? l.leaf.value : null
    if (value !== null && minted.some(m => value.includes(m))) return []
    return [`\`${pointerOf(l.path)}\` = ${text}`]
  })
  const at = `\`${pointerOf(element)}\``
  const found =
    ids.length > 0
      ? `its identifier leaves the owner's create response also holds: ${ids.join(', ')}`
      : "no identifier leaf of it matches the owner's create response (bind the create as victimSetup)"
  return (
    ` Next move (collection_audience_unscoped): the listing served ${claim.probe.actorPersona} the owner's item at ` +
    `${at}; ${found}. Chain that exact id into the single-item read route (find it in source) as a cross_tenant_read ` +
    'probe with the owner create bound as victimSetup; never guess an unrelated id.'
  )
}
