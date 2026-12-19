/**
 * C108-W0 wire-JSON collision readings (pure k2 leaf): case-colliding object keys, the lossless case-folded readings
 * veto polarity walks, and the one lossy-wire-JSON predicate (duplicate / case-colliding keys, a cut, or unsafe
 * numerals). Moved verbatim out of `support/capability-lattice.ts` and `oracles/intra-tenant-rbac-premises.ts` so the
 * legacy RBAC oracles and their replacements share one reading. Imports only the core wire-JSON codec, so it adds no
 * member to the kernel file SCC.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'

const isJsonWs = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d

/** Rewrite every JSON object member key in `raw` to lowercase while preserving wire order (zero regex, O(N)). */
function lowercaseWireJsonKeys(raw: string): string | null {
  let out = '',
    last = 0
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) !== 0x22) continue
    const start = i
    i++
    while (i < raw.length) {
      const c = raw.charCodeAt(i)
      if (c === 0x5c) i += 2
      else if (c === 0x22) break
      else i++
    }
    if (i >= raw.length) return null
    const end = i + 1
    let j = end
    while (j < raw.length && isJsonWs(raw.charCodeAt(j))) j++
    if (j < raw.length && raw.charCodeAt(j) === 0x3a) {
      const tok = raw.slice(start, end)
      const parsed = parseWireJsonText(tok)
      if (parsed.kind !== 'unique' || typeof parsed.value !== 'string') return null
      const low = parsed.value.toLowerCase()
      if (low !== parsed.value || tok.includes('\\')) {
        out += raw.slice(last, start) + JSON.stringify(low)
        last = end
      }
    }
  }
  return last === 0 ? raw : out + raw.slice(last)
}

/** True when wire JSON text carries any case-colliding object keys at any depth (malformed fails closed). */
export function wireJsonHasCaseCollision(raw: string): boolean {
  const low = lowercaseWireJsonKeys(raw)
  return low === null || parseWireJsonText(low).kind !== 'unique'
}

/** Lossless wire-JSON readings for veto polarity: exact + wire-order case-folded (first- and last-wins). */
export function wireJsonCaseFoldedRoots(raw: string): readonly unknown[] {
  const wj = parseWireJsonText(raw)
  if (wj.kind === 'invalid_or_truncated') return []
  const roots: unknown[] = wj.kind === 'unique' ? [wj.value] : [wj.firstWins, wj.lastWins]
  const low = lowercaseWireJsonKeys(raw)
  if (low !== null) {
    const lwj = parseWireJsonText(low)
    if (lwj.kind === 'unique') roots.push(lwj.value)
    else if (lwj.kind === 'duplicate_key') roots.push(lwj.firstWins, lwj.lastWins)
  }
  return roots
}

/** True when a wire JSON text loses or folds wire information (duplicate/case-colliding keys, cut, or unsafe numerals). */
export const isLossyWireJson = (text: string, rejectNumerals = true): boolean => {
  const wj = parseWireJsonText(text)
  return (
    wj.kind === 'duplicate_key' ||
    (wj.kind === 'invalid_or_truncated' &&
      (wj.reason === 'budget_exceeded' || wj.reason === 'truncated')) ||
    (wj.kind === 'unique' &&
      ((rejectNumerals && wj.exactNumerals.size > 0) || wireJsonHasCaseCollision(text)))
  )
}
