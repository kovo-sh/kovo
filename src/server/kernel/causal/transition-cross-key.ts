/**
 * PGT-D probe body intent (`layer: kernel`; pure, sync, zero-I/O, zero-regex, zero-wordlist; split from
 * `./transition-value.ts`): the leaf a probe body writes at its intent path (`intendedLeaf`), a JSON probe body that
 * never names the observed field binding it only through the ONE request leaf carrying the after value
 * (`crossKeyIntent`), and a probe string binding a typed readback leaf only by spelling it exactly (`spellsLeaf`).
 */
import { sameLeaf } from './delta-witness.ts'
import {
  formControlAt,
  readCodecPath,
  sameCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
} from './entity-binding.ts'
import { readFormBodyField, type ProbeBodyCodec } from './form-request-body.ts'
import { jsonDocument, underEntityParent, uniqueProbeValueLeaf } from './small-domain-diff.ts'

/** A probe body read at its declared request path (`SmallDomainProbeIntent`'s `body_text`). */
interface BodyTextIntent {
  readonly codec: ProbeBodyCodec
  readonly text: string
  readonly path: CodecPath
}

type CrossKeyReject =
  | 'probe_path_unbound'
  | 'probe_value_monotonic'
  | 'probe_value_unread'
  | 'probe_value_absent'
  | 'probe_value_ambiguous'

type CrossKeyIntentResult =
  | { readonly ok: true; readonly target: 'field' }
  | { readonly ok: false; readonly reject: CrossKeyReject }

const no = (reject: CrossKeyReject): CrossKeyIntentResult => ({ ok: false, reject })

type IntendedLeaf =
  | { readonly ok: true; readonly leaf: CodecLeaf }
  | {
      readonly ok: false
      readonly reject: 'probe_value_unread' | 'probe_key_repeated' | 'probe_value_mismatch'
    }

/**
 * The value the probe's body writes at the intent path. JSON reads the decoded tree at the path; a form body writes
 * one flat name, so it binds only an `html_form` readback's control path (`[form key, name]`) or a JSON readback's
 * top-level key (`[name]`), read as a string (never coerced: `archived=true` is not JSON `true`) when the
 * body carries that exact name exactly once (a repeated or case-variant key fails closed). A checkbox control reads
 * `true` only for its exact `on` value (an unchecking body names nothing and never binds).
 */
export function intendedLeaf(intent: BodyTextIntent, doc: CodecDocument): IntendedLeaf {
  const { codec, text, path } = intent
  if (codec.kind === 'json') {
    const read = readCodecPath(jsonDocument(text), path)
    return read.ok ? read : { ok: false, reject: 'probe_value_unread' }
  }
  const name = path.at(-1)
  const flat =
    doc.kind === 'html_form' ? path.length === 2 && path[0]?.kind === 'key' : path.length === 1
  if ((doc.kind !== 'html_form' && doc.kind !== 'json') || !flat || name?.kind !== 'key')
    return { ok: false, reject: 'probe_value_unread' }
  const read = readFormBodyField(codec, text, name.key)
  if (!read.ok)
    return {
      ok: false,
      reject: read.reason === 'field_repeated' ? 'probe_key_repeated' : 'probe_value_unread',
    }
  const reading = doc.kind === 'html_form' ? formControlAt(doc, path)?.control.reading : undefined
  if (reading?.kind === 'value' && reading.domain.kind === 'checkbox_boolean')
    return read.value === reading.domain.on
      ? { ok: true, leaf: { kind: 'boolean', value: true } }
      : { ok: false, reject: 'probe_value_mismatch' }
  return { ok: true, leaf: { kind: 'string', value: read.value } }
}

/** A probe string spelling a typed readback leaf exactly (`"true"` for `true`, `"3"` for `3`; `null` has none). */
export const spellsLeaf = (text: CodecLeaf, typed: CodecLeaf): boolean =>
  text.kind === 'string' &&
  typed.kind !== 'null' &&
  typed.kind !== 'string' &&
  text.value === String(typed.value)

/**
 * R3-05 (`state-race-coincident-counter`): the owner's after document reads a leaf at the probe's own intent path (under
 * the stripped entity `parent`, K8) that is neither the leaf the probe sent nor spelled by it: the key the body names
 * never took the sent value, so the observed field's move is no evidence of the probe's write.
 */
function intentContradicted(
  request: CodecDocument,
  intentPath: CodecPath,
  ownerAfter: CodecDocument,
  parent: CodecPath | null,
): boolean {
  const sent = readCodecPath(request, intentPath)
  const held = readCodecPath(ownerAfter, parent === null ? intentPath : [...parent, ...intentPath])
  return sent.ok && held.ok && !sameLeaf(sent.leaf, held.leaf) && !spellsLeaf(sent.leaf, held.leaf)
}

/**
 * A probe body key other than the observed field: a JSON body that never holds the field's own path, carrying the
 * after value (a string or number: a boolean / null names no field) at exactly ONE leaf, that leaf at the intent path
 * (`uniqueProbeValueLeaf`). No copy: `probe_value_absent`; two or more readings: `probe_value_ambiguous`. CC-R3
 * non-monotonic narrowing: a number step a counted request explains (a unit tick, `|after - before| = 1`, or the request
 * value applied as a delta, `before = 0` or `before = 2 * after`) binds only when an owner read other than the
 * baseline / readback pair brackets the controls (`bracketed`: the pre-probe re-read or a later read, where a counter
 * ticking on every request shows) AND the owner's after document never contradicts the key the body names
 * (`intentContradicted`), else `probe_value_monotonic`.
 */
export function crossKeyIntent(
  intent: BodyTextIntent,
  fieldPath: CodecPath,
  [before, after]: readonly [CodecLeaf, CodecLeaf],
  [bracketed, parent]: readonly [boolean, CodecPath | null],
  ownerAfter: CodecDocument,
): CrossKeyIntentResult {
  if (intent.codec.kind !== 'json' || (after.kind !== 'string' && after.kind !== 'number'))
    return no('probe_path_unbound')
  const doc = jsonDocument(intent.text)
  const step =
    after.kind === 'number' && before.kind === 'number' ? Math.abs(after.value - before.value) : 0
  const counted = step === 1 || (step > 0 && step === Math.abs(Number(after.value)))
  const contradicted = intentContradicted(doc, intent.path, ownerAfter, parent)
  if ((!bracketed || contradicted) && counted) return no('probe_value_monotonic')
  if (doc.kind !== 'json') return no('probe_value_unread')
  // The body names the observed field itself (with another value): the intent is that field, never a sibling copy.
  // K8: a body re-rooted under the stripped entity parent names it at its relative path too.
  if (readCodecPath(underEntityParent(doc, parent), fieldPath).ok) return no('probe_path_unbound')
  const leaf = uniqueProbeValueLeaf(intent.text, after)
  switch (leaf.kind) {
    case 'unique':
      return sameCodecPath(leaf.path, intent.path)
        ? { ok: true, target: 'field' }
        : no('probe_path_unbound')
    case 'absent':
      return no('probe_value_absent')
    case 'ambiguous':
      return no('probe_value_ambiguous')
    case 'unread':
      return no('probe_value_unread')
    default: {
      const unreachable: never = leaf
      throw new TypeError(`unknown probe value leaf ${JSON.stringify(unreachable)}`)
    }
  }
}
