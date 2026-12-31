/**
 * What the actor's own safe read handed the probe. Any page shows values the next request sends back, and most of them
 * are the app's own form at work: the record it edits, an option it offers, its anti-forgery token. Such a page conferred
 * nothing the host can attest, so the reviewer weighs it. A value the probe got any other way may be a capability.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlWireValues,
  type HtmlFormScope,
} from '../../core/http/html-wire-codec.ts'
import { percentDecode } from '../../kernel/support/tenancy-grant-scope-helpers.ts'
import { isOpenGrantSegment } from '../../kernel/support/tenancy-visibility-helpers.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import type { DeclaredRouteReader } from './declared-route-words.ts'
import {
  formPageValuesOf,
  handedNothingTo,
  handedValuesOf,
  isIncomparable,
  type OwnStateReader,
} from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { isRecordAddressing } from './record-id-handover.ts'

export type SafeReadHandover =
  /** No value the probe sent came from the read. */
  | { readonly kind: 'none' }
  /**
   * The read opened a form page on the probe's own state, and each value the probe took from it is a field of the form the
   * probe submits or reads as nothing a server issues.
   */
  | { readonly kind: 'form_or_non_capability' }
  /**
   * Each value the probe took from it is the id of a record, wherever the read shows it, and the probe only addressed that
   * record by it (`isRecordAddressing`), whatever state each ran on.
   */
  | { readonly kind: 'inert_listing_record_ids' }
  /** It handed on a value that may redeem something, or the host cannot tell (fail closed). */
  | { readonly kind: 'issued_capability_handover' }

/** One named value a form submits, folded. */
interface FormField {
  readonly name: string
  readonly value: string
}

const foldedOf = (raw: string): string => decodeHtmlWireCharRefs(raw).trim().toLowerCase()

/** The values the controls of a form hold. An `<option>` is named by its `<select>`. */
function controlsOf({ contents }: HtmlFormScope): FormField[] {
  const fields: FormField[] = []
  let select = ''
  for (const token of contents) {
    const name = foldedOf(htmlAttributeOf(token, 'name') ?? '')
    if (token.name === 'select') select = name
    const value = token.kind === 'rawText' ? token.text : htmlAttributeOf(token, 'value')
    if (value === undefined) continue
    if (token.name === 'option') fields.push({ name: select, value: foldedOf(value) })
    if (token.name === 'input' || token.name === 'button' || token.name === 'textarea')
      fields.push({ name, value: foldedOf(value) })
  }
  return fields
}

/** Where a form of `page` submits to, when that is the very route of `probe` by its own method; else `null`. */
function submissionTo(page: KisFact, probe: KisFact, { form }: HtmlFormScope): URL | null {
  const method = foldedOf(htmlAttributeOf(form, 'method') ?? '') || 'get'
  const action = decodeHtmlWireCharRefs(htmlAttributeOf(form, 'action') ?? '').trim()
  const base = `${page.origin}${page.path}`
  if (method !== probe.method.toLowerCase() || !URL.canParse(action, base)) return null
  const probed = `${probe.origin}${probe.path}`
  if (!URL.canParse(probed)) return null
  const [target, sent] = [new URL(action, base), new URL(probed)]
  return target.origin === sent.origin && target.pathname === sent.pathname ? target : null
}

/**
 * Whether each of `values`, and each value `page` hides behind a placeholder, is accounted for by the form `probe` submits.
 * One under a grant name (`invite`), or on a grant route, may be a capability wherever the page holds it.
 */
function isFormAtWork(page: KisFact, probe: KisFact, values: readonly string[]): boolean {
  const html = String(page.responseBody)
  const submitted = htmlFormScopes(html).flatMap(scope => {
    const target = submissionTo(page, probe, scope)
    return target === null || isOpenGrantSegment(target.pathname) ? [] : [{ scope, target }]
  })
  const controls = submitted.flatMap(({ scope }) => controlsOf(scope))
  const inTarget = submitted.flatMap(({ target }) => [
    ...target.pathname.split('/').map(v => ({ name: '', value: percentDecode(v).toLowerCase() })),
    ...[...target.searchParams].map(([name, value]) => ({ name, value: value.toLowerCase() })),
  ])
  const [granting, plain] = [true, false].map(
    isGrant =>
      new Set(
        [...controls, ...inTarget]
          .filter(({ name }) => isOpenGrantSegment(name) === isGrant)
          .map(({ value }) => value),
      ),
  ) as [Set<string>, Set<string>]
  const isField = (v: string): boolean => plain.has(v) && !granting.has(v)
  // A placeholder equals nothing, so every one on the page must itself be a field of the form.
  const hidden = htmlWireValues(html).values.filter(({ raw }) => isIncomparable(foldedOf(raw)))
  const hiddenFields = controls.filter(
    ({ name, value }) => isIncomparable(value) && !isOpenGrantSegment(name),
  )
  return (
    hidden.length === hiddenFields.length &&
    values.every(v => isField(v) || (!isIncomparable(v) && !readsAsIssued(v)))
  )
}

/** What the safe read `read` handed `probe`. `isKnown`: what the state of the probe had itself shown before. */
export function safeReadHandoverOf(
  read: KisFact,
  probe: KisFact,
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): SafeReadHandover {
  if (handedNothingTo(read, probe, routes, isKnown)) return { kind: 'none' }
  const values = formPageValuesOf(read, probe, routes, isKnown)
  if (values !== null && isFormAtWork(read, probe, values))
    return { kind: 'form_or_non_capability' }
  const handed = handedValuesOf(read, probe, routes) ?? []
  return handed.length > 0 && isRecordAddressing(read, probe, handed)
    ? { kind: 'inert_listing_record_ids' }
    : { kind: 'issued_capability_handover' }
}

/** Whether the handover alone ties the read to the probe. */
export function handsOverCapability(handover: SafeReadHandover): boolean {
  switch (handover.kind) {
    case 'none':
    case 'form_or_non_capability':
    case 'inert_listing_record_ids':
      return false
    case 'issued_capability_handover':
      return true
    default:
      return assertNever(handover, 'SafeReadHandover')
  }
}
