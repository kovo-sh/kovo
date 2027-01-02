/**
 * Text in which the secrets of a run were hidden. Only this file makes it, so a function that asks for `HiddenText` cannot
 * be given a text nobody hid anything in. Two of them joined with `+` are plain text again: use the template.
 */
import { type NamedSecret, redact } from '../../redact.ts'

declare const hiddenTextTag: unique symbol

export type HiddenText = string & { readonly [hiddenTextTag]: true }

/** The list is required: who has no secret to name says so with `[]`. */
export const hideSecrets = (text: string, secrets: readonly NamedSecret[]): HiddenText =>
  redact(text, secrets) as HiddenText

/** Words that stand in our source pass as they are; a text with any value in it must have been hidden. */
export type FixedOrHidden<M extends string> = M extends string // each text of a choice on its own
  ? {} extends Record<M, 1>
    ? HiddenText
    : M
  : never

/** A sentence: fixed words around numbers, other fixed words and texts that were hidden already. */
export const hiddenText = <const V extends readonly (string | number)[]>(
  words: TemplateStringsArray,
  ...values: { readonly [K in keyof V]: V[K] extends string ? FixedOrHidden<V[K]> : V[K] }
): HiddenText => String.raw({ raw: words }, ...values) as HiddenText

/** Who writes run events: every message is fixed words or hidden text. A whole `Store` fits. */
export interface RunEventWriter {
  event<const M extends string>(
    runId: string | null,
    kind: string,
    message: FixedOrHidden<M>,
    detail?: Record<string, unknown>,
  ): unknown
}

/** The first `max` characters. */
export const clipHidden = (text: HiddenText, max: number): HiddenText =>
  text.slice(0, max) as HiddenText
