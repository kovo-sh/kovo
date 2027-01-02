/**
 * The ONE credential-field sealer of a recorded text body, shared by capsule sanitization and the post-loop reviewer's
 * view: every field a credential key names (`isKisCredentialKey`) is replaced in place by its equality-preserving seal,
 * in a JSON document, a multipart body or a urlencoded form. Equal values stay equal and distinct ones distinct, so a
 * per-principal secret never reads as one constant. Pure, idempotent, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { hasMediaType, type HeaderBag } from '../../core/http/header-read.ts'
import type { WireHeadersLike } from '../../kernel/wire-leaves.ts'
import { isKisCredentialKey, isShortCredentialKey } from './kis-credential-slot-seal.ts'
import { sealMultipartBody } from './kis-multipart-seal.ts'
import { redactFormText } from './kis-param-pair-seal.ts'
import {
  type CapsuleValueSeal,
  type SealedCredentialText,
  sealedCredentialText,
} from './kis-value-seal.ts'
import { fillFormFields } from '../../protocol/request-body-encoder.ts'
import { jsonStringMembers, sealJsonTextFields } from './kis-wire-fidelity.ts'

/** The numeric value of a credential field, sealed as its decimal text; a short key's number is a counter, never one. */
export const isCredentialNumber = (k: string, v: unknown): v is number =>
  typeof v === 'number' && isKisCredentialKey(k) && !isShortCredentialKey(k)

type FieldSeal = Pick<CapsuleValueSeal, 'sealSlot' | 'sealText' | 'texts'>

/** The recorded `Content-Type` alone, as a single-value header bag (a repeated one is its RFC 9110 combination). */
const contentTypeOf = (h: WireHeadersLike | null | undefined): NonNullable<HeaderBag> =>
  Object.fromEntries(
    Object.entries(h ?? {}).flatMap(([k, v]) =>
      k.trim().toLowerCase() === 'content-type' && v ? [[k, [v].flat().join(', ')]] : [],
    ),
  )

/** A urlencoded form body: declared one, or declared nothing and spelled in the urlencoded alphabet alone. */
function isFormBody(declared: NonNullable<HeaderBag>, text: string): boolean {
  if (Object.keys(declared).length > 0)
    return hasMediaType(declared, 'application/x-www-form-urlencoded')
  // @syntactic-regex: wire-grammar WHATWG URL application/x-www-form-urlencoded serializer alphabet
  return /^[\w*.+%&=~!'()[\]$,:;@/-]+$/.test(text)
}

function sealDeclaredFields(
  text: string,
  declared: NonNullable<HeaderBag>,
  seal: FieldSeal,
): SealedCredentialText {
  const { sealSlot, sealText, texts } = seal
  const field = (name: string, value: string | number): string | null =>
    typeof value === 'string'
      ? isKisCredentialKey(name)
        ? sealSlot(value)
        : null
      : isCredentialNumber(name, value)
        ? sealSlot(String(value))
        : null
  if (texts.isJson(text))
    return sealedCredentialText(sealJsonTextFields(text, { field, leaf: sealText }))
  // A part that is no credential field is a body of its own (a JSON or form document, or plain text).
  const multipart = sealMultipartBody(text, declared, part =>
    part.name !== null && isKisCredentialKey(part.name)
      ? sealSlot(part.rawBody)
      : sealDeclaredFields(
          part.rawBody,
          { 'content-type': part.partContentType ?? 'text/plain' },
          seal,
        ),
  )
  switch (multipart.kind) {
    case 'sealed':
      return sealedCredentialText(multipart.text)
    case 'unreadable':
      return sealedCredentialText(sealSlot(text))
    case 'not_multipart':
      return sealText(isFormBody(declared, text) ? fillFormFields(text, field) : text)
    default:
      return assertNever(multipart, 'MultipartSeal')
  }
}

/** One recorded text body with its named credential fields sealed in place, before any free-text scrub. */
export const sealCredentialFields = (
  text: string,
  headers: WireHeadersLike | null | undefined,
  seal: FieldSeal,
): SealedCredentialText => sealDeclaredFields(text, contentTypeOf(headers), seal)

/** One recorded text body, secret-free (a urlencoded form keeps every pair's name, so it decodes on replay as live). */
export function sanitizeBodyText(
  text: string,
  headers: WireHeadersLike | null | undefined,
  seal: CapsuleValueSeal,
): string {
  const declared = contentTypeOf(headers)
  const isJson = seal.texts.isJson(text)
  if (!isJson && isFormBody(declared, text)) return redactFormText(text, seal)
  return seal.rewrite({ kind: 'body', declared: JSON.stringify(declared) }, text, own => {
    const sealed = sealDeclaredFields(text, declared, own)
    // Every token the scrub would cut out behind a label is sealed by now (`labelledTokensOf`), so it stays comparable.
    // A sealed member holds no credential byte: kept whole, `redact()` cannot cut its name and break the document.
    return own.redact(sealed, isJson ? jsonStringMembers(sealed, isKisCredentialKey) : [])
  })
}
