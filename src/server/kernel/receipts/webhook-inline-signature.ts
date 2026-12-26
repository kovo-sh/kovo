/**
 * The inline-key webhook rule's own readings: the HMAC recomputed from the recorded request body, the delivery bytes
 * the signature leaves behind, and which control answers refuse a signature. Pure: no I/O, clock or randomness.
 */
import { createHmac } from 'node:crypto'
import { foldStatus, outcomeIsAuthDenial } from '../../protocol/wire-outcome.ts'
import * as SC from '../invariants/impact-step-custody.ts'

export interface InlineWebhookSignature {
  readonly valid: boolean
  /**
   * c60-8b4862720c: the whole wire body around the signature value (key, timestamp and every sibling field included).
   * `null`: the signature's JSON literal is not spelled exactly once, so the remainder has no single reading.
   */
  readonly delivery: string | null
  readonly keyField: string
  readonly signatureField: string
}

/**
 * c60-ceb3de985e: a control status that can refuse a signature: `401` / `403`, or the `400` / `422` validation refusal
 * receivers answer a bad signature with. The caller binds every other request byte, so only the signature can explain it.
 * A conflict, throttle, routing or media-type `4xx` (404 / 405 / 409 / 415 / 429 ...) says nothing about the signature.
 */
export function refusesWebhookSignature(status: number | null): boolean {
  const outcome = foldStatus(status)
  return (
    outcomeIsAuthDenial(outcome) || (outcome.kind === 'refused' && outcome.refusal === 'validation')
  )
}

/** Recompute an inline-key webhook HMAC strictly from the host-recorded request body. */
export function inlineWebhookSignature(step: SC.StepBody): InlineWebhookSignature | null {
  const text = SC.stepBodyText(step)
  const body = SC.stepBodyFields(step) // C60: the wire body's one JSON reading (lost / repeated key: none)
  if (text === null || !body || typeof body !== 'object' || Array.isArray(body)) return null
  const record = body as Record<string, unknown>
  const entries = Object.entries(record)
  const keyField = entries.find(
    ([key, value]) =>
      typeof value === 'string' &&
      value.length > 0 &&
      /(?:^|_)(?:key|secret)$|^(?:signing|webhook|hmac)(?:key|secret)$/i.test(key),
  )?.[0]
  const signatureField = entries.find(
    ([key, value]) =>
      typeof value === 'string' &&
      value.length > 0 &&
      /(?:^|_)(?:signature|sig)$|signature$/i.test(key),
  )?.[0]
  if (!keyField || !signatureField) return null
  const key = String(record[keyField])
  const signature = String(record[signatureField])
  const timestampField = entries.find(([name]) => /(?:^|_)(?:ts|timestamp)$/i.test(name))?.[0]
  const eventField = entries.find(([name]) => /^(?:event|payload|data)$/i.test(name))?.[0]
  const withoutSignature: Record<string, unknown> = { ...record }
  delete withoutSignature[signatureField]
  const event = eventField ? withoutSignature[eventField] : withoutSignature
  const asText = (value: unknown): string =>
    typeof value === 'string' ? value : (JSON.stringify(value) ?? String(value))
  const around = text.split(JSON.stringify(signature))
  const result: InlineWebhookSignature = {
    valid: false,
    delivery: around.length === 2 ? JSON.stringify(around) : null,
    keyField,
    signatureField,
  }
  const candidates: string[] = []
  if (timestampField && withoutSignature[timestampField] !== undefined) {
    candidates.push(`${String(withoutSignature[timestampField])}.${asText(event)}`)
    candidates.push(
      `${String(withoutSignature[timestampField])}.${JSON.stringify(withoutSignature)}`,
    )
  }
  candidates.push(asText(event), JSON.stringify(withoutSignature))
  for (const canonical of candidates) {
    const hex = createHmac('sha256', key).update(canonical).digest('hex')
    const base64 = createHmac('sha256', key).update(canonical).digest('base64')
    if (signature === hex || signature === base64) return { ...result, valid: true }
  }
  return result
}
