/**
 * Broker request custody: the exact bytes of a `user.fetch` multipart upload that carries binary parts, held for the
 * confirmation kernel. The recorded request body (`broker-wire-body.ts` `recordedRequestBody`) keeps only a content
 * digest of each binary part, so transcripts never carry raw upload bytes; the kernel reads these instead.
 *
 * A browser page's upload reaches the broker as one raw body (`bodyBase64`), never as parts: it gets no custody.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
import { type HeaderBag, headerCI } from '../../core/http/header-read.ts'
import { multipartPartBytes } from '../../protocol/multipart-envelope.ts'
import type { NamedSecret } from '../../redact.ts'
import { KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES } from '../../run-safety-budgets.ts'
import { maskBinarySecrets } from './broker-binary-mask.ts'
import type { SecondOrderTelemetryPort } from './canary-broker-types.ts'

/** `whole`: every byte sent, a secret span overwritten in place at equal length. `withheld`: no bytes are held. */
export type RequestBinaryCustody =
  | { readonly kind: 'whole'; readonly bodyBase64: string }
  | { readonly kind: 'withheld'; readonly reason: 'unframed' | 'archive_unreadable' | 'secret' }

const withheld = (
  reason: Extract<RequestBinaryCustody, { kind: 'withheld' }>['reason'],
): RequestBinaryCustody => Object.freeze({ kind: 'withheld', reason })

/** The custody of one sent body; `null` when the request was not a multipart upload with a binary part. */
export function projectRequestBinaryCustody(
  sent: {
    readonly hasParts: boolean
    readonly body: string | Buffer | null
    readonly headers: HeaderBag
  },
  secrets: readonly NamedSecret[],
  /** Host-minted canaries of the sending round: never masked. */
  canaries: readonly string[],
): RequestBinaryCustody | null {
  if (!sent.hasParts || !Buffer.isBuffer(sent.body)) return null
  const parts = multipartPartBytes(headerCI(sent.headers, 'content-type') ?? '', sent.body)
  if (parts === null) return withheld('unframed')
  const mask = (bytes: Buffer) => maskBinarySecrets(bytes, { secrets, canaries, clipped: false })
  for (const part of parts) {
    // An overwrite inside a compressed entry is impossible: a secret there withholds the whole body.
    const members = archiveMemberBytes(part.bytes, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
    if (members.kind === 'unscannable') return withheld('archive_unreadable')
    if (members.views.some(v => mask(Buffer.from(v))?.maskedSpanCount !== 0))
      return withheld('secret')
  }
  const masked = mask(sent.body)
  return masked === null
    ? withheld('secret')
    : Object.freeze({ kind: 'whole', bodyBase64: masked.bytes.toString('base64') })
}

/** One storage event per upload custody, so a withheld one is never silent. A failing sink never alters the exchange. */
export function emitRequestBinaryCustodyEvent(
  store: SecondOrderTelemetryPort | undefined,
  runKey: string,
  custody: RequestBinaryCustody | null,
): void {
  if (custody === null || !store) return
  try {
    store.event(
      runKey === 'default' ? null : runKey,
      'broker.request.binary_custody',
      'Binary multipart upload checked for secrets before its bytes were held as evidence.',
      {
        runId: runKey,
        outcome: custody.kind,
        ...(custody.kind === 'withheld' ? { reason: custody.reason } : {}),
      },
    )
  } catch (err) {
    // A closed event store never fails the already-settled exchange.
    void err
  }
}

/** The kernel's wire fields of one custody (`{}`: none was recorded, so the upload stays unread). */
export function requestCustodyWireFields(custody: RequestBinaryCustody | undefined): {
  readonly requestBodyBase64?: string
  readonly requestBodyTruncated?: boolean
} {
  if (custody === undefined) return {}
  switch (custody.kind) {
    case 'whole':
      return { requestBodyBase64: custody.bodyBase64, requestBodyTruncated: false }
    case 'withheld':
      return { requestBodyBase64: '', requestBodyTruncated: true }
    default:
      return assertNever(custody, 'RequestBinaryCustody')
  }
}
