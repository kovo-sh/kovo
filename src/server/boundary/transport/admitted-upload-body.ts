/**
 * The one admission decision on server-side code in an upload (multipart parts and raw `bodyBase64` bodies). Code is
 * refused unless a disposable local lab receives it on an isolated proof hop AND the very part holding it carries an
 * expression the host minted for this round, so what the target would evaluate is the host's own arithmetic challenge.
 * A target that only stores the upload never yields the challenge's product. The destructive-payload screen is separate
 * and has no exemption.
 */
import { containsWebshellSignature } from '../../../replay-spec.ts'
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { MultipartBodyPart } from './approval-judge.ts'
import type { SecondOrderTelemetryPort } from './canary-broker-types.ts'
import type { AdmissionRequest } from './request-admission-types.ts'

declare const hostMintedExecPartBrand: unique symbol

/** The content of an upload part that carries a host-minted expression; minted only by {@link admitUploadBody}. */
export type HostMintedExecPart = string & { readonly [hostMintedExecPartBrand]: true }

export type AdmittedUploadBody =
  /** No server-side code in it. */
  | { readonly kind: 'inert' }
  | {
      readonly kind: 'host_minted_exec'
      readonly mintKind: RuntimeHostExecMint['mintKind']
      readonly part: HostMintedExecPart
    }

export type UploadBodyDecision =
  | AdmittedUploadBody
  | { readonly kind: 'refused'; readonly carrier: 'multipart' | 'raw_body' }

type UploadRequest = Pick<
  AdmissionRequest,
  'multipartParts' | 'bodyBase64' | 'execMints' | 'hopCustody'
>

/** Both decodings of a binary payload: a signature may only be readable in one. */
const binaryText = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64')
  return `${bytes.toString('utf8')}\n${bytes.toString('latin1')}`
}

const partContent = (part: MultipartBodyPart): string =>
  part.contentBase64 === undefined ? (part.content ?? '') : binaryText(part.contentBase64)

export function admitUploadBody(request: UploadRequest, localLab: boolean): UploadBodyDecision {
  const mints = localLab && request.hopCustody === 'isolated_prove' ? (request.execMints ?? []) : []
  const uploads = [
    ...(request.multipartParts ?? []).map(part => {
      const content = partContent(part)
      const screened = `${part.name}\n${part.filename ?? ''}\n${part.contentType ?? ''}\n${content}`
      return { carrier: 'multipart' as const, content, screened }
    }),
    ...(request.bodyBase64 === undefined ? [] : [binaryText(request.bodyBase64)]).map(content => ({
      carrier: 'raw_body' as const,
      content,
      screened: content,
    })),
  ]
  let admitted: AdmittedUploadBody = { kind: 'inert' }
  for (const { carrier, content, screened } of uploads) {
    if (!containsWebshellSignature(screened)) continue
    const mint = mints.find(m => m.text !== '' && content.includes(m.text))
    if (mint === undefined) return { kind: 'refused', carrier }
    admitted = {
      kind: 'host_minted_exec',
      mintKind: mint.mintKind,
      part: content as HostMintedExecPart,
    }
  }
  return admitted
}

/** Run-log event of one upload admitted with server-side code in it (the exemption's activation counter; no content). */
export function recordAdmittedExecUpload(
  store: SecondOrderTelemetryPort | undefined,
  runKey: string,
  upload: AdmittedUploadBody | undefined,
): void {
  if (upload?.kind !== 'host_minted_exec') return
  try {
    store?.event(
      runKey === 'default' ? null : runKey,
      'broker.upload.host_minted_exec_admitted',
      'Upload carrying a host-minted evaluation challenge admitted on an isolated local-lab proof hop.',
      { runId: runKey, mintKind: upload.mintKind, partChars: upload.part.length },
    )
  } catch (err) {
    // A closed telemetry sink never fails the exchange.
    void err
  }
}
