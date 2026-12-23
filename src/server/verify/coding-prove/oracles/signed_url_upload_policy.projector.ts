/**
 * DJBLH W1-A1 `signed_url_upload_policy` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the
 * kernel's `SignedUrlUploadPolicyInput` is the host's handler witness, one host-witnessed mint exchange and the host
 * clock, so every field is sealed host custody. Settled by the untouched kernel and returned verbatim (no KIS codec
 * yet). Data only.
 */
import type { BoundKernel, SignedUrlUploadPolicyInput } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'signed_url_upload_policy',
  SignedUrlUploadPolicyInput,
  never,
  ReturnType<BoundKernel['evaluateSignedUrlUploadPolicy']>
>({
  family: 'signed_url_upload_policy',
  inputs: { handler: 'required', exchange: 'required', nowMs: 'required' },
  pointers: {},
  sdkAliases: {},
  settle: (input, kernel) => ({
    kind: 'direct',
    verdict: kernel.evaluateSignedUrlUploadPolicy(input),
  }),
})
