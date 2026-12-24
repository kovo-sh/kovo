/**
 * DJBLH W1-A1 `anti_abuse_parity` projector (auto-discovered by `scripts/gen-oracle-module-index.mts`): the kernel's
 * `AntiAbuseParityInput` is the host-recorded invalid burst, its valid-credential twins and their session readbacks,
 * plus the host's observed auth custody, so every field is sealed host custody. Settled by the untouched kernel (the
 * free `evaluateAntiAbuseParity`, as the incumbent variant does) and returned verbatim (no KIS codec yet). Data only.
 */
import { evaluateAntiAbuseParity, type AntiAbuseParityInput } from '../../../kernel/index.ts'
import { defineGraphProjector } from '../projector/exchange-id-projector.ts'

export const projector = defineGraphProjector<
  'anti_abuse_parity',
  AntiAbuseParityInput,
  never,
  ReturnType<typeof evaluateAntiAbuseParity>
>({
  family: 'anti_abuse_parity',
  inputs: {
    invalidBurst: 'required',
    validControl: 'optional',
    authCustody: 'optional',
    tokenReadback: 'optional',
    preControl: 'optional',
    preControlReadback: 'optional',
    wireParity: 'optional',
  },
  pointers: {},
  sdkAliases: {},
  settle: input => ({ kind: 'direct', verdict: evaluateAntiAbuseParity(input) }),
})
