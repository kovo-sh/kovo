/**
 * R3-05 731dba77eccc: several recorded RBAC clean twins rotate an API key by REPLACING `key_1` with `key_2`. A host-bound
 * readbackField now binds only on a list entry that keeps its stable record id, so the recorded rotation fails closed
 * (`missing_readback_field`). Suites that need a confirming twin for an unrelated gate relabel `key_1` in place instead:
 * the same chain, with the after-read's rotated id restored to the record's stable id.
 */
import type { IntraTenantRbacInput } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'

const ROTATED = '"key_2"'
const STABLE = '"key_1"'

/** `input` with every after-read `key_2` id restored to `key_1` (JSON body and its raw text alike). */
export function relabelRotatedKeyInPlace(input: IntraTenantRbacInput): IntraTenantRbacInput {
  const a = input.afterReadExchange
  if (!a) return input
  const json = JSON.parse(
    JSON.stringify(a.responseJson ?? null).replaceAll(ROTATED, STABLE),
  ) as unknown
  return {
    ...input,
    afterReadExchange: {
      ...a,
      ...(a.responseJson !== undefined ? { responseJson: json } : {}),
      ...(typeof a.responseBody === 'string'
        ? { responseBody: a.responseBody.replaceAll(ROTATED, STABLE) }
        : {}),
    },
  }
}
