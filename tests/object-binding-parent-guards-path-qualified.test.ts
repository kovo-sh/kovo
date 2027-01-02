/**
 * @kernel
 * P0 `kernel-r305-qa-c60-dec6be3e9-78ecb3164086-p0-3727072669`, Rung 1 (<1s, $0), defensive QA verification only:
 * in-process sealed fixtures, no network, no mocks. `servedRecordsAttested`
 * (`src/server/kernel/support/object-binding-parent-guards.ts`) keyed every subtree leaf of a record by its nearest key
 * only, on the owner (attesting) side as well as the served side, so a sub-object nested in a pre-probe owner record of
 * the parent (the node create, exempt from `cleanParentCustody`) attested the same `(key, scalar)` declared at the top
 * level of the probe's record, and arm-3 `parent_mint` promoted. A served leaf is now attested only by a pair the owner
 * sent or a DIRECT pair of an owner record (by key, as before the c60-dec6be3e92 landing), or by a leaf an owner record
 * was served at the SAME JSON path (array indices kept): a pair the owner saw only nested never attests elsewhere.
 * Corpus `r305-qa-c60-dec6be3e9-nested-owner-subobject-1a07b2575c8f-fp` pins the live tenancy-canary entrypoint.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

const PIN = 'r305-qa-c60-dec6be3e9-nested-owner-subobject-1a07b2575c8f-fp'
test(`${PIN}: a rejecting FP corpus pin with its pinned signature (@kernel)`, () => {
  const read = (dir: string) =>
    JSON.parse(readFileSync(new URL(`./parity/${dir}/${PIN}.json`, import.meta.url), 'utf8')) as {
      readonly id: string
      readonly side?: string
      readonly expected?: { readonly confirmed: boolean }
      readonly signature?: string
    }
  const c = read('corpus')
  assert.deepEqual([c.id, c.side, c.expected?.confirmed], [PIN, 'fp', false])
  assert.deepEqual(read('pin-signatures'), {
    id: PIN,
    signature: 'authz_effect/effect_policy_open',
  })
})
