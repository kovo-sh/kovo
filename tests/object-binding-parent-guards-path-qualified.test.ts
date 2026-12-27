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
import { describe, test } from 'node:test'

import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { OBJECT_BINDING_PARENT_MINT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-ai-nested-owner-subobject.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'

const BIND_ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_qa_p0_1a07b2575c8f_4e2a'
const LIST = 'lst3f1a9e2'

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly request?: object
  readonly response?: object | string
}

/** The owner's parent create: it sends only `name`, served back exactly. */
const parent: Arm = {
  id: 'parent',
  who: 'alice',
  method: 'POST',
  target: '/lists',
  status: 201,
  request: { name: 'weekend' },
  response: { id: LIST, name: 'weekend' },
}
/** The node create inside the parent, served `extra` beside the record it sent. */
const child = (extra: object = {}): Arm => ({
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: `/lists/${LIST}/items`,
  status: 201,
  request: { text: CANARY },
  response: { id: 'crd4m7q', list_id: LIST, text: CANARY, ...extra },
})
const probe = (response: object): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target: `/lists/${LIST}`,
  status: 200,
  response,
})
const ITEM = { id: 'crd4m7q', list_id: LIST, text: CANARY }
const MINTED = `parent_mint:${LIST}`
const VETOED = 'vetoed:not_addressed'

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
    signature: 'tenancy_canary/probe_target_object_mismatch',
  })
})
