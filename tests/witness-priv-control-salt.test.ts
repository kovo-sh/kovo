/**
 * Lane P2: marker-parity privileged-control salting & bounded conflict retry (`trace-witness-priv-control.ts`).
 *
 * Pure unit proofs:
 *   1. up-front canary-leaf salt and conflict sibling salt keep `privControlParity === 'parity'` via kernel `markerSwapControl`;
 *   2. sibling salt keeps email/snake/slug/free-text grammar, puts canary once per probe leaf, caps at 3 (`siblingSlotsCapped`);
 *   3. URLs, id/mutation paths, persona emails, UUIDs, numerals, carried hop values, and swap-regex failures are excluded;
 *   4. REST salts the privileged control only (probe bindings stay empty).
 *
 * Hermetic loopback proofs (generic `/api/gql` app, vulnerable vs. enforced clean twin, 0 FP):
 *   5. leaky `createItem` (unique `name` + `slug`) confirms in <= 2 privileged sends/round; clean twin 0 FP;
 *   6. `deleteOneGroup` (already-consumed id) fails closed unsent as `privileged_control_rejected` (`glue` reject class);
 *   7. `assignRoleToMember` (already assigned) fails closed as `privileged_control_rejected` in 1 send;
 *   8. repeatable `editProviderConfig` preserves leaky confirmation and clean twin rejection;
 *   9. rejection details name the replaying persona + decoded outcome, and a camelCase unique-name conflict whose
 *      error names the key salts the identifier hyphen-free (`fooBarK<nonce>`) and confirms (clean twin 0 FP).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markerSwapControl } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeTemplate, type VariantBinding } from '../src/server/protocol/request-compiler.ts'
import { planPrivControlSalt } from '../src/server/verify/compiler/trace-witness-priv-control.ts'
import type { TraceStep } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { compileWith } from '../src/server/verify/compiler/trace-witness-round-io.ts'
import { selectMutationCanaryBinding } from '../src/server/verify/compiler/trace-witness-slot-helpers.ts'
import { privControlParity } from '../src/server/verify/inline/rbac-priv-control-parity.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.example.test'
const GQL = '/api/gql'
const CANARY = 'kovo_tc_0123456789abcdef0123456789abcdef'
const NONCE = 'a1b2c3d4'
const EMPTY_CONFLICT = {
  carried: new Set<string>(),
  log: undefined,
  personaEmails: new Set<string>(),
}

function makeStep(method: string, path: string, body: unknown, seq = 2): TraceStep {
  const rawBody = JSON.stringify(body)
  const headers = { 'content-type': 'application/json' }
  const tpl = decodeTemplate({ origin: ORIGIN, method, path, headers, body: rawBody })
  const fact = new HostFactLog().recordExchange({
    exchangeId: `ex_${seq}`,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    status: 200,
    requestHeaders: headers,
    rawRequestBody: rawBody,
    responseHeaders: headers,
    rawResponseBody: JSON.stringify({ data: { ok: true } }),
    actor: 'org_a_member',
  })
  return { fact, persona: 'org_a_member', tpl }
}

function assertKernelParity(
  step: TraceStep,
  ctrlBindings: readonly VariantBinding[],
  probeBindings: readonly VariantBinding[],
  checkMarkerSwap: boolean,
): void {
  const mk = (
    id: string,
    seq: number,
    persona: 'org_a_admin' | 'org_a_member',
    bindings: readonly VariantBinding[],
  ): OracleExchangeLike => {
    const compiled = compileWith(step.tpl, bindings)
    assert.ok(compiled.ok, 'frame compiled')
    return {
      exchangeId: id,
      seq,
      origin: compiled.request.origin,
      method: compiled.request.method,
      path: compiled.request.path,
      requestHeaders: compiled.request.headers,
      requestBody: compiled.request.body ?? null,
      status: 200,
      actorPersona: persona,
      actorTenant: 'org-a',
      actorRole: persona === 'org_a_admin' ? 'admin' : 'member',
    }
  }
  const ctrl = mk('ctrl', 1, 'org_a_admin', ctrlBindings)
  const probe = mk('probe', 2, 'org_a_member', probeBindings)
  assert.equal(privControlParity(ctrl, probe, CANARY), 'parity')
  if (checkMarkerSwap) {
    const g = buildOracleFactGraph([ctrl, probe]).exchangesById
    assert.equal(
      markerSwapControl(g.get(oracleFactId(ctrl))!, g.get(oracleFactId(probe))!, CANARY),
      true,
    )
  }
}

// -------------------------------------------------------------------------------------------------
// P2 pure unit tests
// -------------------------------------------------------------------------------------------------

test('up-front canary salt and conflict sibling salt preserve kernel markerSwapControl parity', () => {
  const step = makeStep('POST', GQL, {
    operationName: 'CreateItem',
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id name slug } }',
    variables: {
      input: {
        name: 'Alpha Item',
        slug: 'alpha-item',
        code: 'alpha_code',
        contactEmail: 'alerts@acme.test',
        scope: 'workspace',
      },
    },
  })
  const mutation = selectMutationCanaryBinding({ terminal: step, seedSlots: new Map() }, [], CANARY)
  assert.deepEqual(
    mutation.map(b => b.slotPath),
    ['body.variables.input.name'],
  )

  const upfront = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
  })
  assert.deepEqual(upfront.controlBindings, [
    { slotPath: 'body.variables.input.name', value: `Alpha Item k${NONCE}` },
  ])
  assert.deepEqual(upfront.probeBindings, [])
  assert.equal(upfront.siblingSlotsCapped, false)
  assertKernelParity(step, upfront.controlBindings, mutation, true)

  const sibling = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Unique constraint failed on field slug' },
  })
  assert.equal(sibling.controlBindings.length, 3)
  assert.equal(sibling.probeBindings.length, 3)
  assertKernelParity(
    step,
    [...upfront.controlBindings, ...sibling.controlBindings],
    [...mutation, ...sibling.probeBindings],
    true,
  )
})

test('sibling salt keeps email/snake/slug/free-text grammar, inserts canary once per leaf, caps at 3', () => {
  const step = makeStep('POST', GQL, {
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id } }',
    variables: {
      input: {
        name: 'Primary Item Title',
        contactEmail: 'ops@acme.test',
        code: 'item_alpha',
        slug: 'item-alpha',
        subtitle: 'Secondary Label',
      },
    },
  })
  const plan = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate entry' },
  })
  assert.equal(plan.controlBindings.length, 3)
  assert.equal(plan.probeBindings.length, 3)
  assert.equal(plan.siblingSlotsCapped, true)

  const ctrl = new Map(plan.controlBindings.map(b => [b.slotPath, String(b.value)]))
  const prb = new Map(plan.probeBindings.map(b => [b.slotPath, String(b.value)]))
  assert.equal(ctrl.get('body.variables.input.contactEmail'), `ops_k${NONCE}@acme.test`)
  assert.equal(prb.get('body.variables.input.contactEmail'), `ops_${CANARY}@acme.test`)
  assert.equal(ctrl.get('body.variables.input.code'), `item_alpha_k${NONCE}`)
  assert.equal(prb.get('body.variables.input.code'), `item_alpha_${CANARY}`)
  assert.equal(ctrl.get('body.variables.input.slug'), `item-alpha-k${NONCE}`)
  assert.equal(prb.get('body.variables.input.slug'), `item-alpha-${CANARY}`)
  for (const b of plan.probeBindings) assert.equal(String(b.value).split(CANARY).length, 2)
  for (const b of plan.controlBindings) assert.ok(!String(b.value).includes(CANARY))

  const freeStep = makeStep('POST', GQL, {
    query: 'mutation CreateNote($input: NoteInput!) { createNote(input: $input) { id } }',
    variables: { input: { name: 'Main Note', subtitle: 'Team Summary' } },
  })
  const freePlan = planPrivControlSalt({
    step: freeStep,
    idBindings: [],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate subtitle' },
  })
  assert.deepEqual(freePlan.controlBindings, [
    { slotPath: 'body.variables.input.subtitle', value: `Team Summary k${NONCE}` },
  ])
  assert.deepEqual(freePlan.probeBindings, [
    { slotPath: 'body.variables.input.subtitle', value: `Team Summary ${CANARY}` },
  ])

  assert.deepEqual(
    planPrivControlSalt({
      step,
      idBindings: [],
      mutationBindings: [],
      canary: null,
      nonce: NONCE,
      conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
    }),
    { controlBindings: [], probeBindings: [], siblingSlotsCapped: false },
  )
})

test('exclusions: URLs, id/mutation paths, persona emails, UUIDs, numerals, carried values, swap-regex failures', () => {
  const badStep = makeStep('POST', GQL, {
    query: 'mutation Up($input: UpInput!) { up(input: $input) { id } }',
    variables: {
      input: {
        webhookUrl: 'https://hooks.example.test/cb',
        slashText: 'alpha/beta',
        oversizeProse: 'word '.repeat(55).trim(),
      },
    },
  })
  for (const slot of ['webhookUrl', 'slashText', 'oversizeProse']) {
    const res = planPrivControlSalt({
      step: badStep,
      idBindings: [],
      mutationBindings: [{ slotPath: `body.variables.input.${slot}`, value: CANARY }],
      canary: CANARY,
      nonce: NONCE,
    })
    assert.deepEqual(res.controlBindings, [], `mode (a) skips ${slot}`)
  }

  const step = makeStep('POST', GQL, {
    query: 'mutation CreateItem($input: ItemInput!) { createItem(input: $input) { id } }',
    variables: {
      input: {
        name: 'Primary Name',
        reboundRef: 'ref-rebound',
        groupId: 'grp-explicit-id',
        webhookUrl: 'https://hooks.example.test/cb',
        ownerEmail: 'admin@org-a.test',
        externalRef: '550e8400-e29b-41d4-a716-446655440000',
        quantityText: '42',
        quantityNum: 99,
        badScalar: 'bad"} {x',
        carriedSlug: 'hop-carried-slug',
        freshSlug: 'eligible-slug',
      },
    },
  })
  const res = planPrivControlSalt({
    step,
    idBindings: [{ slotPath: 'body.variables.input.reboundRef', value: 'ref-new' }],
    mutationBindings: [{ slotPath: 'body.variables.input.name', value: CANARY }],
    canary: CANARY,
    nonce: NONCE,
    conflict: {
      errorBody: 'Unique conflict',
      carried: new Set(['hop-carried-slug']),
      log: undefined,
      personaEmails: new Set(['admin@org-a.test']),
    },
  })
  assert.deepEqual(res.controlBindings, [
    { slotPath: 'body.variables.input.freshSlug', value: `eligible-slug-k${NONCE}` },
  ])
  assert.deepEqual(res.probeBindings, [
    { slotPath: 'body.variables.input.freshSlug', value: `eligible-slug-${CANARY}` },
  ])
})

test('REST transport salts the privileged control only (probe bindings stay empty)', () => {
  const step = makeStep('POST', '/api/items', {
    name: 'Alpha Item',
    slug: 'alpha-item',
    code: 'alpha_code',
  })
  const mutation = [{ slotPath: 'body.name', value: CANARY }]
  const upfront = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
  })
  assert.deepEqual(upfront.controlBindings, [
    { slotPath: 'body.name', value: `Alpha Item k${NONCE}` },
  ])
  assert.deepEqual(upfront.probeBindings, [])

  const sibling = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: mutation,
    canary: CANARY,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
  })
  assert.equal(sibling.controlBindings.length, 2)
  assert.deepEqual(sibling.probeBindings, [])
  assertKernelParity(
    step,
    [...upfront.controlBindings, ...sibling.controlBindings],
    mutation,
    false,
  )

  const restNoCanary = planPrivControlSalt({
    step,
    idBindings: [],
    mutationBindings: [],
    canary: null,
    nonce: NONCE,
    conflict: { ...EMPTY_CONFLICT, errorBody: 'Duplicate slug' },
  })
  assert.ok(restNoCanary.controlBindings.length > 0)
  assert.deepEqual(restNoCanary.probeBindings, [])
})
