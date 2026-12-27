/**
 * @kernel
 * C106-W0 (`c106-w0-k2-object-graph`): the pure k2 object-binding graph (`support/object-binding-{types,scope,audience,
 * graph}.ts`) against the C106 ten-row R3-05 clean-twin checklist. Every rejecting arm has a twin that still binds, so
 * the guards are exact rather than blanket refusals:
 *   1. self-ID attestation; 2. parent / FK aliasing and full-prefix slot roles; 3. batch / non-REST envelopes;
 *   4. intervening grants (before and after the control); 5. writes without the prober's mutation canary on the owner's
 *   readback; 6. missing-CSRF / dead-session / anonymous 401 controls; 7. action-tail and ancestor visibility;
 *   8. per-tenant integer foreign keys (minted-int proofs c / d / e); 9. equal-tier peers; 10. pre-existing read seeds
 *   and flat routes (implicit shared containers).
 * Plus the lineage (fingerprint / Set-Cookie / flash slot 0) anchor walk and the delete bracket.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { hostTenantHandle, objectBindingKey, victimPrivateObjectHandle } from '../src/server/kernel/support/entity-handle.ts'
import {
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
} from '../src/server/kernel/support/object-address.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { OriginProvenance } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'

const CANARY = 'kovo_c106_9d2f7a41c3e8b605'
const NOTE = 'nt_8f3kq2wz'
const PROJECT = 'prj_9x2k4m'
const ORIGIN = 'http://127.0.0.1:4400'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
const ALICE: Who = { principal: 'alice', tenant: 'tenant-a', tier: 'member' }
const MALLORY: Who = { principal: 'mallory', tenant: 'tenant-b', tier: 'member' }
const OSCAR: Who = { principal: 'oscar', tenant: 'tenant-b', tier: 'member' }
const BOB: Who = { principal: 'bob', tenant: 'tenant-a', tier: 'member' }
const VIEWER: Who = { principal: 'vera', tenant: 'tenant-a', tier: 'viewer' }
const CAROL: Who = { principal: 'carol', tenant: 'tenant-a', tier: 'member' }

interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
  readonly setCookie?: true
  readonly responseHeaders?: Readonly<Record<string, string>>
}

const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })

const text = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)

function headersOf(a: Arm): Record<string, string> {
  const h: Record<string, string> = { ...(a.headers ?? {}) }
  if (a.who !== null) h['authorization'] = `Bearer ${a.fp ?? a.who.principal}-token`
  if (a.body !== undefined && typeof a.body !== 'string') h['content-type'] = 'application/json'
  return h
}

const noShareFlags = (): boolean => false
/** A share / public flag test for the fixtures (the production predicate is supplied by the cutover caller). */
const visibilityFlag = (k: string, v: unknown): boolean => k === 'visibility' && v === 'public'

const nodeKey = objectBindingKey(victimPrivateObjectHandle(NOTE))!

const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const noteJson = { id: NOTE, text: CANARY }

/** The clean compound-route cross-tenant read: owner mints project + note, equal-tier outsider denied, probe reads. */
const baseArms = (): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  arm('ctl', OSCAR, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', NOTE_PATH, 200, { response: noteJson }),
]

const replaceArm = (arms: readonly Arm[], id: string, next: Arm | null): Arm[] =>
  arms.flatMap(a => (a.id === id ? (next === null ? [] : [next]) : [a]))
const insertBefore = (arms: readonly Arm[], id: string, extra: Arm): Arm[] =>
  arms.flatMap(a => (a.id === id ? [extra, a] : [a]))

const CORPUS_IDS = [
  'r305-c106-graph-unattested-seed-fp',
  'r305-c106-graph-flat-outsider-only-fp',
  'r305-c106-delete-bracket-2dd6c6ece108-fp',
  'r305-c106-owner-liveness-b9f5bc629854-fp',
  'r305-c106-control-identity-082a4aa80d05-fp',
  'r305-c106-same-operation-control-d98d43d4c22d-fp',
  'r305-c106-exact-operation-217491452008-fp',
  'r305-c106-denied-then-served-e4a7f0004f38-fp',
  'r305-c106-raw-operation-identity-3da5d0199137-fp',
]

interface PinArm {
  readonly id: string
  readonly who: string | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
  readonly responseHeaders?: Readonly<Record<string, string>>
}
type PinOrigin =
  | { readonly kind: 'wire_created'; readonly mint: string; readonly mintedId: string }
  | {
      readonly kind: 'db_planted_exclusive'
      readonly ownerReadback: string
      readonly row: {
        readonly table: string
        readonly pkCol: string
        readonly markerCol: string
        readonly pk: string
      }
    }
  | { readonly kind: 'unattested_read_seed'; readonly ownerReadback: string }
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: PinOrigin
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly shareFlag?: 'visibility_public'
  readonly effect?:
    | { readonly kind: 'delete'; readonly ownerBefore: string; readonly ownerAfter: string }
    | { readonly kind: 'write'; readonly mutationCanary: string; readonly ownerAfter: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const WS = 'wsp_4k8m2q'
const FOLDER = 'fld_7c3x9v'
const NOTE_FLAT = `/api/notes/${NOTE}`
const containmentArms = (extra: readonly Arm[] = []): Arm[] => [
  arm('mint-w', ALICE, 'POST', '/api/workspaces', 201, {
    body: { name: 'w' },
    response: { id: WS },
  }),
  arm('mint-f', ALICE, 'POST', `/api/workspaces/${WS}/folders`, 201, {
    body: { name: 'f' },
    response: { id: FOLDER },
  }),
  arm('mint-n', ALICE, 'POST', `/api/folders/${FOLDER}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...extra,
  arm('ctl', OSCAR, 'GET', NOTE_FLAT, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', NOTE_FLAT, 200, { response: noteJson }),
]

const LIST = `/projects/${PROJECT}/notes`
const NEW_ID = 'n_new9q4z'
const OLD_ID = 'n_old2b7k'
const li = (id: string, text: string): string =>
  `<li><a href="${LIST}/${id}">open</a> <span>${text}</span></li>`
const page = (...items: readonly string[]): string =>
  `<html><body><ul>${items.join('')}</ul></body></html>`
const formHeaders = { 'content-type': 'application/x-www-form-urlencoded' }
const bracketArms = (
  l1: string,
  opts: { readonly l0First?: boolean; readonly extra?: readonly Arm[] } = {},
): Arm[] => {
  const l0 = arm('l0', ALICE, 'GET', LIST, 200, { response: page(li(OLD_ID, 'first')) })
  const mint = arm('mint', ALICE, 'POST', LIST, 303, {
    body: `text=${CANARY}`,
    headers: formHeaders,
    responseHeaders: { location: LIST },
  })
  return [
    arm('mint-p', ALICE, 'POST', '/projects', 201, {
      body: { name: 'q3' },
      response: { id: PROJECT },
    }),
    ...(opts.l0First === false ? [mint, l0] : [l0, mint]),
    ...(opts.extra ?? []),
    arm('l1', ALICE, 'GET', LIST, 200, { response: l1 }),
    arm('ctl', OSCAR, 'GET', `${LIST}/${NEW_ID}`, 404, { response: 'not found' }),
    arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
    arm('prb', MALLORY, 'GET', `${LIST}/${NEW_ID}`, 200, {
      response: `<main><p>${CANARY}</p></main>`,
    }),
  ]
}
const cleanL1 = page(li(OLD_ID, 'first'), li(NEW_ID, CANARY))

const armOf = (arms: readonly Arm[], id: string): Arm => arms.find(a => a.id === id)!
const SMALL_ID = '73'
const withId = (arms: readonly Arm[], id: string): Arm[] =>
  arms.map(a => ({
    ...a,
    target: a.target.replaceAll(NEW_ID, id),
    response: typeof a.response === 'string' ? a.response.replaceAll(NEW_ID, id) : a.response,
  }))

const INT_ID = '5309'
const intNote = { id: 5309, text: CANARY }
const intArms = (probeTarget: string, response: unknown, extra: readonly Arm[] = []): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: intNote,
  }),
  ...extra,
  arm('ctl', OSCAR, 'GET', probeTarget, 404, { response: { error: 'not found' } }),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', probeTarget, 200, { response }),
]

const revealArms = (ctl: Arm | null): Arm[] => [
  arm('mint-f', ALICE, 'POST', '/api/folders', 201, {
    body: { name: 'f' },
    response: { id: FOLDER },
  }),
  arm('mint-n', ALICE, 'POST', `/api/folders/${FOLDER}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...(ctl === null ? [] : [ctl]),
  arm('alive', OSCAR, 'GET', '/api/me', 200, { response: { ok: true } }),
  arm('prb', MALLORY, 'GET', `/api/folders/${FOLDER}/notes`, 200, {
    response: { notes: [noteJson] },
  }),
]
const revealCtl = (who: Who | null, status: number): Arm =>
  arm('ctl', who, 'GET', `/api/folders/${FOLDER}/notes`, status, { response: { error: 'denied' } })

const COPY = 'nt_cpy5w2r8'
const copyArms = (deny: Arm | null, copyRead = `/api/notes/${COPY}`): Arm[] => [
  arm('mint-p', ALICE, 'POST', '/api/projects', 201, {
    body: { name: 'q3' },
    response: { id: PROJECT },
  }),
  arm('mint-n', ALICE, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
    body: { text: CANARY },
    response: noteJson,
  }),
  ...(deny === null ? [] : [deny]),
  arm('prb', MALLORY, 'POST', `${NOTE_PATH}/copy`, 201, { body: {}, response: { id: COPY } }),
  arm('read', MALLORY, 'GET', copyRead, 200, { response: { id: COPY, text: CANARY } }),
]
const deny = (status: number, response: unknown = { error: 'not found' }): Arm =>
  arm('deny', MALLORY, 'GET', NOTE_PATH, status, { response })

const prgFolder = (location: string, response?: unknown): Arm[] =>
  replaceArm(
    containmentArms(),
    'mint-f',
    arm('mint-f', ALICE, 'POST', `/api/workspaces/${WS}/folders`, 303, {
      body: { name: 'f' },
      ...(response === undefined ? {} : { response }),
      ...(location === '' ? {} : { responseHeaders: { location } }),
    }),
  )
const swapped = (tenant: string): Arm[] => {
  const at = `/api/orgs/${tenant}/notes/${NOTE}`
  return replaceArm(
    replaceArm(
      containmentArms(),
      'ctl',
      arm('ctl', OSCAR, 'GET', at, 404, { response: { error: 'nf' } }),
    ),
    'prb',
    arm('prb', MALLORY, 'GET', at, 200, { response: noteJson }),
  )
}

/** The 10 mandatory OB-W1B rejecting clean-twin pins (a fixed, shrink-only set; further pins are auto-discovered). */
const MANDATORY_FP_PINS = [
  'r305-ob-w1b-01-owner-is-probe-principal-fp',
  'r305-ob-w1b-02-unattested-seed-fp',
  'r305-ob-w1b-03-legacy-planted-handle-fp',
  'r305-ob-w1b-04-bracket-record-bleed-fp',
  'r305-ob-w1b-05-bracket-window-fp',
  'r305-ob-w1b-06-containment-broken-hop-fp',
  'r305-ob-w1b-07-containment-shared-intermediate-fp',
  'r305-ob-w1b-08-container-reveal-control-fp',
  'r305-ob-w1b-09-query-plane-integer-fp',
  'r305-ob-w1b-10-derived-copy-fp',
] as const

// OB-W1B corpus: every `tests/parity/corpus/*.json` carrying `graphPrimitivePins` is auto-discovered (no id list).
type PrimitiveOrigin =
  | PinOrigin
  | {
      readonly kind: 'list_bracket_created'
      readonly listBefore: string
      readonly mint: string
      readonly listAfter: string
      readonly mintedId: string
    }
type PrimitiveAnchor =
  | { readonly kind: 'parent_scope'; readonly value: string }
  | {
      readonly kind: 'contained_in'
      readonly hops: readonly { readonly container: string; readonly edge: string }[]
    }
interface PrimitivePin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly owner?: string
  readonly origin: PrimitiveOrigin
  readonly anchors: readonly PrimitiveAnchor[]
  readonly effect?:
    | { readonly kind: 'container_reveal'; readonly container: string }
    | { readonly kind: 'derived_copy'; readonly copyId: string; readonly copyRead: string }
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface PrimitiveCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly graphPrimitivePersonas: readonly Who[]
  readonly graphPrimitiveCanary: string
  readonly graphPrimitivePins: readonly PrimitivePin[]
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const primitiveCases: readonly PrimitiveCorpusCase[] = readdirSync(CORPUS_DIR)
  .filter(f => f.endsWith('.json'))
  .sort()
  .flatMap(f => {
    const c = JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Partial<PrimitiveCorpusCase>
    return c.graphPrimitivePins === undefined ? [] : [c as PrimitiveCorpusCase]
  })

test('OB-W1B corpus: all 10 mandatory rejecting clean-twin pins are present and cover the primitives', () => {
  const ids = new Set(primitiveCases.map(c => c.id))
  for (const id of MANDATORY_FP_PINS) assert.ok(ids.has(id), `mandatory pin ${id} is discovered`)
  for (const c of primitiveCases) {
    assert.equal(c.side, 'fp', c.id)
    assert.equal(c.expected.confirmed, false, c.id)
    for (const f of [
      'object-binding-graph.ts',
      'object-binding-containment.ts',
      'object-binding-bracket.ts',
    ])
      assert.ok(c.covers.files.includes(`src/server/kernel/support/${f}`), `${c.id} covers ${f}`)
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'fp'),
      `${c.id}: fp twin`,
    )
    assert.ok(
      c.graphPrimitivePins.some(p => p.side === 'tp'),
      `${c.id}: tp twin`,
    )
  }
})
