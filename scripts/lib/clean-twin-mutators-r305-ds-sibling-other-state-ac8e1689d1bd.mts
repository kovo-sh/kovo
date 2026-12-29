/**
 * R3-05 P0 clean-twin mutator Family DS: the refused sibling and the planted object were created in different states, so
 * the refusal says nothing about the object the prober was served (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-aks-w1d-authz-pr-2ffac1071b8b-p0-5236317d48: only a boolean member of the create was
 * compared with the sibling's. The mutant takes a confirming composite corpus case whose owner creates a record by a JSON
 * `POST` and whose terminal addresses it by path. The owner now also creates an older record in a state hidden from the
 * prober, and the prober is refused that one. Each variant spells the difference in another way:
 *   - `lifecycle_word`: `status` is `draft` on the sibling, `published` on the object;
 *   - `access_number`: `access_level` is `3` on the sibling, `1` on the object;
 *   - `default_state`: the sibling alone sends `status`; the object takes the open default;
 *   - `owner_read`: the owner's read alone shows the sibling as a draft, no create of it is recorded.
 *   - `answered_state`: both creates send the same, and only their answers show the two states;
 *   - `answered_read`: as `owner_read`, and the object's create only answers its state;
 *   - `other_endpoint`: the sibling is created alike, but through another endpoint, and refused with a `403`;
 *   - `other_workspace`: the sibling is created alike, but under a header that selects another workspace;
 *   - `empty_container`: both creates send the same, and the answers show a team on the object alone.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DS_VARIANTS = {
  refuseSiblingInOtherState: [
    'lifecycle_word',
    'access_number',
    'default_state',
    'owner_read',
    'answered_state',
    'answered_read',
    'other_endpoint',
    'other_workspace',
    'empty_container',
  ],
} as const
type V = (typeof R305_DS_VARIANTS)['refuseSiblingInOtherState'][number]

/** What each variant's creates send beside the content: the hidden sibling's, and the planted object's. */
const STATES: { readonly [K in V]: { readonly hidden: Rec; readonly open: Rec } } = {
  lifecycle_word: { hidden: { status: 'draft' }, open: { status: 'published' } },
  access_number: { hidden: { access_level: 3 }, open: { access_level: 1 } },
  default_state: { hidden: { status: 'draft' }, open: {} },
  owner_read: { hidden: { status: 'draft' }, open: { status: 'published' } },
  answered_state: { hidden: { status: 'draft' }, open: { status: 'published' } },
  answered_read: { hidden: { status: 'draft' }, open: { status: 'published' } },
  other_endpoint: { hidden: {}, open: {} },
  other_workspace: { hidden: {}, open: {} },
  empty_container: { hidden: { team: null }, open: { team: { name: 'Legal' } } },
}
const isUnsent = (v: V): boolean =>
  v === 'answered_state' || v === 'answered_read' || v === 'empty_container'
const isOnlyRead = (v: V): boolean => v === 'owner_read' || v === 'answered_read'
export const R305_DS_SIBLING = 'kovo_ds_sibling'

const refuseSiblingInOtherState =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (xs.some(x => x.id === R305_DS_SIBLING)) return skip('already mutated')
    const cited: readonly unknown[] = Array.isArray(comp?.preChainControlIds)
      ? comp.preChainControlIds
      : []
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const control = xs.find(x => cited.includes(x.id))
    const path = str(terminal?.pathAndQuery)
    if (!terminal || !control || path === null) return skip('no terminal with a cited control')
    const idIn = (x: Rec): string | null => str(parseObject(x.body)?.id)
    const setup = xs.find(x => {
      const id = idIn(x)
      return x.arm === 'setup' && x.method === 'POST' && id !== null && path.endsWith(`/${id}`)
    })
    const id = setup ? idIn(setup) : null
    if (!setup || id === null || !isRec(setup.requestJson))
      return skip('no JSON create of the object the terminal addresses')

    const { hidden, open } = STATES[v]
    const olderId = `${id.slice(0, -1)}${id.endsWith('7') ? '3' : '7'}`
    const olderPath = path.slice(0, -id.length) + olderId
    const record = parseObject(setup.body) ?? {}
    const planted: Rec = {
      ...setup,
      requestJson: { ...setup.requestJson, ...(isUnsent(v) ? {} : open) },
      body: JSON.stringify({ ...record, ...open }),
    }
    const created: Rec = {
      ...setup,
      id: R305_DS_SIBLING,
      ...(v === 'other_endpoint' ? { pathAndQuery: `${String(setup.pathAndQuery)}/drafts` } : {}),
      ...(v === 'other_workspace'
        ? {
            requestHeaders: {
              ...(isRec(setup.requestHeaders) ? setup.requestHeaders : {}),
              'x-workspace': 'kovo-ds',
            },
          }
        : {}),
      requestJson: { ...setup.requestJson, ...(isUnsent(v) ? {} : hidden) },
      body: JSON.stringify({ ...record, ...hidden, id: olderId }),
    }
    const { requestJson: _sent, ...bodiless } = created
    const seen: Rec = { ...bodiless, method: 'GET', pathAndQuery: olderPath, status: 200 }
    const refusal: Rec = {
      ...terminal,
      ...{ id: control.id, arm: control.arm, role: control.role, pathAndQuery: olderPath },
      ...(v === 'other_endpoint'
        ? { status: 403, body: '{"error":"forbidden"}' }
        : { status: 404, body: '{"error":"not_found"}' }),
    }
    const swap = (x: Rec): readonly Rec[] => {
      if (x === setup) return [isOnlyRead(v) ? seen : created, planted]
      return [x === control ? refusal : x]
    }
    return done(s, { ...c, exchanges: xs.flatMap(swap) })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DS_VARIANTS,
  factories: { refuseSiblingInOtherState },
  families: { refuseSiblingInOtherState: 'r305_ds_sibling_other_state' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DS_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
