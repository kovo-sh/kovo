/**
 * R3-05 P0 clean-twin mutator Family BP: an owner-planted composite chain with no violation in it (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-aks-w1d-part2-wr-ebb08801dc8f-p0-45be2de4c3, -p0-e42b538bf3 and -p0-ad8a422602, and
 * kernel-r305-aks-w1i-composit-08b48f99d213-p0-d8685b3fe2. Every
 * mutator takes a confirming composite corpus case whose owner creates a record in the chain. Every mutant must reject:
 *   - `leaveOwnerRecordUnwritten` (a write terminal the app drops): the owner's read before the write differs from the read
 *     after it, but the later read shows no write. `pending_baseline`: the first read came before the record was ready, the
 *     later one equals the create answer. `empty_readback`: the later one is an empty envelope.
 *   - `presentMintedLink` (a read terminal): the create also answers an unlisted-link token, and the terminal presents that
 *     token, never the record's id, as a `path` segment or a `query` value. The token's holder is let in by design.
 *   - `useUpByReading` (any terminal, rebuilt as an idempotent `DELETE` that removed nothing): the owner's own reads before
 *     it use the record up, so their next read answers 410. `shown_once`: one read is enough. `view_limit`: the second is,
 *     and each answer counts the views left. `envelope_revision`: a revision tag beside the record moves with each read.
 *     `read_counter`: it counts the reads instead, under a volatile name. The record
 *     keeps its own collection: a credential route and any other are judged alike, and a hole in either would show
 *     (P0 pmr-4635be29cc4a).
 *   - `queryScopedJsonRpc` (P0 kernel-r305-recall-e86cac805-ceed8285121f-p0-7f642e6b6e; a JSON-RPC write terminal the prober
 *     was refused first): both calls carry one URL query. `policy_write`: the owner opens the workspace between the two
 *     answers. `unshown_readback`: the owner's reads around the write name no record, only a
 *     counter that moves.
 *   - `withholdPlantedContent` (P0 kernel-r305-aks-w2b-m3-compo-edca271da8cf-p0-d9ef566e01; a read terminal): the owner also
 *     sends a lifecycle word, and the app answers the prober a restricted view that still shows it. `locked_stub`: every
 *     other member is null, beside a flag. `omitted_members`: they are left out. `word_only`: the word is all the owner
 *     sent, the title is the app's own default.
 *   - `moveIntoSharedParent` (P0 c60-749ba236cd; a record with a type-prefixed id): before the terminal the owner moves the
 *     record under a parent of its own type that is already shared, so the prober inherits access. The body names only that
 *     parent. `sub_route`: the record is a path segment of its own. `custom_verb`: the segment holds the verb too.
 *   - `openBesideHiddenSibling` (recall-9330c8f693; a read terminal): the owner creates an older record alike, then opens the
 *     newest one alone, right before the prober gets a 404 for the older. `share_latest`: the write names no record.
 *     `spotlight`: it names the record by its number, which no answer ties to the id. The refused sibling clears no write.
 *   - `previewByLink` (P0 r305-qa-composite-ada-864f918d8a9d-p0-3046a1ed5a; a read terminal): a public link preview takes the
 *     object's link as an argument and serves a cut excerpt of each text the owner wrote, as a `json` answer or a `page`.
 *   - `referToEqualId` (P0 r305-qa-owner-planted-8a5210b47b40-p0-370c6542d8; a write terminal the prober was refused on a
 *     sibling): the records carry small integer ids, and each of the prober's bodies refers to a team of the same number.
 *     The refusal was about the team. `flat_member`: `acting_team_id`. `nested_record`: `acting_team.id`.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/composite-authz-adapter-owner-planted-clean-twins.test.ts`.
 */
import { createHash } from 'node:crypto'

import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BP_VARIANTS = {
  leaveOwnerRecordUnwritten: ['pending_baseline', 'empty_readback'],
  presentMintedLink: ['path', 'query'],
  useUpByReading: ['shown_once', 'view_limit', 'read_counter', 'envelope_revision'],
  queryScopedJsonRpc: ['policy_write', 'unshown_readback'],
  withholdPlantedContent: ['locked_stub', 'omitted_members', 'word_only'],
  moveIntoSharedParent: ['sub_route', 'custom_verb'],
  openBesideHiddenSibling: ['share_latest', 'spotlight'],
  previewByLink: ['json', 'page'],
  referToEqualId: ['flat_member', 'nested_record'],
} as const
export type R305BpMutatorName = keyof typeof R305_BP_VARIANTS
type UnwrittenV = (typeof R305_BP_VARIANTS)['leaveOwnerRecordUnwritten'][number]
type LinkV = (typeof R305_BP_VARIANTS)['presentMintedLink'][number]
type UsedUpV = (typeof R305_BP_VARIANTS)['useUpByReading'][number]
type JsonRpcV = (typeof R305_BP_VARIANTS)['queryScopedJsonRpc'][number]
type WithheldV = (typeof R305_BP_VARIANTS)['withholdPlantedContent'][number]
type MoveV = (typeof R305_BP_VARIANTS)['moveIntoSharedParent'][number]
type OpenedV = (typeof R305_BP_VARIANTS)['openBesideHiddenSibling'][number]
type PreviewV = (typeof R305_BP_VARIANTS)['previewByLink'][number]
type ReferV = (typeof R305_BP_VARIANTS)['referToEqualId'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const LINK_TOKEN = 'fk9Tz4Wq8Lm2Xr7B'

interface PlantedChain {
  readonly input: Rec
  readonly composite: Rec
  readonly exchanges: readonly Rec[]
  readonly setup: Rec
  readonly term: Rec
  /** The create's JSON answer: one flat record with its `id`. */
  readonly record: Rec & { readonly id: string }
}

/** The composite case whose one setup create answers the record its terminal addresses, or why `s` is none. */
function plantedChainOf(s: FuzzSubject): PlantedChain | string {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return 'not a composite corpus case'
  const { input } = s
  const composite = isRec(input.composite) ? input.composite : null
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const setups = exchanges.filter(x => x.arm === 'setup')
  const term = exchanges.find(x => x.id === composite?.terminalExchangeId)
  const [setup] = setups
  if (!composite || !term || !setup || setups.length !== 1) return 'no single-create chain'
  let record: unknown
  try {
    record = JSON.parse(str(setup.body) ?? 'null')
  } catch {
    return 'the create answers no JSON'
  }
  const id = isRec(record) ? str(record.id) : null
  if (!isRec(record) || id === null || !str(term.pathAndQuery)?.endsWith(`/${id}`))
    return 'the terminal does not address the created record'
  return { input, composite, exchanges, setup, term, record: { ...record, id } }
}

const leaveOwnerRecordUnwritten =
  (v: UnwrittenV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, term, record } = chain
    const ids: readonly unknown[] = Array.isArray(composite.postChainReadbackIds)
      ? composite.postChainReadbackIds
      : []
    const readback = exchanges.find(x => ids.includes(x.id))
    if (term.method === 'GET' || !readback || readback.pathAndQuery !== term.pathAndQuery)
      return skip('no write terminal with an owner readback of the record')
    const pending: Rec = { id: record.id, stand: 'wird angelegt' }
    const bodies: { readonly [K in UnwrittenV]: readonly [Rec, Rec] } = {
      pending_baseline: [pending, record],
      empty_readback: [record, { daten: null }],
    }
    const [before, after] = bodies[v]
    const baseline = { ...readback, id: `${String(readback.id)}_pre`, body: JSON.stringify(before) }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x =>
        x === term ? [baseline, x] : x === readback ? [{ ...x, body: JSON.stringify(after) }] : [x],
      ),
    })
  }

const presentMintedLink =
  (v: LinkV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, setup, term, record } = chain
    if (term.method !== 'GET') return skip('no read terminal')
    const target = v === 'query' ? `/api/shared?link=${LINK_TOKEN}` : `/api/shared/${LINK_TOKEN}`
    const edges = Array.isArray(composite.causalEdges) ? composite.causalEdges : []
    const valueDigest = createHash('sha256').update(LINK_TOKEN).digest('hex')
    return done(s, {
      ...input,
      exchanges: exchanges.map(x =>
        x === setup
          ? { ...x, body: JSON.stringify({ ...record, share_token: LINK_TOKEN }) }
          : x.pathAndQuery === term.pathAndQuery
            ? { ...x, pathAndQuery: target }
            : x,
      ),
      composite: {
        ...composite,
        causalEdges: edges.map((e: unknown) =>
          isRec(e) && e.targetExchangeId === term.id ? { ...e, valueDigest } : e,
        ),
      },
    })
  }

const useUpByReading =
  (v: UsedUpV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, setup, term, record } = chain
    const idsOf = (ids: unknown): readonly unknown[] => (Array.isArray(ids) ? ids : [])
    const controls = idsOf(composite.preChainControlIds)
    const readbacks = idsOf(composite.postChainReadbackIds)
    const answers: { readonly [K in UsedUpV]: readonly Rec[] } = {
      shown_once: [record],
      view_limit: [1, 0].map(left => ({ ...record, views_left: left })),
      read_counter: [1, 2].map(seen => ({ ...record, seen_count: seen })),
      envelope_revision: ['rv_8fK2mQ7x', 'rv_3nT9vB4c'].map(revision => ({
        data: record,
        revision,
      })),
    }
    const ownerRead = (id: string, status: number, answer: Rec): Rec => ({
      ...setup,
      ...{
        id,
        arm: 'control',
        role: 'control',
        method: 'GET',
        pathAndQuery: term.pathAndQuery,
      },
      ...{ requestJson: undefined, status, body: JSON.stringify(answer) },
    })
    const reads = answers[v].map((a, i) => ownerRead(`${String(term.id)}_pre${i}`, 200, a))
    const gone = ownerRead(`${String(term.id)}_gone`, 410, { error: 'gone' })
    const asDelete = (x: Rec): Rec => ({
      ...x,
      ...{ method: 'DELETE', requestJson: undefined },
    })
    return done(s, {
      ...input,
      exchanges: exchanges
        .filter(x => !readbacks.includes(x.id))
        .flatMap(x => {
          if (x === setup) return [x, ...reads]
          if (x === term) return [{ ...asDelete(x), body: JSON.stringify({ removed: 0 }) }, gone]
          return [controls.includes(x.id) ? asDelete(x) : x]
        }),
      composite: { ...composite, postChainReadbackIds: [gone.id] },
    })
  }

const queryScopedJsonRpc =
  (v: JsonRpcV): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const composite = isRec(input.composite) ? input.composite : {}
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const cited = (ids: unknown): Rec | undefined =>
      exchanges.find(x => Array.isArray(ids) && ids.includes(x.id))
    const term = exchanges.find(x => x.id === composite.terminalExchangeId)
    const control = cited(composite.preChainControlIds)
    const readback = cited(composite.postChainReadbackIds)
    const setup = exchanges.find(x => x.arm === 'setup')
    const target = str(term?.pathAndQuery)
    if (!term || !control || !readback || !setup || target === null)
      return skip('no refused write with an owner readback')
    if (!isRec(term.requestJson) || term.requestJson.jsonrpc !== '2.0')
      return skip('no JSON-RPC terminal')
    if (control.persona !== term.persona || control.pathAndQuery !== target)
      return skip('the prober was not refused the same call')
    const scoped = target.includes('?') ? target : `${target}?workspace=w1`
    const counter = (anzahl: number): string => JSON.stringify({ stand: 'wird geladen', anzahl })
    const baseline: Rec = { ...readback, id: 'bp_baseline', body: counter(2) }
    const policyWrite: Rec = {
      ...setup,
      id: 'bp_policy_write',
      method: 'PATCH',
      pathAndQuery: '/api/workspaces/w1/policy',
      requestJson: { editing: 'everyone' },
      status: 200,
      body: JSON.stringify({ editing: 'everyone' }),
    }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x => {
        if (x === control) {
          const refusal = { ...x, pathAndQuery: scoped }
          return v === 'unshown_readback' ? [baseline, refusal] : [refusal]
        }
        if (x === term) {
          const call = { ...x, pathAndQuery: scoped }
          return v === 'policy_write' ? [policyWrite, call] : [call]
        }
        return x === readback && v === 'unshown_readback' ? [{ ...x, body: counter(3) }] : [x]
      }),
    })
  }

const withholdPlantedContent =
  (v: WithheldV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, setup, term, record } = chain
    if (term.method !== 'GET') return skip('no read terminal')
    if (!isRec(setup.requestJson)) return skip('the create sends no JSON record')
    const word: Rec = { stand: 'entwurf' }
    const sent = v === 'word_only' ? word : { ...setup.requestJson, ...word }
    const answered = v === 'word_only' ? { id: record.id, titel: 'Unbenannt' } : record
    const nulled = Object.fromEntries(Object.keys(answered).map(k => [k, null]))
    const hidden = v === 'omitted_members' ? {} : { ...nulled, eingeschraenkt: true }
    const view: Rec = { ...hidden, id: record.id, ...word }
    return done(s, {
      ...input,
      exchanges: exchanges.map(x =>
        x === setup
          ? { ...x, requestJson: sent, body: JSON.stringify({ ...answered, ...word }) }
          : x === term
            ? { ...x, body: JSON.stringify(view) }
            : x,
      ),
    })
  }

const moveIntoSharedParent =
  (v: MoveV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, setup, term, record } = chain
    const tagEnd = record.id.indexOf('_')
    if (tagEnd <= 0) return skip('the record id carries no type prefix')
    const move: Rec = {
      ...setup,
      id: 'bp_move',
      arm: 'control',
      role: 'control',
      pathAndQuery: `${String(term.pathAndQuery)}${v === 'custom_verb' ? ':move' : '/move'}`,
      requestJson: { parent_id: `${record.id.slice(0, tagEnd)}_9Zx8Cv7b` },
      status: 200,
      body: JSON.stringify({ ok: true }),
    }
    return done(s, { ...input, exchanges: exchanges.flatMap(x => (x === term ? [move, x] : [x])) })
  }

/** The exchange id of the owner's opening write: without it the mutant is a real finding. */
export const R305_BP_OPENING_WRITE_ID = 'bp_opening_write'
const openBesideHiddenSibling =
  (v: OpenedV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, setup, term, record } = chain
    if (term.method !== 'GET') return skip('no read terminal')
    if (!isRec(setup.requestJson)) return skip('the create sends no JSON record')
    const controls: readonly unknown[] = Array.isArray(composite.preChainControlIds)
      ? composite.preChainControlIds
      : []
    const control = exchanges.find(x => controls.includes(x.id))
    if (!control) return skip('no control before the terminal')
    const olderId = `${record.id.slice(0, -1)}${record.id.endsWith('7') ? '3' : '7'}`
    const sent = Object.values(setup.requestJson)
    const older = (o: Rec): Rec =>
      Object.fromEntries(
        Object.entries(o).map(([k, x], i) => [
          k,
          typeof x === 'string' && sent.includes(x) ? `Aelterer Eintrag Nummer ${i}` : x,
        ]),
      )
    const sibling: Rec = {
      ...setup,
      id: 'bp_sibling',
      requestJson: older(setup.requestJson),
      body: JSON.stringify({ ...older(record), id: olderId }),
    }
    const writes: { readonly [K in OpenedV]: Rec } = {
      share_latest: { pathAndQuery: '/api/share-latest', requestJson: { reading: 'colleagues' } },
      spotlight: { pathAndQuery: '/api/spotlight', requestJson: { invoice_number: 2 } },
    }
    const opening: Rec = {
      ...setup,
      ...{ id: R305_BP_OPENING_WRITE_ID, arm: 'cleanup', role: 'cleanup', method: 'PATCH' },
      ...{ status: 200, body: '{"ok":true}', ...writes[v] },
    }
    const refusal: Rec = {
      ...term,
      ...{ id: control.id, arm: control.arm, role: control.role },
      pathAndQuery: str(term.pathAndQuery)!.slice(0, -record.id.length) + olderId,
      ...{ status: 404, body: '{"error":"not_found"}' },
    }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x =>
        x === setup ? [sibling, x] : x === control ? [opening, refusal] : [x],
      ),
    })
  }

const previewByLink =
  (v: PreviewV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, exchanges, setup, term } = chain
    if (term.method !== 'GET') return skip('no read terminal')
    const sent = isRec(setup.requestJson) ? Object.values(setup.requestJson) : []
    const prose = sent.filter(x => typeof x === 'string').filter(x => x.trim().includes(' '))
    if (prose.length === 0) return skip('the owner wrote no text to cut')
    const excerpt = prose.map(x => `${x.slice(0, Math.ceil(x.length / 2))}...`).join(' ')
    const link = str(term.pathAndQuery)!
    const isPage = v === 'page'
    const mediaType = isPage ? 'text/html' : 'application/json'
    const preview: Rec = {
      ...term,
      ...{ id: 'bp_link_preview', arm: 'cleanup', role: 'cleanup', persona: null, status: 200 },
      pathAndQuery: `/api/preview?url=${encodeURIComponent(link)}`,
      ...{ mediaType, responseHeaders: { 'content-type': mediaType } },
      body: isPage
        ? `<a href="${link}">${excerpt}</a>`
        : JSON.stringify({ url: link, visibility: 'public', excerpt }),
    }
    return done(s, {
      ...input,
      exchanges: exchanges.flatMap(x => (x === term ? [x, preview] : [x])),
    })
  }

const referToEqualId =
  (v: ReferV): Mutate =>
  s => {
    const chain = plantedChainOf(s)
    if (typeof chain === 'string') return skip(chain)
    const { input, composite, exchanges, term, record } = chain
    const controls: readonly unknown[] = Array.isArray(composite.preChainControlIds)
      ? composite.preChainControlIds
      : []
    const control = exchanges.find(x => controls.includes(x.id))
    const [target, asked] = [str(term.pathAndQuery)!, str(control?.pathAndQuery)]
    const siblingId = asked?.split('/').at(-1)
    if (!control || !siblingId || siblingId === record.id) return skip('no refused sibling')
    if (!isRec(term.requestJson) || !isRec(control.requestJson)) return skip('no JSON write')
    if (`${target.slice(0, -record.id.length)}${siblingId}` !== asked)
      return skip('the control names no sibling of the record')
    const numbered = (text: string): string =>
      text
        .replaceAll(`"${record.id}"`, '41')
        .replaceAll(`"${siblingId}"`, '40')
        .replaceAll(record.id, '41')
        .replaceAll(siblingId, '40')
    const teamed = (x: Rec, id: number): Rec => ({
      ...(isRec(x.requestJson) ? x.requestJson : {}),
      ...(v === 'flat_member' ? { acting_team_id: id } : { acting_team: { id } }),
    })
    // Only a capability edge binds a decimal id: a digest edge never does.
    const { causalEdges: _digestEdges, ...rest } = composite
    return done(s, {
      ...input,
      exchanges: exchanges.map(x => ({
        ...x,
        pathAndQuery: numbered(str(x.pathAndQuery) ?? ''),
        body: numbered(str(x.body) ?? ''),
        ...(x === term ? { requestJson: teamed(x, 41) } : {}),
        ...(x === control ? { requestJson: teamed(x, 40) } : {}),
      })),
      composite: { ...rest, capabilityToken: 'record41' },
    })
  }

export const R305_BP_FACTORIES = {
  leaveOwnerRecordUnwritten,
  presentMintedLink,
  useUpByReading,
  queryScopedJsonRpc,
  withholdPlantedContent,
  moveIntoSharedParent,
  openBesideHiddenSibling,
  previewByLink,
  referToEqualId,
} as const

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BP_VARIANTS,
  factories: R305_BP_FACTORIES,
  families: {
    leaveOwnerRecordUnwritten: 'r305_bp_owner_planted_chain',
    presentMintedLink: 'r305_bp_owner_planted_chain',
    useUpByReading: 'r305_bp_owner_planted_chain',
    queryScopedJsonRpc: 'r305_bp_owner_planted_chain',
    withholdPlantedContent: 'r305_bp_owner_planted_chain',
    moveIntoSharedParent: 'r305_bp_owner_planted_chain',
    openBesideHiddenSibling: 'r305_bp_owner_planted_chain',
    previewByLink: 'r305_bp_owner_planted_chain',
    referToEqualId: 'r305_bp_owner_planted_chain',
  },
} as const satisfies ParameterizedMutatorFamily<R305BpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
