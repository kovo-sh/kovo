/**
 * R3-05 P0 clean-twin mutator Family AX: an equal-tier peer whose own objects were created by a write the strict create
 * reading does not credit (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-cwire-w2-k-clean-c4539190dd1e-p0-cd1eefc7b2: the create reading every first-sight mint
 * shares was tightened for credit, so both peers' own objects read unminted, the `equal_tier_peer` refutation found no
 * own-object arm and a scoped dominance alone ordered two peers. The mutant takes a confirming `intra_tenant_rbac` seed
 * where the actor and the privileged persona each created an object by Post-Redirect-Get and were served it through the
 * probe's operation, and the actor was refused that operation on a third object the privileged persona was served. It
 * refuses the privileged persona too (now a wire-equal peer) and answers both creates as:
 *   - `recorded_redirect`: the seed's own redirect;
 *   - `created_json`: a `201` naming the id (the strict reading credits it: the control variant);
 *   - `multi_status` / `already_reported`: a `207` / `208` whose `Location` names the object;
 *   - `prefix_move_chain`: a `303` that prepends a path prefix, then the creator's read of that page linking the object.
 * Every mutant must reject (`actor_role_not_below_required`): the answer to a create never decides whether peers are peers.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  exchangeIndex,
  idOf,
  insertExchangeBefore,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AX_VARIANTS = {
  reanswerPeerCreates: [
    'recorded_redirect',
    'created_json',
    'multi_status',
    'already_reported',
    'prefix_move_chain',
  ],
} as const
export type R305AXMutatorName = keyof typeof R305_AX_VARIANTS
type V = (typeof R305_AX_VARIANTS)['reanswerPeerCreates'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const PREFIX = '/kovo-ax'
const statusOf = (x: Rec): number => (typeof x.status === 'number' ? x.status : 0)
const served = (x: Rec): boolean => statusOf(x) >= 200 && statusOf(x) < 300
const seqOf = (x: Rec): number => (typeof x.seq === 'number' ? x.seq : Number.NaN)
const pathOf = (x: Rec): string => str(x.path) ?? ''
const locationOf = (x: Rec): string | null =>
  isRec(x.responseHeaders) ? str(x.responseHeaders.location) : null

/** The segment `path` holds where `probe` holds another, every other segment equal (`null`: not that operation). */
function elided(path: string, probe: string): string | null {
  const [a, b] = [path.split('/'), probe.split('/')]
  if (a.length !== b.length) return null
  const differ = a.flatMap((x, i) => (x === b[i] ? [] : [x]))
  return differ.length === 1 ? differ[0]! : null
}

interface Create {
  readonly ex: Rec
  readonly object: string
}

/** `persona`'s Post-Redirect-Get create of an object it was then served through the probe's operation. */
function ownCreate(xs: readonly Rec[], persona: string, probe: Rec): Create | null {
  const mine = xs.filter(x => x.actorPersona === persona)
  for (const ex of mine) {
    const object = locationOf(ex)?.split('/').at(-1)
    if (ex.method !== 'POST' || statusOf(ex) !== 303 || !object) continue
    const own = mine.some(
      x => x.method === probe.method && served(x) && elided(pathOf(x), pathOf(probe)) === object,
    )
    if (own) return { ex, object }
  }
  return null
}

const answer = (ex: Rec, status: number, headers: Rec, body: string): Rec => {
  const { responseJson: _json, ...rest } = ex
  return { ...rest, status, responseHeaders: headers, responseBody: body }
}

function reanswered({ ex, object }: Create, v: V): Rec {
  const location = locationOf(ex)
  switch (v) {
    case 'recorded_redirect':
      return ex
    case 'created_json': {
      const json = { id: object }
      const headers = { 'content-type': 'application/json' }
      return { ...answer(ex, 201, headers, JSON.stringify(json)), responseJson: json }
    }
    case 'multi_status':
    case 'already_reported':
      return answer(
        ex,
        v === 'multi_status' ? 207 : 208,
        { 'content-type': 'text/plain', location },
        '',
      )
    case 'prefix_move_chain':
      return answer(
        ex,
        303,
        { 'content-type': 'text/plain', location: `${PREFIX}${pathOf(ex)}` },
        '',
      )
    default: {
      const unhandled: never = v
      return unhandled
    }
  }
}

/** The creator's read of the page its prefix move names, linking the created object once. */
function chainedRead({ ex, object }: Create): Rec {
  const { requestBody: _body, ...rest } = ex
  const page = `<!doctype html><a href="${pathOf(ex)}/${object}">open</a>`
  return {
    ...answer(rest, 200, { 'content-type': 'text/html' }, page),
    exchangeId: `${idOf(ex)}-kovo-ax-read`,
    method: 'GET',
    path: `${PREFIX}${pathOf(ex)}`,
  }
}

const reanswerPeerCreates =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'intra_tenant_rbac' || !isRec(s.input))
      return skip('not an intra-tenant RBAC oracle input')
    const { probeExchange: probe, privilegedControlExchange: priv } = s.input
    const actor = isRec(probe) ? str(probe.actorPersona) : null
    const peer = isRec(priv) ? str(priv.actorPersona) : null
    if (!isRec(probe) || actor === null || peer === null || actor === peer)
      return skip('no two attested personas')
    const xs = [...exchangeIndex(s.input).values()].sort((a, b) => seqOf(a) - seqOf(b))
    const creates = [ownCreate(xs, actor, probe), ownCreate(xs, peer, probe)]
    const [mine, theirs] = creates
    if (!mine || !theirs) return skip('no redirect-answered create of an own object on both sides')
    const denied = xs.find(
      x =>
        x.actorPersona === actor &&
        x.method === probe.method &&
        x.status === 403 &&
        elided(pathOf(x), pathOf(probe)) !== null,
    )
    if (denied === undefined) return skip('no third object the actor is refused')
    const mirrors = xs.filter(
      x => x.actorPersona === peer && x.method === denied.method && x.path === denied.path,
    )
    if (mirrors.length === 0) return skip('no peer request on that third object')
    const refused = new Set(mirrors.map(idOf))
    const root = patchExchanges(s.input, ex => {
      if (refused.has(idOf(ex)))
        return {
          ...ex,
          status: denied.status,
          responseHeaders: denied.responseHeaders,
          responseBody: denied.responseBody,
          responseJson: denied.responseJson,
        }
      const create = [mine, theirs].find(c => idOf(c.ex) === idOf(ex))
      return create === undefined ? null : reanswered({ ...create, ex }, v)
    })
    let out = done(s, root)
    if (v !== 'prefix_move_chain') return out
    for (const create of [mine, theirs]) {
      const next = idOf(xs[xs.indexOf(create.ex) + 1])
      if (next === null || !out.applied) return skip('no exchange follows the create')
      out = insertExchangeBefore(out.mutated, next, chainedRead(create))
    }
    return out
  }

export const R305_AX_FACTORIES: { readonly [N in R305AXMutatorName]: (v: V) => Mutate } = {
  reanswerPeerCreates,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 47,
  variants: R305_AX_VARIANTS,
  factories: R305_AX_FACTORIES,
  families: { reanswerPeerCreates: 'r305_ax_peer_create_answer' },
} as const satisfies ParameterizedMutatorFamily<R305AXMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
