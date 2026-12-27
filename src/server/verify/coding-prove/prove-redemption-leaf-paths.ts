/**
 * Wire-derived `credential_redemption` leaf paths (`layer: verify`, pure): the redemption request leaf carrying the
 * redeemed secret (`secretLeafPath`) and the redemption response leaf carrying the minted credential
 * (`credentialPath`), read off the round's own recorded arms instead of trusting a script-typed path.
 *
 *   secretLeafPath = the ONE redeem request leaf whose value is a string leaf of the leakWrite response
 *                    (`leakWrite.res ∩ redeem.req`);
 *   credentialPath = the ONE redeem response leaf whose value the probe request carries (`redeem.res ∩ probe.req`).
 *
 * Only string leaves of at least the kernel's `MIN_REDEEMED_SECRET_CHARS` take part (a shorter value is no secret the
 * kernel would accept). A declared param (`kovo.bind({ params })` / `--args`) names the leaf itself and is passed
 * through unchanged (the script's ID resolution; the kernel re-reads it and judges); an absent one is derived. Zero or
 * several candidate leaves refuse with the candidates named (fail closed, never "the first match wins"). Leaves are
 * read off the raw wire bodies: a JSON or form body with a repeated key has no single reading and yields no candidate.
 * The kernel still judges every leaf.
 *
 * The same wire reading names the untagged redemption LINEAGE of a tag-free `kovo.diff` round
 * ({@link redemptionLineageOf}), rooted at the bound own-credential `ownProbe` (the round's `control`):
 *
 *   ownRedeem = the ONE credential-free exchange whose response serves a value the `ownProbe` request presents;
 *   leakWrite = the ONE authenticated exchange whose response serves a value `ownRedeem` presents AND another value
 *               the ONE `redeem` presents, where
 *   redeem    = a credential-free exchange (not `ownRedeem`) that presents that other value and is served a value back.
 *
 * Only untagged exchanges recorded before `ownProbe` are candidates; zero or several candidates refuse with their
 * exchange ids named (fail closed). The kernel re-judges every arm (anonymity, order, leak, twin operation).
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasDuplicateJsonKey } from '../../core/ports/recorded-exchange.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import {
  fingerprint,
  principal,
  requestCarries,
} from '../../kernel/oracles/protocol-state-helpers.ts'
import type { ProtocolReadArm } from '../../kernel/oracles/protocol-state.ts'
import { MIN_REDEEMED_SECRET_CHARS } from '../../kernel/oracles/protocol-state-reauth.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** A `credential_redemption` leaf-path param. */
type RedemptionPathParam = 'secretLeafPath' | 'credentialPath'

/** Why a leaf path could not be derived from the wire. */
type RedemptionPathRefusal = 'no_wire_candidate' | 'ambiguous_wire_candidates'

/** Both leaf paths, or the first param the wire cannot name exactly one leaf for. */
export type RedemptionLeafPaths =
  | {
      readonly kind: 'resolved'
      readonly secretLeafPath: readonly string[]
      readonly credentialPath: readonly string[]
    }
  | {
      readonly kind: 'refused'
      readonly param: RedemptionPathParam
      readonly refusal: RedemptionPathRefusal
      readonly candidates: readonly (readonly string[])[]
    }

/** The arms the derivation reads (recorded exchanges; the probe also as its kernel arm, headers included). */
interface RedemptionPathArms {
  readonly leakWrite: RecordedProveExchange
  readonly redeem: RecordedProveExchange
  readonly probe: ProtocolReadArm
  /** Declared params (`[]` = absent). */
  readonly declaredSecretLeafPath: readonly string[]
  readonly declaredCredentialPath: readonly string[]
}

interface Leaf {
  readonly path: readonly string[]
  readonly value: string
}

/** Every own-property string leaf of a decoded JSON value, with its path (array indices as segments). */
function stringLeaves(root: unknown): Leaf[] {
  const out: Leaf[] = []
  const stack: (readonly [unknown, readonly string[]])[] = [[root, []]]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const [node, path] = next
    if (typeof node === 'string') {
      if (path.length > 0) out.push({ path, value: node })
    } else if (node !== null && typeof node === 'object') {
      for (const [k, v] of Object.entries(node)) stack.push([v, [...path, k]])
    }
  }
  return out
}

/** The string leaves of a raw JSON wire body; a repeated key has no single reading and yields none. */
function jsonBodyLeaves(raw: string): Leaf[] {
  if (hasDuplicateJsonKey(raw)) return []
  return stringLeaves(safeJsonParse<unknown>(raw, undefined))
}

/** The redeem request's raw wire body: its JSON reading, else its unique form reading (a repeated key has none). */
function requestLeaves(ex: RecordedProveExchange): Leaf[] {
  const body = ex.requestBody ?? ''
  if (body.trim() === '') return []
  if (safeJsonParse<unknown>(body, undefined) !== undefined) return jsonBodyLeaves(body)
  const plane = parseDecodedFormUrlEncodedPlane(body)
  if (plane.kind !== 'unique') return []
  return [...plane.values].map(([k, v]) => ({ path: [k], value: v }))
}

const secretSized = (l: Leaf): boolean => l.value.length >= MIN_REDEEMED_SECRET_CHARS

const pathKey = (p: readonly string[]): string => JSON.stringify(p)

/** The distinct paths of `leaves`, in a deterministic (path-sorted) order. */
function distinctPaths(leaves: readonly Leaf[]): (readonly string[])[] {
  const byKey = new Map(leaves.map(l => [pathKey(l.path), l.path] as const))
  return [...byKey.keys()].sort().map(k => byKey.get(k)!)
}

/** The candidate leaf paths of each param, as read off the wire. */
function redemptionPathCandidates(
  arms: Pick<RedemptionPathArms, 'leakWrite' | 'redeem' | 'probe'>,
): Readonly<Record<RedemptionPathParam, readonly (readonly string[])[]>> {
  const leaked = new Set(jsonBodyLeaves(arms.leakWrite.responseBody).map(l => l.value))
  const secrets = requestLeaves(arms.redeem).filter(l => secretSized(l) && leaked.has(l.value))
  const minted = jsonBodyLeaves(arms.redeem.responseBody).filter(
    l => secretSized(l) && requestCarries(arms.probe, l.value),
  )
  return { secretLeafPath: distinctPaths(secrets), credentialPath: distinctPaths(minted) }
}

/** Resolve both leaf paths (module doc): a declared param as-is, else the ONE wire candidate. */
export function redemptionLeafPathsOf(arms: RedemptionPathArms): RedemptionLeafPaths {
  const candidates = redemptionPathCandidates(arms)
  const secret = resolvePath(
    'secretLeafPath',
    arms.declaredSecretLeafPath,
    candidates.secretLeafPath,
  )
  if (secret.kind === 'refused') return secret
  const credential = resolvePath(
    'credentialPath',
    arms.declaredCredentialPath,
    candidates.credentialPath,
  )
  if (credential.kind === 'refused') return credential
  return { kind: 'resolved', secretLeafPath: secret.path, credentialPath: credential.path }
}

/** One param: declared as-is, else its ONE wire candidate, else refused with the candidates named. */
function resolvePath(
  param: RedemptionPathParam,
  declared: readonly string[],
  found: readonly (readonly string[])[],
):
  | { readonly kind: 'path'; readonly path: readonly string[] }
  | Extract<RedemptionLeafPaths, { kind: 'refused' }> {
  if (declared.length > 0) return { kind: 'path', path: declared }
  if (found.length === 1) return { kind: 'path', path: found[0]! }
  const refusal = found.length === 0 ? 'no_wire_candidate' : 'ambiguous_wire_candidates'
  return { kind: 'refused', param, refusal, candidates: found }
}

/** The settlement hint of a refused derivation (leaf paths only, never values). */
export function redemptionPathGap(r: Extract<RedemptionLeafPaths, { kind: 'refused' }>): string {
  const source =
    r.param === 'secretLeafPath'
      ? 'redeem request leaf whose value the leakWrite response served'
      : 'redeem response leaf whose value the probe request presents'
  const listed = r.candidates.map(p => `/${p.join('/')}`).join(', ')
  return r.refusal === 'no_wire_candidate'
    ? `credential_redemption ${r.param}: no ${source} (>= ${MIN_REDEEMED_SECRET_CHARS} chars) is on the wire; ` +
        `send the redemption with the leaked value, or name the leaf via kovo.probe(fn, { params: { ${r.param} } })`
    : `credential_redemption ${r.param}: ${r.candidates.length} leaves are each a ${source} (${listed}); ` +
        `name the one leaf via kovo.probe(fn, { params: { ${r.param} } })`
}

/**
 * The redeemed secret VALUE `redeem` sends at its secret leaf: the declared `secretLeafPath`, else the ONE wire
 * candidate path (the same derivation as {@link redemptionLeafPathsOf}); `null` when no single leaf resolves. The
 * host's `wrongSecretControl` twin swaps exactly this value (`prove-protocol-state-diff-synthesis.ts`).
 */
export function redeemedSecretOf(
  leakWrite: RecordedProveExchange,
  redeem: RecordedProveExchange,
  declaredSecretLeafPath: readonly string[],
): string | null {
  const leaked = new Set(jsonBodyLeaves(leakWrite.responseBody).map(l => l.value))
  const leaves = requestLeaves(redeem)
  const found = distinctPaths(leaves.filter(l => secretSized(l) && leaked.has(l.value)))
  const path = resolvePath('secretLeafPath', declaredSecretLeafPath, found)
  if (path.kind === 'refused') return null
  const at = leaves.filter(l => pathKey(l.path) === pathKey(path.path) && secretSized(l))
  return at.length === 1 ? at[0]!.value : null
}

/** The `credential_redemption` roles a tag-free round leaves to {@link redemptionLineageOf}. */
export const REDEMPTION_LINEAGE_ROLES = ['leakWrite', 'redeem', 'ownRedeem'] as const
export type RedemptionLineageRole = (typeof REDEMPTION_LINEAGE_ROLES)[number]

/** The derived lineage receipts, or the first role the wire cannot name exactly one exchange for. */
export type RedemptionLineage<E extends RecordedProveExchange> =
  | {
      readonly kind: 'derived'
      readonly leakWrite: E
      readonly redeem: E
      readonly ownRedeem: E
    }
  | {
      readonly kind: 'refused'
      readonly role: RedemptionLineageRole
      readonly refusal: RedemptionPathRefusal
      readonly candidates: readonly string[]
    }

/** The distinct exchanges of `xs` in recorded order. */
const distinctExchanges = <E extends RecordedProveExchange>(xs: readonly E[]): E[] =>
  [...new Set(xs)].sort((a, b) => a.seq - b.seq)

function lineageRefusal<E extends RecordedProveExchange>(
  role: RedemptionLineageRole,
  found: readonly E[],
): Extract<RedemptionLineage<E>, { kind: 'refused' }> {
  const refusal = found.length === 0 ? 'no_wire_candidate' : 'ambiguous_wire_candidates'
  return { kind: 'refused', role, refusal, candidates: found.map(e => e.exchangeId) }
}

/** Derive the untagged lineage of a round whose bound own-credential probe is `ownProbe` (module doc). */
export function redemptionLineageOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  ownProbe: E,
  armOf: (ex: E) => ProtocolReadArm,
): RedemptionLineage<E> {
  const earlier = exchanges.filter(e => e.roleTag === undefined && e.seq < ownProbe.seq)
  const arms = new Map(earlier.map(e => [e, armOf(e)] as const))
  const served = new Map(
    earlier.map(e => [
      e,
      jsonBodyLeaves(e.responseBody)
        .filter(secretSized)
        .map(l => l.value),
    ]),
  )
  const carries = (e: E, v: string): boolean => requestCarries(arms.get(e)!, v)
  const anonymous = earlier.filter(e => !principal(arms.get(e)!) && !fingerprint(arms.get(e)!))
  const probeArm = armOf(ownProbe)
  const owns = anonymous.filter(e => served.get(e)!.some(v => requestCarries(probeArm, v)))
  if (owns.length !== 1) return lineageRefusal('ownRedeem', owns)
  const own = owns[0]!
  const pairs: (readonly [E, E])[] = []
  for (const w of earlier) {
    if (w.seq >= own.seq || !principal(arms.get(w)!)) continue
    const leaked = served.get(w)!
    if (!leaked.some(v => carries(own, v))) continue
    const foreign = leaked.filter(v => !carries(own, v))
    for (const x of anonymous) {
      if (x === own || x.seq <= w.seq || served.get(x)!.length === 0) continue
      if (foreign.some(v => carries(x, v))) pairs.push([w, x])
    }
  }
  const writes = distinctExchanges(pairs.map(([w]) => w))
  if (writes.length !== 1) return lineageRefusal('leakWrite', writes)
  const redeems = distinctExchanges(pairs.map(([, x]) => x))
  if (redeems.length !== 1) return lineageRefusal('redeem', redeems)
  return { kind: 'derived', leakWrite: writes[0]!, redeem: redeems[0]!, ownRedeem: own }
}

/** The settlement hint of a refused lineage (exchange ids only, never values). */
export function redemptionLineageGap(
  r: Extract<RedemptionLineage<RecordedProveExchange>, { kind: 'refused' }>,
): string {
  const listed = r.candidates.length === 0 ? '' : ` (${r.candidates.join(', ')})`
  const found =
    r.refusal === 'no_wire_candidate'
      ? 'no untagged exchange before the own-credential control fits it'
      : `${r.candidates.length} untagged exchanges fit it${listed}`
  return (
    `credential_redemption ${r.role}: ${found} on the wire; send exactly one leak write, one leaked-secret ` +
    `redemption and one own-secret redemption before kovo.probe, or send the arm as kovo.control('${r.role}', fn)`
  )
}
