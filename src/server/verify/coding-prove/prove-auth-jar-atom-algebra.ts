/**
 * Pure wire-set algebra over one `kovo.jar()` instance's broker-projected credential atoms (`layer: verify`).
 *
 * The jar's cookie state is replayed hop by hop in jar order, keyed `(name, path)` as RFC 6265 stores it, so a cookie
 * credits a request only when its path reaches that request. The bearer a `kovo.jar({ bearer })` holds is one more slot,
 * which reaches every hop of the jar. Over `before -> ceremony (1..N hops) -> after`:
 *  - `before` rides only bootstrap cookies: minted on this jar by a hop that carried no vault value (e.g. a CSRF cookie);
 *  - a ceremony hop rides only what `before` rode, a cookie an earlier ceremony hop minted, or a bootstrap cookie whose
 *    path never reaches `before` (a `Path=/auth` challenge; one that does reach it and stayed home is unexplained);
 *  - `after` rides >= 1 strictly new ceremony-minted cookie or bearer, and nothing beyond those and what `before` rode.
 * Zero cookie-name wordlists; any other atom fails closed.
 */
import { createHash } from 'node:crypto'
import { cookiePathMatches } from '../../core/http/cookie-scope.ts'
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'

/** One `Set-Cookie` transition and the cookie path it stores or clears. */
export type JarCookieTransition = SetCookieTransition & { readonly path: string }

/** The jar's JSON bearer a response minted, as the credential header atom of the next hop. */
export interface JarBearerTransition {
  readonly kind: 'bearer_minted'
  /** The lowercased name of the header it rides in. */
  readonly header: string
  readonly valueHmac: WireBindingHmac
}

/** One jar request: its URL path and the atoms it presented. */
export interface JarWireRead {
  readonly requestPath: string
  readonly presented: readonly WireCredentialAtom[]
}

/** One recorded hop on the jar: its request, the credential transitions it received, and vault custody. */
export interface JarWireHop extends JarWireRead {
  readonly transitions: readonly (JarCookieTransition | JarBearerTransition)[]
  /** True iff the hop carried a host-substituted vault value or a vault persona binding (a login replay). */
  readonly vaultReplay: boolean
}

/** The 1..N hops of one login ceremony, in jar order. */
export type JarCeremony<T> = readonly [T, ...T[]]

/** Closed set of atom-algebra gaps (a subset of `AuthJarTransitionGapReason`). */
export type JarAtomAlgebraGap =
  | 'blocked_read_has_session'
  | 'pre_probe_jar_not_credential_free'
  | 'probe_minted_no_credential'
  | 'after_missing_probe_credential'
  | 'after_carries_non_probe_credential'

export type JarAtomAlgebraSeal =
  | { readonly kind: 'attested'; readonly carriedMinted: readonly WireCredentialAtom[] }
  | { readonly kind: 'unattested'; readonly reason: JarAtomAlgebraGap; readonly detail: string }

/** Who minted a held credential: a vault-free / vault-carrying hop before the ceremony, or a ceremony hop. */
type CredentialSource = 'bootstrap' | 'vault_replay' | 'ceremony'

type HeldCredential = {
  readonly valueHmac: WireBindingHmac
  readonly source: CredentialSource
} & (
  | { readonly carrier: 'cookie'; readonly name: string; readonly path: string }
  | { readonly carrier: 'bearer'; readonly header: string }
)

/** The jar's live cookies by `(name, path)`, and its one bearer. */
type JarSlots = Map<string, HeldCredential>

const BEARER_SLOT = 'bearer'

const atomKey = (a: WireCredentialAtom): string => `${a.carrier}\0${a.name}\0${a.valueHmac}`
const heldKey = (c: HeldCredential): string =>
  c.carrier === 'cookie' ? `${c.name}\0${c.valueHmac}` : `\0${BEARER_SLOT}\0${c.valueHmac}`
/** Whether a held credential is sent on a request to `requestPath`. */
const reaches = (c: HeldCredential, requestPath: string): boolean =>
  c.carrier === 'bearer' || cookiePathMatches(requestPath, c.path)
/** Whether atom `a` is the held credential `c` on its own carrier. */
const isAtomOf = (a: WireCredentialAtom, c: HeldCredential): boolean =>
  a.valueHmac === c.valueHmac &&
  (c.carrier === 'cookie'
    ? a.carrier === 'cookie' && a.name === c.name
    : a.carrier === 'header' && a.name === c.header)

/** One digest of the credential atoms a request presented: equal exactly when two requests presented the same ones. */
export function wireAtomsFingerprint(atoms: readonly WireCredentialAtom[]): string {
  const key = atoms
    .map(a => `${a.carrier}:${a.name}:${a.valueHmac}`)
    .sort()
    .join('\0')
  return `wire-atoms:${createHash('sha256').update(key).digest('hex').slice(0, 32)}`
}

/** Apply one response's transitions in wire order (a cookie minted then cleared at one path is not held). */
function applyTransitions(
  jar: JarSlots,
  hop: JarWireHop,
  source: CredentialSource,
  onHeld: (c: HeldCredential) => void = () => undefined,
): void {
  const hold = (slot: string, c: HeldCredential): void => {
    jar.set(slot, c)
    onHeld(c)
  }
  for (const t of hop.transitions) {
    if (t.kind === 'bearer_minted') {
      hold(BEARER_SLOT, { carrier: 'bearer', header: t.header, valueHmac: t.valueHmac, source })
      continue
    }
    const slot = `${t.name}\0${t.path}`
    if (t.kind === 'cleared') jar.delete(slot)
    else if (t.valueHmac.length > 0)
      hold(slot, {
        ...{ carrier: 'cookie', name: t.name, path: t.path, valueHmac: t.valueHmac, source },
      })
  }
}

function replayPriorHops(
  priorHops: readonly JarWireHop[],
  onHeld?: (c: HeldCredential) => void,
): JarSlots {
  const jar: JarSlots = new Map()
  for (const hop of priorHops)
    applyTransitions(jar, hop, hop.vaultReplay ? 'vault_replay' : 'bootstrap', onHeld)
  return jar
}

/** The held credentials atom `a` can be on a request to `requestPath` (same carrier, name and value, reaching it). */
const heldFor = (jar: JarSlots, a: WireCredentialAtom, requestPath: string): HeldCredential[] =>
  [...jar.values()].filter(c => isAtomOf(a, c) && reaches(c, requestPath))

/**
 * The first atom `read` presented that is NOT a bootstrap credential of the jar after replaying `priorHops` (in jar order).
 * `null` = all bootstrap.
 */
export function firstNonBootstrapAtom(
  priorHops: readonly JarWireHop[],
  read: JarWireRead,
): WireCredentialAtom | null {
  const jar = replayPriorHops(priorHops)
  const isBootstrap = (a: WireCredentialAtom): boolean =>
    heldFor(jar, a, read.requestPath).some(c => c.source === 'bootstrap')
  return read.presented.find(a => !isBootstrap(a)) ?? null
}

/** Seal `before -> ceremony -> after` on one jar; `priorHops` are the jar hops strictly before `before`. */
export function sealJarAtomAlgebra(input: {
  readonly priorHops: readonly JarWireHop[]
  readonly before: JarWireHop
  readonly ceremony: JarCeremony<JarWireHop>
  readonly after: JarWireRead
}): JarAtomAlgebraSeal {
  const { priorHops, before, ceremony, after } = input
  const gap = (reason: JarAtomAlgebraGap, detail: string): JarAtomAlgebraSeal => ({
    kind: 'unattested',
    reason,
    detail,
  })
  const stray = firstNonBootstrapAtom(priorHops, before)
  if (stray) {
    return gap(
      'blocked_read_has_session',
      `beforeRead carried ${stray.carrier} "${stray.name}" not minted by a vault-free hop earlier on this jar`,
    )
  }
  // Every value the jar was ever handed before the ceremony: re-issuing one is no new credential.
  const seen = new Set<string>()
  const jar = replayPriorHops([...priorHops, before], c => seen.add(heldKey(c)))
  const rodeBefore = new Set(before.presented.map(atomKey))
  for (const [i, hop] of ceremony.entries()) {
    const unexplained = hop.presented.find(
      a =>
        !rodeBefore.has(atomKey(a)) &&
        !heldFor(jar, a, hop.requestPath).some(
          c =>
            c.source === 'ceremony' ||
            (c.source === 'bootstrap' && !reaches(c, before.requestPath)),
        ),
    )
    if (unexplained) {
      return gap(
        'pre_probe_jar_not_credential_free',
        `ceremony hop ${i + 1}/${ceremony.length} carried ${unexplained.carrier} "${unexplained.name}" that neither ` +
          'rode beforeRead, nor was minted by an earlier ceremony hop, nor is a vault-free cookie scoped away from it',
      )
    }
    applyTransitions(jar, hop, 'ceremony')
  }
  const isNewMint = (c: HeldCredential): boolean => c.source === 'ceremony' && !seen.has(heldKey(c))
  if (![...jar.values()].some(isNewMint)) {
    return gap(
      'probe_minted_no_credential',
      'probe minted no strictly new Set-Cookie or bearer credential',
    )
  }
  const fresh = after.presented.filter(a => !rodeBefore.has(atomKey(a)))
  if (fresh.some(a => a.carrier !== 'cookie' && heldFor(jar, a, after.requestPath).length === 0)) {
    return gap(
      'after_carries_non_probe_credential',
      'afterRead carried a non-cookie credential the jar does not hold',
    )
  }
  const carriedMinted = fresh.filter(a => heldFor(jar, a, after.requestPath).some(isNewMint))
  if (carriedMinted.length === 0) {
    return gap(
      'after_missing_probe_credential',
      'afterRead did not carry any credential minted by probe',
    )
  }
  if (carriedMinted.length !== fresh.length) {
    return gap(
      'after_carries_non_probe_credential',
      'afterRead carried a credential neither pre-probe nor minted by probe',
    )
  }
  return { kind: 'attested', carriedMinted }
}
