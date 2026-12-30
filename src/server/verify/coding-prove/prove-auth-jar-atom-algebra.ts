/**
 * Pure wire-set algebra over one `kovo.jar()` instance's broker-projected credential atoms (`layer: verify`).
 *
 * The jar's cookie state is replayed hop by hop in jar order, keyed `(name, path)` as RFC 6265 stores it, so a cookie
 * credits a request only when its path reaches that request. Over `before -> ceremony (1..N hops) -> after`:
 *  - `before` rides only bootstrap cookies: minted on this jar by a hop that carried no vault value (e.g. a CSRF cookie);
 *  - a ceremony hop rides only what `before` rode, a cookie an earlier ceremony hop minted, or a bootstrap cookie whose
 *    path never reaches `before` (a `Path=/auth` challenge; one that does reach it and stayed home is unexplained);
 *  - `after` rides >= 1 strictly new ceremony-minted cookie, and nothing beyond those and what `before` rode.
 * Zero cookie-name wordlists; any other atom fails closed.
 */
import { cookiePathMatches } from '../../core/http/cookie-scope.ts'
import type {
  SetCookieTransition,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'

/** One `Set-Cookie` transition and the cookie path it stores or clears. */
export type JarCookieTransition = SetCookieTransition & { readonly path: string }

/** One jar request: its URL path and the atoms it presented. */
export interface JarWireRead {
  readonly requestPath: string
  readonly presented: readonly WireCredentialAtom[]
}

/** One recorded hop on the jar: its request, the Set-Cookie transitions it received, and vault custody. */
export interface JarWireHop extends JarWireRead {
  readonly transitions: readonly JarCookieTransition[]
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

/** Who minted a held cookie: a vault-free / vault-carrying hop before the ceremony, or a ceremony hop. */
type CookieSource = 'bootstrap' | 'vault_replay' | 'ceremony'

interface HeldCookie {
  readonly name: string
  readonly path: string
  readonly valueHmac: WireBindingHmac
  readonly source: CookieSource
}

/** The jar's live cookies by `(name, path)`. */
type JarSlots = Map<string, HeldCookie>

const atomKey = (a: WireCredentialAtom): string => `${a.carrier}\0${a.name}\0${a.valueHmac}`
const cookieKey = (name: string, valueHmac: string): string => `${name}\0${valueHmac}`

/** Apply one response's transitions in wire order (a cookie minted then cleared at one path is not held). */
function applyTransitions(jar: JarSlots, hop: JarWireHop, source: CookieSource): void {
  for (const t of hop.transitions) {
    const slot = `${t.name}\0${t.path}`
    if (t.kind === 'cleared') jar.delete(slot)
    else if (t.valueHmac.length > 0)
      jar.set(slot, { name: t.name, path: t.path, valueHmac: t.valueHmac, source })
  }
}

function replayPriorHops(priorHops: readonly JarWireHop[]): JarSlots {
  const jar: JarSlots = new Map()
  for (const hop of priorHops)
    applyTransitions(jar, hop, hop.vaultReplay ? 'vault_replay' : 'bootstrap')
  return jar
}

/** The held cookies atom `a` can be on a request to `requestPath` (same name and value, path reaching it). */
const heldFor = (jar: JarSlots, a: WireCredentialAtom, requestPath: string): HeldCookie[] =>
  a.carrier !== 'cookie'
    ? []
    : [...jar.values()].filter(
        c =>
          c.name === a.name &&
          c.valueHmac === a.valueHmac &&
          cookiePathMatches(requestPath, c.path),
      )

const firstStray = (jar: JarSlots, read: JarWireRead): WireCredentialAtom | null =>
  read.presented.find(
    a => !heldFor(jar, a, read.requestPath).some(c => c.source === 'bootstrap'),
  ) ?? null

/**
 * The first atom `read` presented that is NOT a bootstrap cookie of the jar after replaying `priorHops` (in jar order).
 * `null` = all bootstrap.
 */
export function firstNonBootstrapAtom(
  priorHops: readonly JarWireHop[],
  read: JarWireRead,
): WireCredentialAtom | null {
  return firstStray(replayPriorHops(priorHops), read)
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
  const jar = replayPriorHops(priorHops)
  const stray = firstStray(jar, before)
  if (stray) {
    return gap(
      'blocked_read_has_session',
      `beforeRead carried ${stray.carrier} "${stray.name}" not minted by a vault-free hop earlier on this jar`,
    )
  }
  applyTransitions(jar, before, 'bootstrap')
  const rodeBefore = new Set(before.presented.map(atomKey))
  // Every cookie value the jar was ever handed before the ceremony: re-issuing one is no new credential.
  const seen = new Set(
    [...priorHops, before].flatMap(hop =>
      hop.transitions.flatMap(t => (t.kind === 'minted' ? [cookieKey(t.name, t.valueHmac)] : [])),
    ),
  )
  for (const [i, hop] of ceremony.entries()) {
    const unexplained = hop.presented.find(
      a =>
        !rodeBefore.has(atomKey(a)) &&
        !heldFor(jar, a, hop.requestPath).some(
          c =>
            c.source === 'ceremony' ||
            (c.source === 'bootstrap' && !cookiePathMatches(before.requestPath, c.path)),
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
  const isNewMint = (c: HeldCookie): boolean =>
    c.source === 'ceremony' && !seen.has(cookieKey(c.name, c.valueHmac))
  if (![...jar.values()].some(isNewMint)) {
    return gap('probe_minted_no_credential', 'probe minted no strictly new Set-Cookie credential')
  }
  const fresh = after.presented.filter(a => !rodeBefore.has(atomKey(a)))
  if (fresh.some(a => a.carrier !== 'cookie')) {
    return gap('after_carries_non_probe_credential', 'afterRead carried a non-cookie credential')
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
      'afterRead carried a cookie neither pre-probe nor minted by probe',
    )
  }
  return { kind: 'attested', carriedMinted }
}
