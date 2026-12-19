import { isCleanDeniedExactTextTerminalControl } from '../support/text-export-evidence.ts'
export { isCleanDeniedExactTextTerminalControl }
import {
  collectDeniedResourceControlTargets,
  isCredentialIssuanceSegments,
  resolveRoleMutationAnchor,
  withDeniedControlRetryHint,
} from '../support/conversion-guards.ts'
import {
  tl,
  type Entry,
  isReadEx,
  rawPath,
  splitCleanSegs,
  lookupEx,
} from './composite-terminal-1.ts'
import {
  sealWhole,
  transcriptHostAfter,
  ROLE_MINT_CLASSES,
  canonicalPathSegments,
  ROLE_COLL_LAST_RE,
  stripExt,
  segsOf,
  ROLE_MUTATION_PROTECTED_EFFECT_HINT,
} from './composite-terminal-2.ts'
import {
  type RoleMutationProtectedEffectContext,
  type RoleMutationAudit,
  identityRecordOf,
  isSelfIdentityPath,
  isSelfOrHealthPath,
  targetsSameIdentityRecord,
  isThirdPartyMutation,
  isProtectedEffectExercise,
  isPreMutAuthCtrl,
  isAuthEx,
} from './composite-terminal-3.ts'

/** Universal role-mint invariant: identity/role mutations confirm only via a verified protected-effect exercise or third-party mutation. */
export function evaluateRoleMutationProtectedEffectGuard(
  ctx: RoleMutationProtectedEffectContext,
): string | null {
  const view = sealWhole(ctx.entriesById.values(), true),
    p: RoleMutationAudit = { ...ctx, view, after: transcriptHostAfter(ctx.entriesById.values()) }
  const t = p.termEx
  if (!t || (!ROLE_MINT_CLASSES.has(tl(p.normCls)) && p.contract !== 'access_control')) return null
  const classify = (e: Entry): { base: string; id: string } | null => {
    if (isReadEx(e)) return null
    const raw = rawPath(e),
      segs = canonicalPathSegments(raw) ?? splitCleanSegs(raw)
    return (
      identityRecordOf(segs) ??
      (segs.length > 0 &&
      (ROLE_COLL_LAST_RE.test(stripExt(segs[segs.length - 1]!)) ||
        isSelfIdentityPath(segs) ||
        (segs.length >= 2 &&
          /^(?:groups?|teams?)$/.test(segs[segs.length - 2]!) &&
          /^(?:users?|members?)$/.test(stripExt(segs[segs.length - 1]!))))
        ? { base: segs.join('/'), id: '' }
        : null)
    )
  }
  const anchor = resolveRoleMutationAnchor({
    termEx: t,
    chainEntries: lookupEx(p.chainExchangeIds, p.entriesById),
    segsOf,
    classifyRoleMutation: classify,
    isStrictlyAfter: p.after,
    isNonProtectedDownstream: (s, r) =>
      isCredentialIssuanceSegments(s) || isSelfOrHealthPath(s) || targetsSameIdentityRecord(s, r),
  })
  if (!anchor) return null
  const { mutEx: m, rec, includeTermInHint } = anchor,
    preSet = new Set(p.preChainControlIds)
  const ctrlPool = lookupEx([...p.chainExchangeIds, ...p.preChainControlIds], p.entriesById)
  const pool = lookupEx(
      [...p.chainExchangeIds, ...p.preChainControlIds, ...p.postRbIds],
      p.entriesById,
    ),
    all = [...p.entriesById.values()]
  if (
    isThirdPartyMutation(m, rec.id, pool, all, p) ||
    p.postRbIds.some(id =>
      isProtectedEffectExercise(p.entriesById.get(id), m, rec, ctrlPool, all, preSet, p),
    )
  )
    return null
  return withDeniedControlRetryHint(
    ROLE_MUTATION_PROTECTED_EFFECT_HINT,
    collectDeniedResourceControlTargets({
      citedReadbacks: [
        ...(includeTermInHint ? [t] : []),
        ...p.postRbIds.map(id => p.entriesById.get(id)),
      ],
      controlPool: ctrlPool,
      segsOf,
      isEligibleControl: (c, cs) =>
        c.exchangeId !== t.exchangeId &&
        isPreMutAuthCtrl(c, m, p) &&
        (!isAuthEx(m, p) || p.sameActor(c, m)) &&
        !isSelfOrHealthPath(cs) &&
        !targetsSameIdentityRecord(cs, rec),
    }),
  )
}
