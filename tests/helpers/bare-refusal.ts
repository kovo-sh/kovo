/**
 * A lab answer without the host `detail` of its refusals: for a test about WHICH reason a lab refuses with. What the
 * detail says, and that it reaches the prove host, is `prove-fork-checkout-unattested-breaker.test.ts`'s to pin.
 */
export function bareRefusal(answer: unknown): unknown {
  if (Array.isArray(answer)) return answer.map(bareRefusal)
  if (typeof answer !== 'object' || answer === null) return answer
  if (!('kind' in answer) || answer.kind !== 'unavailable' || !('detail' in answer)) return answer
  const { detail: _, ...refusal } = answer
  return refusal
}
