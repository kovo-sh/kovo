/**
 * Non-AuthZ proof diagnostic ceilings (split from `run-safety-budgets.ts`).
 *
 * Proof-script diagnostic: the response body preview a `kovo.adopt` refusal of a non-2xx / non-JSON source
 * carries (`adopt_unusable_response`). Never silent: the refusal states the full body length beside the clipped preview (`first N of M chars`).
 */
export const ADOPT_RESPONSE_SNIPPET_MAX_CHARS = 160
