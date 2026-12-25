/**
 * Physical ceiling of one in-memory outbound request body, re-exported by the `src/server/run-safety-budgets.ts` facade.
 * `core/http/multipart-rfc2046.ts` bounds the framed multipart bytes with it and `PROVE_SCRIPT_IO_BUDGETS` bounds a
 * script's decoded body with the same value. Past it a request fails closed before any wire write, never truncated.
 */
export const REQUEST_BODY_MAX_BYTES = 1024 * 1024
