/**
 * The findings of `runData` under Zero-Data-Retention. `kovo runs export`, `kovo mcp` and the dashboard print them, so with
 * `KOVO_ZDR_MODE` they leave the server under the same policy as every report download. Without it they stay as stored: the
 * secrets of the run were taken out when they were written.
 */
import { redactExportJson } from '../../core/redact/redact-export.ts'
import { isZdrModeEnabled } from '../../redact.ts'
import type { Store } from '../../store.ts'
import { loadExportRedactionPolicy } from '../export/export-redaction-policy.ts'

// @syntactic-regex: rfc RFC 9562 §4 / FIPS 180-4 — a UUID or a SHA-256 digest in hex, as the host makes them
const HOST_ID = /^(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{64})$/

/**
 * What the host made itself: ids and digests, which join the rows, and times. Their digits can look like a card number.
 * A patch is code that must stay the code that was checked; the exports leave out one that holds personal data.
 */
const isHostMade = (key: string, value: unknown): boolean =>
  (typeof value === 'string' && HOST_ID.test(value)) ||
  (Array.isArray(value) && value.every(v => typeof v === 'string' && HOST_ID.test(v))) ||
  (typeof value === 'number' && key.endsWith('At')) ||
  key === 'patchProposals'

/** `parts`: the parts of the run detail that hold text of its findings or their requests. */
export function findingTextOf<T extends object>(
  store: Store,
  run: { readonly id: string; readonly projectId: string },
  parts: T,
): T {
  if (!isZdrModeEnabled()) return parts
  const policy = loadExportRedactionPolicy(store, run, {
    zdr: true,
    extraSecrets: [],
    context: 'run findings',
  })
  return redactExportJson(parts, policy, (key, value) =>
    isHostMade(key, value) ? { value } : 'walk',
  )
}
