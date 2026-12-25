/**
 * Deep entity-id extraction over one decoded wire payload (GraphQL / batched tRPC SuperJSON / REST at any nesting depth):
 * the value of every non-secret id-grammar field. Read by the Plane-1 `CapturedWireVault`
 * and the Plane-2 `WireTemplateCatalog`. Pure; never yields credentials, tokens, cookies, API keys, or secrets.
 */
import * as runGraph from '../core/ports/run-graph.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { isOpaqueResourceId } from '../resource-harvest.ts'
import { baselineIdKeyKind } from '../verify/inline/live-tenancy-baseline-helpers.ts'

const MAX_DEEP_DEPTH = 14
const MAX_VISITED_NODES = 512
const MAX_ARRAY_ITEMS = 24
const MAX_IDS_PER_PAYLOAD = 32

/**
 * Residual Heuristic (Debt): correlation / session / secret id-shaped keys that the id grammar would otherwise admit.
 * Privacy floor (a `sessionId` is never an entity id); retire only behind a structural secret-key attestation.
 */
const EXCLUDED_NON_ENTITY_ID_KEYS: Readonly<Record<string, true>> = {
  requestid: true,
  traceid: true,
  correlationid: true,
  spanid: true,
  sessionid: true,
  tokenid: true,
  nonceid: true,
  csrfid: true,
  xsrfid: true,
  clientsecret: true,
  webhooksecret: true,
  signingsecret: true,
}

const normalizeKey = (raw: string): string => raw.toLowerCase().replace(/[_-]/g, '')

function isSecretKey(rawKey: string): boolean {
  const norm = normalizeKey(rawKey)
  return (
    Object.hasOwn(EXCLUDED_NON_ENTITY_ID_KEYS, norm) ||
    runGraph.CAPTURED_WIRE_SECRET_FIELD_KEY_RE.test(rawKey)
  )
}

function isSafeNonSecretEntityId(
  raw: unknown,
  keyed: boolean,
  secrets: readonly NamedSecret[] = [],
): string | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 9_007_199_254_740_991) return null
    return String(raw)
  }
  if (typeof raw !== 'string') return null
  const val = raw.trim()
  if (!val || val.length > 128) return null
  if (val.startsWith('cap:') || val.toLowerCase().includes('[redacted')) return null
  // `isOpaqueResourceId` rejects any whitespace (`String#trim` set == `\s`) before every other id shape.
  if (!isOpaqueResourceId(val, { keyed })) return null
  // Reuse Kovo's canonical redactor to guarantee no credential/JWT/API key is ever extracted.
  if (redact(val, secrets) !== val) return null
  return val
}

/** One id-key grammar (`baselineIdKeyKind`: self ids and `<stem>Id` refs). Secret / correlation keys veto FIRST. */
const isEntityIdKey = (key: string): boolean =>
  key !== '' && !isSecretKey(key) && baselineIdKeyKind(key) !== null

/** Distinct non-secret entity ids, first-seen order, across GraphQL / batched tRPC SuperJSON / REST nesting. */
export function extractDeepEntityIds(
  payload: unknown,
  opts: {
    readonly secrets?: readonly NamedSecret[]
    readonly maxIds?: number
  } = {},
): string[] {
  if (!payload || typeof payload !== 'object') return []
  const maxIds = Math.max(1, Math.min(opts.maxIds ?? MAX_IDS_PER_PAYLOAD, 64))
  const secrets = opts.secrets ?? []
  const out = new Set<string>()
  let visited = 0

  const walk = (node: unknown, depth: number): void => {
    if (depth > MAX_DEEP_DEPTH || visited >= MAX_VISITED_NODES || out.size >= maxIds) return
    if (node === null || node === undefined || typeof node !== 'object') return
    visited += 1

    if (Array.isArray(node)) {
      const cap = Math.min(node.length, MAX_ARRAY_ITEMS)
      for (let i = 0; i < cap && out.size < maxIds; i += 1) walk(node[i], depth + 1)
      return
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      if (out.size >= maxIds || visited >= MAX_VISITED_NODES) break
      if (isSecretKey(key)) continue
      if (isEntityIdKey(key) && (typeof val === 'string' || typeof val === 'number')) {
        const clean = isSafeNonSecretEntityId(val, true, secrets)
        if (clean) out.add(clean)
        continue
      }
      walk(val, depth + 1)
    }
  }

  walk(payload, 0)
  return [...out]
}
