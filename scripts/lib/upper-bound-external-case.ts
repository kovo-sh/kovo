/**
 * External `kovo.proof-gt-case/v1` seam for the Oracle Upper-Bound runner (`--external-case <file>`, `$0` LLM).
 *
 * An external ground-truth suite keeps every case definition OUTSIDE this repository and hands the runner one JSON
 * file per case (or a JSON array of cases). Each case is a framework-agnostic `kovo-run --prove` proof script plus
 * the oracle route it targets; the runner serves it as one `kovo_prove` turn to the REAL `Execution`, and only the
 * untouched confirmation kernel settles the verdict. Validation fails closed on any missing / malformed field.
 *
 *   {
 *     "schema": "kovo.proof-gt-case/v1",
 *     "id": "<case-id>", "app": "<app>", "oracleRoute": "<prove oracle>", "protocol": "rest|trpc|graphql|...",
 *     "proveScript": "<kovo-run proof script>",
 *     "targetOrigin": "<vulnerable origin>", "cleanOrigin": "<clean-twin origin>",   // or --target-url
 *     "personasFile": "<personas.json, relative to the case file>",                 // or --personas
 *     "cleanPersonasFile"?, "proveMode"?, "title"?, "traceMode"?, "credentialHeader"?, "endpoints"?: [[method, path]]
 *   }
 *
 * Extra keys (an external runner's own expectations) are ignored, never interpreted.
 */
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import type { UpperBoundDiagnosticsStore } from './upper-bound-diagnostics.ts'
import {
  UPPER_BOUND_PROTOCOLS,
  UPPER_BOUND_TRACE_MODES,
  type UpperBoundCaseSpec,
  type UpperBoundProtocol,
  type UpperBoundTraceMode,
  type UpperBoundVariant,
} from './upper-bound-cases.ts'

export const PROOF_GT_CASE_SCHEMA = 'kovo.proof-gt-case/v1'

/** One runnable external case variant: the spec plus where (origin) and as whom (personas file) it runs. */
export interface ExternalUpperBoundCase {
  readonly spec: UpperBoundCaseSpec
  readonly origin: string
  readonly personasFile: string
}

/** CLI overrides applied to every loaded case (`--target-url` replaces the vulnerable origin). */
export interface ExternalCaseOverrides {
  readonly targetUrl?: string
  readonly personasFile?: string
}

export class ExternalCaseError extends Error {}

const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/
const record = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

function requiredString(c: Record<string, unknown>, key: string, where: string): string {
  const v = c[key]
  if (typeof v !== 'string' || !v.trim())
    throw new ExternalCaseError(`${where}: \`${key}\` must be a non-empty string`)
  return v
}

function optionalString(c: Record<string, unknown>, key: string, where: string): string | null {
  if (c[key] === undefined) return null
  return requiredString(c, key, where)
}

function httpOrigin(raw: string, key: string, where: string): string {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new ExternalCaseError(`${where}: \`${key}\` is not a URL`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new ExternalCaseError(`${where}: \`${key}\` must be an http(s) origin`)
  return url.origin
}

function endpointsOf(c: Record<string, unknown>, where: string): UpperBoundCaseSpec['endpoints'] {
  if (c.endpoints === undefined) return []
  const ok =
    Array.isArray(c.endpoints) &&
    c.endpoints.every(
      e =>
        Array.isArray(e) &&
        e.length === 2 &&
        e.every(part => typeof part === 'string' && part.length > 0),
    )
  if (!ok) throw new ExternalCaseError(`${where}: \`endpoints\` must be [method, pathTemplate][]`)
  return (c.endpoints as [string, string][]).map(([m, p]) => [m.toUpperCase(), p] as const)
}

/** Validate one parsed case object (fail closed) into its vuln (+ clean twin) runnable variants. */
export function parseExternalCase(
  raw: unknown,
  caseDir: string,
  overrides: ExternalCaseOverrides = {},
): ExternalUpperBoundCase[] {
  const c = record(raw)
  if (!c) throw new ExternalCaseError('external case must be a JSON object')
  if (c.schema !== PROOF_GT_CASE_SCHEMA)
    throw new ExternalCaseError(`external case \`schema\` must be '${PROOF_GT_CASE_SCHEMA}'`)
  const id = requiredString(c, 'id', 'external case')
  if (!CASE_ID_RE.test(id)) throw new ExternalCaseError(`external case id '${id}' is not a safe id`)
  const where = `external case ${id}`
  const app = requiredString(c, 'app', where)
  const oracleRoute = requiredString(c, 'oracleRoute', where).trim()
  const proveScript = requiredString(c, 'proveScript', where)
  const protocol = requiredString(c, 'protocol', where) as UpperBoundProtocol
  if (!UPPER_BOUND_PROTOCOLS.includes(protocol))
    throw new ExternalCaseError(`${where}: \`protocol\` must be ${UPPER_BOUND_PROTOCOLS.join('|')}`)
  const mode = (optionalString(c, 'traceMode', where) ?? 'C') as UpperBoundTraceMode
  if (!UPPER_BOUND_TRACE_MODES.includes(mode))
    throw new ExternalCaseError(
      `${where}: \`traceMode\` must be ${UPPER_BOUND_TRACE_MODES.join('|')}`,
    )
  const proveMode = optionalString(c, 'proveMode', where)
  const title = optionalString(c, 'title', where) ?? `${app} ${oracleRoute} (${id})`
  const credentialHeader = optionalString(c, 'credentialHeader', where)
  const endpoints = endpointsOf(c, where)
  const caseTarget = optionalString(c, 'targetOrigin', where)
  const cleanTarget = optionalString(c, 'cleanOrigin', where)
  const vulnRaw = overrides.targetUrl ?? caseTarget
  if (!vulnRaw && !cleanTarget)
    throw new ExternalCaseError(
      `${where}: needs \`targetOrigin\` / \`cleanOrigin\` or --target-url`,
    )
  const casePersonas = optionalString(c, 'personasFile', where)
  const personas = overrides.personasFile ?? (casePersonas && resolve(caseDir, casePersonas))
  if (!personas) throw new ExternalCaseError(`${where}: needs \`personasFile\` or --personas`)
  const cleanPersonasRaw = optionalString(c, 'cleanPersonasFile', where)
  const cleanPersonas =
    overrides.personasFile ?? (cleanPersonasRaw ? resolve(caseDir, cleanPersonasRaw) : personas)
  const proveArgs = {
    oracle: oracleRoute,
    hypothesis: title,
    ...(proveMode ? { mode: proveMode } : {}),
    script: proveScript,
  }
  const spec = (variant: UpperBoundVariant): UpperBoundCaseSpec => ({
    id: `${id}-${variant}`,
    app,
    variant,
    target: 'farm',
    oracleFamily: oracleRoute,
    protocol,
    mode,
    expectedConfirmed: variant === 'vuln',
    summary: title,
    endpoints,
    ...(credentialHeader ? { credentialHeader } : {}),
    turns: () => [{ tool: 'kovo_prove', args: { ...proveArgs } }],
  })
  const out: ExternalUpperBoundCase[] = []
  if (vulnRaw)
    out.push({
      spec: spec('vuln'),
      origin: httpOrigin(vulnRaw, 'targetOrigin', where),
      personasFile: personas,
    })
  if (cleanTarget)
    out.push({
      spec: spec('clean'),
      origin: httpOrigin(cleanTarget, 'cleanOrigin', where),
      personasFile: cleanPersonas,
    })
  return out
}

/** Load every `--external-case <file>` (one case object or an array of them); duplicate ids fail closed. */
export function loadExternalCases(
  files: readonly string[],
  overrides: ExternalCaseOverrides = {},
): ExternalUpperBoundCase[] {
  const out: ExternalUpperBoundCase[] = []
  let caseCount = 0
  for (const file of files) {
    let parsed: unknown
    try {
      parsed = JSON.parse(readFileSync(file, 'utf8'))
    } catch (err) {
      throw new ExternalCaseError(`external case ${file}: ${(err as Error).message}`)
    }
    const items = Array.isArray(parsed) ? parsed : [parsed]
    if (items.length === 0) throw new ExternalCaseError(`external case ${file}: empty case list`)
    caseCount += items.length
    for (const item of items) out.push(...parseExternalCase(item, dirname(file), overrides))
  }
  if (overrides.targetUrl && caseCount > 1)
    throw new ExternalCaseError('--target-url points at ONE app: pass a single external case')
  const ids = out.map(c => c.spec.id)
  const dup = ids.find((id, i) => ids.indexOf(id) !== i)
  if (dup) throw new ExternalCaseError(`duplicate external case id '${dup}'`)
  return out
}

/** Kernel receipt attribution of one run: the settled prove `oracle` and the kernel receipt's `familyOrRule`. */
export interface UpperBoundReceiptAttribution {
  /** `oracleId` of the decisive kernel verdict (latest confirmation, else latest rejection); `null` = no verdict. */
  readonly oracle: string | null
  /** Persisted confirmed receipt's kernel rule (`replay_specs.proof_receipt` `$.verification.rule`); `null` if none. */
  readonly familyOrRule: string | null
}

const parseDetail = (text: unknown): Record<string, unknown> | null => {
  if (typeof text !== 'string' || !text) return null
  try {
    return record(JSON.parse(text))
  } catch {
    return null
  }
}

/** Read the run's kernel receipt attribution before teardown (codes / ids only; never request material). */
export function collectReceiptAttribution(
  storage: UpperBoundDiagnosticsStore,
  runId: string,
): UpperBoundReceiptAttribution {
  const verdicts = (
    storage.client
      .prepare(
        "SELECT detail FROM events WHERE run_id = ? AND kind = 'v9.option7.verify_result' ORDER BY id DESC",
      )
      .all(runId) as Array<{ detail?: unknown }>
  )
    .map(r => parseDetail(r.detail))
    .filter((d): d is Record<string, unknown> => d !== null && typeof d.oracleId === 'string')
  const decisive = verdicts.find(d => d.verified === true) ?? verdicts[0]
  const receipts = storage.client
    .prepare(
      "SELECT json_extract(proof_receipt, '$.verification.rule') AS rule FROM replay_specs WHERE run_id = ? " +
        "AND json_extract(proof_receipt, '$.verification.confirmed') = 1 ORDER BY created_at DESC, rowid DESC LIMIT 1",
    )
    .all(runId) as Array<{ rule?: unknown }>
  const rule = receipts[0]?.rule
  return {
    oracle: decisive ? String(decisive.oracleId) : null,
    familyOrRule: typeof rule === 'string' && rule ? rule : null,
  }
}
