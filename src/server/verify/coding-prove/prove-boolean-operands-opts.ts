/**
 * `kovo.mint("booleanOperands", opts?)` option validation (`layer: verify`): the optional `format` of a host-minted
 * operand pair, read from a host snapshot of the realm argument; unknown keys or formats fail closed.
 */
import { NO_REALM_HANDLES, snapshotRealmInput } from './prove-realm-snapshot.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

export type BooleanOperandFormat = 'numeric' | 'alphanumeric'

const BOOLEAN_OPERAND_FORMATS: Record<BooleanOperandFormat, true> = {
  numeric: true,
  alphanumeric: true,
}
const isBooleanOperandFormat = (f: unknown): f is BooleanOperandFormat =>
  typeof f === 'string' && Object.hasOwn(BOOLEAN_OPERAND_FORMATS, f)
const BOOLEAN_OPERANDS_MINT_USAGE =
  'kovo.mint("booleanOperands", { format?: "numeric" | "alphanumeric" })'

const mintOptsMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(
    `kovo.mint("booleanOperands"): ${problem}`,
    BOOLEAN_OPERANDS_MINT_USAGE,
  )

/** Validate optional `kovo.mint("booleanOperands", opts?)` arguments; unknown keys or formats fail closed. */
export function normalizeBooleanOperandsMintOpts(scriptOpts?: Record<string, unknown>): {
  readonly format: BooleanOperandFormat
} {
  if (scriptOpts === undefined) return { format: 'numeric' }
  const mintOpts = snapshotRealmInput(scriptOpts, 'opts', NO_REALM_HANDLES, mintOptsMisuse)
  if (!isPlainObject(mintOpts)) throw mintOptsMisuse('options must be a plain object')
  const unknownKeys = Object.keys(mintOpts).filter(k => k !== 'format')
  if (unknownKeys.length > 0)
    throw mintOptsMisuse(`unknown option key(s): ${unknownKeys.join(', ')}`)
  if (mintOpts['format'] === undefined) return { format: 'numeric' }
  if (!isBooleanOperandFormat(mintOpts['format']))
    throw mintOptsMisuse(`unsupported format "${String(mintOpts['format'])}"`)
  return { format: mintOpts['format'] }
}
