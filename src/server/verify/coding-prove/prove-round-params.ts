/**
 * The settlement-param store of one prove round (`layer: verify`, pure): the CLI `--args` a run started with, overlaid by
 * every param a script bound. One write path ({@link writeRoundParams}) and one read path ({@link effectiveProveArgs}):
 * a param is normalized once, a value that disagrees with `--args` or an earlier write is refused, and a refused write
 * leaves the store untouched. It knows no slot, exchange or primitive, so any SDK surface can write params through it;
 * the caller names itself (`where`, `usage`) in every refusal.
 */
import { err, ok, type Result, unwrapOrThrow } from '../../core/fx/result.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import { assertNever } from '../../run-status.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** The params of one round. */
export interface RoundParamStore {
  /** The CLI `--args` of the run (frozen): script params that disagree with them fail closed. */
  readonly cliArgs: Readonly<Record<string, unknown>>
  /** The ONE settlement-param store of the round (normalized values). */
  readonly params: Map<string, unknown>
}

/** A fresh store over the run's `--args` (`{}` = the run passed none). */
export const newRoundParamStore = (
  cliArgs: Readonly<Record<string, unknown>> = {},
): RoundParamStore => ({ cliArgs: Object.freeze({ ...cliArgs }), params: new Map() })

export const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A param that names no JSON path: what was expected, and what is wrong with the one given. */
export interface UnreadableParamPath {
  readonly why: string
}
const PATH_EXPECTED = 'expected a non-empty JSON pointer, dotted path or segment array'

/** An unreadable path as its reader sees it: API misuse of `where`. */
export const paramPathError = (where: string, usage: string) => (failure: UnreadableParamPath) =>
  new ProveSandboxApiMisuseError(`${where}: ${failure.why}`, usage)

/**
 * Unescaped segments of a JSON pointer (`/a/b~1c`), dotted path (`a.b`) or non-empty segment array (`['a', 'b']`)
 * via the one `parseProveJsonPath` grammar — every JSON path binding; empty / whitespace segments fail closed.
 */
export function paramPathSegmentsOf(raw: unknown): Result<string[], UnreadableParamPath> {
  if (typeof raw !== 'string' && !Array.isArray(raw)) return err({ why: PATH_EXPECTED })
  try {
    return ok([...parseProveJsonPath(raw as string | readonly string[])])
  } catch (cause) {
    if (!(cause instanceof TypeError)) throw cause
    return err({ why: `${PATH_EXPECTED} — ${cause.message} (${JSON.stringify(raw)})` })
  }
}

/**
 * Normalize one params object into settlement params: `path` params
 * (RFC 6901 `'/a/b'`, dotted `'a.b'` or `['a', 'b']`) become segment arrays, `string` params must be non-empty
 * strings, `object` params plain objects; every value is a host-realm JSON copy (no sandbox prototype, getter or
 * function survives). `undefined` values are skipped; anything else malformed fails closed.
 */
export function normalizeRoundParams(
  raw: unknown,
  where: string,
  usage: string,
): ReadonlyMap<string, unknown> {
  if (!isPlainObject(raw)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected one plain object`, usage)
  }
  const out = new Map<string, unknown>()
  for (const [key, value] of Object.entries(raw)) {
    if (value !== undefined) out.set(key, normalizeParam(key, value, `${where} ${key}`, usage))
  }
  return out
}

function normalizeParam(key: string, value: unknown, where: string, usage: string): unknown {
  const kind = CONFIGURE_PARAM_KINDS.get(key)
  if (kind === 'path')
    return unwrapOrThrow(paramPathSegmentsOf(value), paramPathError(where, usage))
  if (kind === 'string' && (typeof value !== 'string' || value.length === 0)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected a non-empty string`, usage)
  }
  if (kind === 'object' && !isPlainObject(value)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected a plain object`, usage)
  }
  return jsonCopy(value, where, usage)
}

function jsonCopy(value: unknown, where: string, usage: string): unknown {
  let text: string | undefined
  try {
    text = JSON.stringify(value)
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    throw new ProveSandboxApiMisuseError(`${where}: not JSON-serializable (${why})`, usage)
  }
  if (text === undefined) {
    throw new ProveSandboxApiMisuseError(`${where}: not JSON-serializable`, usage)
  }
  const copy = parseWireJsonText(text)
  switch (copy.kind) {
    case 'unique':
      return copy.value
    case 'duplicate_key':
      throw new ProveSandboxApiMisuseError(`${where}: repeats a JSON key`, usage)
    case 'invalid_or_truncated':
      throw new ProveSandboxApiMisuseError(`${where}: not a JSON value (${copy.reason})`, usage)
    default:
      return assertNever(copy, 'WireJson')
  }
}

/** JSON text with object keys sorted (key order never makes two equal params disagree). */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

/** Whether two param values are the same JSON (key order aside). */
export const sameParamJson = (a: unknown, b: unknown): boolean =>
  canonicalJson(a) === canonicalJson(b)

/**
 * Merge normalized params into the round's ONE param store. A key the CLI `--args` also set must normalize to the
 * same value, and a key an earlier write set must agree; every key is checked before any
 * is stored, so a rejected call leaves the store untouched.
 */
export function writeRoundParams(
  store: RoundParamStore,
  incoming: ReadonlyMap<string, unknown>,
  where: string,
  usage: string,
): void {
  for (const [key, value] of incoming) {
    if (Object.hasOwn(store.cliArgs, key)) {
      const cli = cliParamOf(key, store.cliArgs[key], where, usage)
      if (!sameParamJson(cli, value)) {
        throw new ProveSandboxApiMisuseError(
          `${where} ${key}: conflicts with --args ${key}=${canonicalJson(cli)}; drop one of the two`,
          usage,
        )
      }
    }
    if (store.params.has(key) && !sameParamJson(store.params.get(key), value)) {
      throw new ProveSandboxApiMisuseError(
        `${where} ${key}: conflicts with the earlier binding ${canonicalJson(store.params.get(key))}`,
        usage,
      )
    }
  }
  for (const [key, value] of incoming) store.params.set(key, value)
}

/** The CLI `--args` value of `key`, normalized like a script param (a malformed one cannot be reconciled). */
function cliParamOf(key: string, raw: unknown, where: string, usage: string): unknown {
  try {
    return normalizeParam(key, raw, `--args ${key}`, usage)
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    throw new ProveSandboxApiMisuseError(
      `${where} ${key}: --args ${key} is malformed (${why}), so the script value cannot be reconciled with it`,
      usage,
    )
  }
}

/** Settlement args of the round: the CLI `--args` overlaid with every written param. */
export function effectiveProveArgs(store: RoundParamStore): Readonly<Record<string, unknown>> {
  return Object.freeze({ ...store.cliArgs, ...Object.fromEntries(store.params) })
}

/** One param as settlement reads it: the written value, else the raw `--args` one (`undefined`: neither names it). */
export const roundParamOf = (store: RoundParamStore, key: string): unknown =>
  store.params.get(key) ?? store.cliArgs[key]
