/**
 * `kovo.state` for `CodingProveHost` rounds (`layer: verify`; split from `prove-explore.ts`).
 *
 *   - `openExploreState`: explore rounds persist JSON notes in `<scratch>/state.json` (exact-scrubbed, atomic, bounded).
 *   - `readExploreStateSnapshot` / `createProveSnapshotState`: a `--prove` round reads a frozen snapshot of that state
 *     (taken once by the host before Round 1); its `set` / `del` are round-local and discarded with the round, so both
 *     rounds start identical, the explore file is never written, and `--from r<N>` replays an explore script cleanly.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { type Context, Script } from 'node:vm'
import { mkdirShared, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** Typed fail-closed `kovo.state` error (`reasonCode` is structured; never inferred from message text). */
export type ExploreStateReasonCode =
  | 'state_invalid_key'
  | 'state_not_serializable'
  | 'state_too_large'
  | 'state_corrupt'

export class ExploreStateError extends Error {
  readonly reasonCode: ExploreStateReasonCode
  constructor(reasonCode: ExploreStateReasonCode, message: string) {
    super(message)
    this.name = 'ExploreStateError'
    this.reasonCode = reasonCode
  }
}

/** Apply the host string scrub to every string (and key) of a parsed JSON value; structure stays valid JSON. */
function scrubJsonStrings(v: unknown, scrub: (t: string) => string): unknown {
  if (typeof v === 'string') return scrub(v)
  if (Array.isArray(v)) return v.map(item => scrubJsonStrings(item, scrub))
  if (!isPlainRecord(v)) return v
  return Object.fromEntries(
    Object.entries(v).map(([k, x]) => [scrub(k), scrubJsonStrings(x, scrub)]),
  )
}

/** Explore-only persistent key-value `kovo.state`: JSON values, exact-scrubbed on write, deep-copied on read. */
export interface KovoExploreState {
  get(key: string): unknown
  set(key: string, value: unknown): void
  del(key: string): boolean
  keys(): string[]
  all(): Record<string, unknown>
}

/**
 * Open the explore round's persistent `kovo.state` at `<scratchDir>/state.json`. Every op re-reads the file (so
 * sequential / concurrent explore rounds share one view) and every mutation rewrites it atomically (mode `0o600`),
 * counted as `coding_prove.explore.state_ops`. Values pass the host `scrub` (minted secrets -> handles) before
 * they persist. A corrupt file, a non-JSON value or a file past `stateBytes` fails closed — never silently reset.
 * With a `realm`, every value read back is parsed by THAT realm's `JSON.parse`, so no host-realm object (nor the
 * host `Object.prototype`) ever reaches the script.
 */
export function openExploreState(
  scratchDir: string,
  opts: {
    readonly scrub?: (text: string) => string
    readonly onCounter?: ((name: string, delta?: number) => void) | undefined
    readonly realm?: () => Context | undefined
  } = {},
): KovoExploreState {
  const file = join(scratchDir, 'state.json')
  const scrub = opts.scrub ?? ((t: string) => t)
  const load = (): Map<string, unknown> => {
    let text: string
    try {
      text = readFileSync(file, 'utf8')
    } catch (err) {
      if ((err as { code?: unknown }).code === 'ENOENT') return new Map()
      throw err
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch {
      throw new ExploreStateError('state_corrupt', 'kovo.state: state.json is not valid JSON')
    }
    if (!isPlainRecord(parsed)) {
      throw new ExploreStateError('state_corrupt', 'kovo.state: state.json is not a JSON object')
    }
    return new Map(Object.entries(parsed))
  }
  const save = (state: Map<string, unknown>) => {
    const text = `${JSON.stringify(Object.fromEntries(state))}\n`
    if (Buffer.byteLength(text, 'utf8') > PROVE_SCRIPT_IO_BUDGETS.stateBytes) {
      opts.onCounter?.('coding_prove.explore.state_too_large')
      throw new ExploreStateError(
        'state_too_large',
        'kovo.state: state exceeds the stateBytes bound',
      )
    }
    mkdirShared(scratchDir)
    writeFileAtomic(file, text, 0o600)
    opts.onCounter?.('coding_prove.explore.state_ops')
  }
  const keyOf = (key: unknown): string => {
    if (typeof key !== 'string' || key.length === 0) {
      throw new ExploreStateError('state_invalid_key', 'kovo.state: key must be a non-empty string')
    }
    return key
  }
  let realmParse: { readonly ctx: Context; readonly parse: (text: string) => unknown } | undefined
  const parseInRealm = (text: string): unknown => {
    const ctx = opts.realm?.()
    if (ctx === undefined) return JSON.parse(text)
    if (realmParse?.ctx !== ctx) {
      realmParse = { ctx, parse: REALM_JSON_PARSE.runInContext(ctx) as (t: string) => unknown }
    }
    return realmParse.parse(text)
  }
  const copy = (v: unknown): unknown =>
    v === undefined ? undefined : parseInRealm(JSON.stringify(v))
  return Object.freeze({
    get: (key: string) => copy(load().get(keyOf(key))),
    set: (key: string, value: unknown) => {
      const k = keyOf(key)
      let text: string | undefined
      try {
        text = JSON.stringify(value)
      } catch {
        text = undefined
      }
      if (text === undefined) {
        throw new ExploreStateError('state_not_serializable', 'kovo.state: value must be JSON')
      }
      const state = load()
      state.set(k, scrubJsonStrings(JSON.parse(text) as unknown, scrub))
      save(state)
    },
    del: (key: string) => {
      const state = load()
      const had = state.delete(keyOf(key))
      if (had) save(state)
      return had
    },
    keys: () => copy([...load().keys()]) as string[],
    all: () => copy(Object.fromEntries(load())) as Record<string, unknown>,
  })
}

/** The realm's own `JSON.parse` (read once per round realm; values it builds carry the realm's prototypes). */
const REALM_JSON_PARSE = new Script('JSON.parse', { filename: 'kovo-state-realm.js' })

/** Host-side read of the explore `kovo.state` (`<scratchDir>/state.json`) as the frozen snapshot a proof reads. */
export function readExploreStateSnapshot(scratchDir: string): Readonly<Record<string, unknown>> {
  return Object.freeze(openExploreState(scratchDir).all())
}

/**
 * `kovo.state` inside a `--prove` round: a fresh round-local map seeded from the frozen explore `snapshot` (taken once
 * by the host before Round 1, so both rounds start identical). Reads deep-copy through the round realm's own
 * `JSON.parse`; `set` / `del` validate exactly like explore (key, JSON, `stateBytes`) but only touch this round's map —
 * never the explore file, never the other round (counted `coding_prove.state.round_local_writes`). A frozen plain
 * record (not a Proxy), so the sandbox membrane mirrors it into the realm unchanged.
 */
export function createProveSnapshotState(
  snapshot: Readonly<Record<string, unknown>>,
  opts: {
    readonly realm: () => Context | undefined
    readonly onCounter: ((name: string, delta?: number) => void) | undefined
  },
): KovoExploreState {
  const local = new Map<string, string>(
    Object.entries(snapshot).map(([k, v]) => [k, JSON.stringify(v)]),
  )
  const parse = (text: string): unknown => {
    const ctx = opts.realm()
    return ctx === undefined
      ? JSON.parse(text)
      : (REALM_JSON_PARSE.runInContext(ctx) as (t: string) => unknown)(text)
  }
  const keyOf = (key: unknown): string => {
    if (typeof key !== 'string' || key.length === 0) {
      throw new ExploreStateError('state_invalid_key', 'kovo.state: key must be a non-empty string')
    }
    return key
  }
  const allText = (): string =>
    `{${[...local].map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',')}}`
  return Object.freeze({
    get: (key: string) => {
      const text = local.get(keyOf(key))
      return text === undefined ? undefined : parse(text)
    },
    set: (key: string, value: unknown) => {
      const k = keyOf(key)
      let text: string | undefined
      try {
        text = JSON.stringify(value)
      } catch {
        text = undefined
      }
      if (text === undefined) {
        throw new ExploreStateError('state_not_serializable', 'kovo.state: value must be JSON')
      }
      const prev = local.get(k)
      local.set(k, text)
      if (Buffer.byteLength(allText(), 'utf8') > PROVE_SCRIPT_IO_BUDGETS.stateBytes) {
        if (prev === undefined) local.delete(k)
        else local.set(k, prev)
        opts.onCounter?.('coding_prove.explore.state_too_large')
        throw new ExploreStateError(
          'state_too_large',
          'kovo.state: state exceeds the stateBytes bound',
        )
      }
      opts.onCounter?.('coding_prove.state.round_local_writes')
    },
    del: (key: string) => {
      const had = local.delete(keyOf(key))
      if (had) opts.onCounter?.('coding_prove.state.round_local_writes')
      return had
    },
    keys: () => parse(JSON.stringify([...local.keys()])) as string[],
    all: () => parse(allText()) as Record<string, unknown>,
  })
}
