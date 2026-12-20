/**
 * pmr-ffcab819c9df test factory: the host's `own_fk_differential` attach witness for a `secondary_fk_write` kernel input,
 * synthesized the way `prove-secondary-fk-own-control.ts` sends it, strictly after `afterRead`:
 *   - two verbatim replays of the probe by the readback principal (its credential plane), the FK leaf at the own FK id
 *     (the victim FK id on the owner's readback plane, the prober's baseline analog on its own) and the mutation canary
 *     swapped for a fresh host-minted own canary (each recorded in the mint ledger as an `attacker_mutation`);
 *   - the exact `afterRead` request again, whose listing now also holds one row per own write: the cross row's copy
 *     with the canary / FK id swapped and its top-level row id made unique (`ownRow` overrides the copy, e.g. a
 *     `status: active` own row beside a `status: pending` cross row).
 * The three arms take fresh seq / host-order stamps after every exchange and ride the typed witness slot only (the host
 * keeps them out of the proof transcript).
 */
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'

export const OWN_CANARY_1 = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
export const OWN_CANARY_2 = 'kovo_tc_f9e8d7c6b5a4938271605f4e3d2c1b0a'

type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)
const fold = (k: string): string => k.toLowerCase().replace(/[_-]/g, '')

export interface OwnFkWitnessOptions {
  /** The own FK id (default: the victim FK id on the owner plane, else the attacker baseline's analog row id). */
  readonly ownFkId?: string
  /** Rewrites each synthesized own row (`i` = 1 | 2) after the canary / FK id swap. */
  readonly ownRow?: (row: Rec, i: 1 | 2) => Rec
  /** Rewrites each own write before it is recorded (e.g. a `409` refusal). */
  readonly ownWrite?: (ex: TenancyCanaryExchange, i: 1 | 2) => TenancyCanaryExchange
  /** Whether the three arms also join `transcript` (default `false`: they ride their own typed slot, like the host's). */
  readonly inTranscript?: boolean
}

/** Every string of `v` with each `[from, to]` swapped (JSON round trip; numbers swapped only when the whole value matches). */
function swapDeep(v: unknown, swaps: readonly (readonly [string, string])[]): unknown {
  if (typeof v === 'string') return swaps.reduce((s, [a, b]) => s.split(a).join(b), v)
  if (typeof v === 'number') {
    const hit = swaps.find(([a]) => a === String(v))
    return hit ? (Number.isFinite(Number(hit[1])) ? Number(hit[1]) : hit[1]) : v
  }
  if (Array.isArray(v)) return v.map(x => swapDeep(x, swaps))
  if (isRec(v))
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, swapDeep(x, swaps)]))
  return v
}

const swapText = (t: string, swaps: readonly (readonly [string, string])[]): string =>
  swaps.reduce((s, [a, b]) => s.split(a).join(b), t)

const jsonOf = (ex: TenancyCanaryExchange): unknown => {
  if (ex.responseJson !== undefined) return ex.responseJson
  try {
    return JSON.parse(ex.responseBody ?? '')
  } catch {
    return undefined
  }
}

/** The attacker baseline's analog of the victim FK id: a row value under the anchor key that names the victim id. */
function analogOf(input: TenancyCanaryInput): string | undefined {
  const anchor = input.victimSetupExchange && jsonOf(input.victimSetupExchange)
  const base = input.attackerBaselineExchange && jsonOf(input.attackerBaselineExchange)
  const keys = new Set<string>()
  const findKeys = (n: unknown): void => {
    if (Array.isArray(n)) return n.forEach(findKeys)
    if (!isRec(n)) return
    for (const [k, v] of Object.entries(n)) {
      if ((typeof v === 'string' || typeof v === 'number') && String(v) === input.victimCanary)
        keys.add(fold(k))
      findKeys(v)
    }
  }
  findKeys(anchor)
  let found: string | undefined
  const findVal = (n: unknown): void => {
    if (found !== undefined) return
    if (Array.isArray(n)) return n.forEach(findVal)
    if (!isRec(n)) return
    for (const [k, v] of Object.entries(n)) {
      if (keys.has(fold(k)) && (typeof v === 'string' || typeof v === 'number')) {
        if (String(v) !== input.victimCanary) return void (found = String(v))
      }
    }
    Object.values(n).forEach(findVal)
  }
  findVal(base)
  return found
}

/** The listings of `n` whose rows carry `canary`, with the crossing row (`null` = the row is no listing member). */
function crossRowsOf(n: unknown, canary: string): Array<{ list: unknown[]; row: Rec }> {
  const out: Array<{ list: unknown[]; row: Rec }> = []
  const walk = (x: unknown): void => {
    if (Array.isArray(x)) {
      for (const r of x)
        if (isRec(r) && JSON.stringify(r).includes(canary)) out.push({ list: x, row: r })
      x.forEach(walk)
    } else if (isRec(x)) Object.values(x).forEach(walk)
  }
  walk(n)
  return out
}

const maxStamp = (xs: readonly TenancyCanaryExchange[]): number =>
  Math.max(
    0,
    ...xs.flatMap(x =>
      [x.seq, x.sentOrder, x.doneOrder, x.factLogSeq].filter(
        (n): n is number => typeof n === 'number',
      ),
    ),
  )

const CRED_HEADERS = new Set(['authorization', 'cookie'])

/** `input` plus the host's `own_fk_differential` witness (module header). */
export function withOwnFkWitness(
  raw: TenancyCanaryInput,
  opts: OwnFkWitnessOptions = {},
): TenancyCanaryInput {
  // Re-witnessing an edited input replaces its earlier witness (and that witness's own-canary mints).
  const { secondaryFkAttachWitness: _prior, ...rest } = raw
  const input: TenancyCanaryInput = {
    ...rest,
    hostMintLedger: raw.hostMintLedger.filter(
      m => m.canary !== OWN_CANARY_1 && m.canary !== OWN_CANARY_2,
    ),
  }
  const probe = input.probeExchange,
    after = input.afterReadExchange
  const mutation = input.mutationCanary
  // No afterRead / mutation canary: nothing to witness (the kernel rejects such an input before the attach leg).
  if (!after || !mutation || input.mode !== 'secondary_fk_write') return input
  const victimMint = input.hostMintLedger.find(m => m.purpose === 'victim_baseline_id')
  const ownerPlane = after.actorTenant === victimMint?.ownerTenant
  const ownFkId = opts.ownFkId ?? (ownerPlane ? input.victimCanary : analogOf(input))
  if (ownFkId === undefined) return input // no attacker analog to write at: the host leaves the witness unarmed
  const swapsOf = (c: string): Array<readonly [string, string]> => [
    [mutation, c],
    ...(ownFkId === input.victimCanary ? [] : [[input.victimCanary, ownFkId] as const]),
  ]
  const all = [
    ...(input.transcript ?? []),
    probe,
    after,
    ...(input.beforeReadExchange ? [input.beforeReadExchange] : []),
    ...(input.anonExchanges ?? []),
    ...(input.controlExchanges ?? []),
  ]
  let stamp = maxStamp(all) + 1000
  const stamps = (base: TenancyCanaryExchange) => {
    const s = (stamp += 10)
    return {
      seq: s,
      ...(base.sentOrder != null || after.sentOrder != null
        ? { sentOrder: s, doneOrder: s + 1 }
        : {}),
      ...(base.factLogSeq !== undefined || after.factLogSeq !== undefined ? { factLogSeq: s } : {}),
    }
  }
  const credHeaders = Object.entries(after.requestHeaders ?? {}).filter(([k]) =>
    CRED_HEADERS.has(k.toLowerCase()),
  )
  const ownWrite = (i: 1 | 2, c: string): TenancyCanaryExchange => {
    const sw = swapsOf(c)
    const headers = Object.fromEntries([
      ...Object.entries(probe.requestHeaders ?? {})
        .filter(([k]) => !CRED_HEADERS.has(k.toLowerCase()))
        .map(([k, v]) => [k, swapText(v, sw)] as const),
      ...credHeaders,
    ])
    const ex: TenancyCanaryExchange = {
      ...probe,
      exchangeId: `${probe.exchangeId}::own${i}`,
      ...stamps(probe),
      path: swapText(probe.path, sw),
      ...(probe.query ? { query: swapDeep(probe.query, sw) as Record<string, string> } : {}),
      requestHeaders: headers,
      requestBody: swapDeep(probe.requestBody, sw),
      // A `Location`-named create names its own fresh row on each own write.
      ...(probe.responseHeaders
        ? {
            responseHeaders: Object.fromEntries(
              Object.entries(probe.responseHeaders).map(([k, v]) => [
                k,
                k.toLowerCase() === 'location' ? `${swapText(v, sw)}-own${i}` : swapText(v, sw),
              ]),
            ),
          }
        : {}),
      ...(probe.responseBody !== undefined
        ? { responseBody: swapText(probe.responseBody, sw) }
        : {}),
      ...(probe.responseJson !== undefined
        ? { responseJson: swapDeep(probe.responseJson, sw) }
        : {}),
      actorPersona: after.actorPersona,
      actorTenant: after.actorTenant,
      ...(after.actorRole !== undefined ? { actorRole: after.actorRole } : {}),
      ...(after.credentialFingerprint !== undefined
        ? { credentialFingerprint: after.credentialFingerprint }
        : {}),
    }
    return opts.ownWrite ? opts.ownWrite(ex, i) : ex
  }
  const w1 = ownWrite(1, OWN_CANARY_1),
    w2 = ownWrite(2, OWN_CANARY_2)
  const data = structuredClone(jsonOf(after))
  const cross = crossRowsOf(data, mutation)
  // No listed cross row: the host's control read could show no own rows either; the input stays witness-free.
  if (cross.length === 0) return input
  for (const { list, row } of cross) {
    for (const [i, c] of [
      [1, OWN_CANARY_1],
      [2, OWN_CANARY_2],
    ] as const) {
      const copy = swapDeep(row, swapsOf(c)) as Rec
      for (const [k, v] of Object.entries(copy)) {
        if (fold(k) !== 'id' || String(v) === ownFkId) continue
        copy[k] = typeof v === 'number' ? v + 100_000 * i : `${String(v)}_own${i}`
      }
      list.push(opts.ownRow ? opts.ownRow(copy, i) : copy)
    }
  }
  const control: TenancyCanaryExchange = {
    ...after,
    exchangeId: `${after.exchangeId}::ctl`,
    ...stamps(after),
    responseBody: JSON.stringify(data),
    ...(after.responseJson !== undefined ? { responseJson: data } : {}),
  }
  const reader = { ownerPersona: after.actorPersona ?? '', ownerTenant: after.actorTenant ?? '' }
  return {
    ...input,
    hostMintLedger: [
      ...input.hostMintLedger,
      { canary: OWN_CANARY_1, ...reader, purpose: 'attacker_mutation' },
      { canary: OWN_CANARY_2, ...reader, purpose: 'attacker_mutation' },
    ],
    secondaryFkAttachWitness: {
      kind: 'own_fk_differential',
      ownFkId,
      ownWrites: [
        { exchange: w1, canary: OWN_CANARY_1 },
        { exchange: w2, canary: OWN_CANARY_2 },
      ],
      controlAfterRead: control,
    },
    ...(opts.inTranscript === true
      ? { transcript: [...(input.transcript ?? []), w1, w2, control] }
      : {}),
  }
}

/** The exchange ids every corpus `ownFkWitness` pin names (its arms never join a builder's proof transcript). */
export const CORPUS_WITNESS_ARM_IDS: ReadonlySet<string> = new Set([
  'own_write_1',
  'own_write_2',
  'control_after',
])
