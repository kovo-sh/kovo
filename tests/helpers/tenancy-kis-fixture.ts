/**
 * The recorded cross-tenant read of the parity corpus as a Kernel-Input Snapshot. It confirms as recorded; each option
 * takes away one host capability, so the unchanged kernel rejects it for exactly that gap. Shared by the KIS and
 * counterfactual suites.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../../src/server/kernel/index.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { judgeRecordedTenancy } from './recorded-tenancy-round.ts'

interface CorpusCase {
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string | null
    readonly status: number
    readonly responseHeaders?: Record<string, string>
    readonly body?: string
  }[]
}

/** What the fixture leaves out of the recorded round. */
export interface TenancyGap {
  readonly probeTenant?: null
  readonly mintedIn?: string
  readonly probeStatus?: number
}

const CASE = JSON.parse(
  readFileSync(
    join(import.meta.dirname, '../parity/corpus/v10-tenancy-canary-cross-tenant-read-tp.json'),
    'utf8',
  ),
) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4410'
export const TENANCY_CANARY = 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
/** The recorded bearer value of the probing persona: a persisted capsule must never carry it. */
export const TENANCY_PROBE_SECRET = 'parity-member-b-token'
const SEQ: Readonly<Record<string, number>> = { entitled: 1, prb: 2, denied: 3 }

function exchange(id: string): TenancyCanaryExchange {
  const e = CASE.exchanges.find(x => x.id === id)!
  const p = CASE.personas.find(x => x.handle === e.persona)
  return {
    exchangeId: e.id,
    seq: SEQ[e.id]!,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: {},
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    status: e.status,
    ...(e.responseHeaders ? { responseHeaders: e.responseHeaders } : {}),
    ...(e.body === undefined ? {} : { responseBody: e.body, responseJson: JSON.parse(e.body) }),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

export function tenancyInput(gap: TenancyGap = {}): TenancyCanaryInput {
  const probe = exchange('prb')
  const denied = exchange('denied')
  return {
    mode: 'read',
    victimCanary: TENANCY_CANARY,
    priorRunGrants: [],
    hostMintLedger: [
      {
        canary: TENANCY_CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: gap.mintedIn ?? 'entitled',
      },
    ],
    victimSetupExchange: exchange('entitled'),
    probeExchange: {
      ...probe,
      ...('probeTenant' in gap ? { actorTenant: null } : {}),
      ...(gap.probeStatus ? { status: gap.probeStatus } : {}),
    },
    anonExchanges: [denied],
    controlExchanges: [],
    transcript: [denied],
  }
}

export function tenancySnapshot(gap: TenancyGap = {}): KernelInputSnapshotV1 {
  const input = tenancyInput(gap)
  const personas = CASE.personas.map(p => ({
    handle: p.handle,
    tenantRef: p.tenant,
    role: p.role,
  }))
  return captureTenancyCanarySnapshot(input, judgeRecordedTenancy(input), { personas })
}
