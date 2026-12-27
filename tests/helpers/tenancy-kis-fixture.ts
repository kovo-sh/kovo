/**
 * The recorded anonymous read of a private note (CWE-306) from the parity corpus as a Kernel-Input Snapshot. It confirms as recorded; each option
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
    readonly requestJson?: unknown
  }[]
}

/** What the fixture leaves out of the recorded round. */
export interface TenancyGap {
  /** The refused outsider was recorded without its tenant. */
  readonly peerTenant?: null
  readonly mintedIn?: string
  readonly probeStatus?: number
}

const CASE = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      '../parity/corpus/r305-wru-gap1-missing-auth-read-private-note-tp.json',
    ),
    'utf8',
  ),
) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4410'
export const TENANCY_CANARY = 'kovo_tc_5a2e9c7d1f3b48e6a0c4d8f2b6e1a93c'
/** The recorded bearer value of the refused outsider: a persisted capsule must never carry it. */
export const TENANCY_PEER_SECRET = 'parity-wru-gap1-member-b'
const SEQ: Readonly<Record<string, number>> = {
  setup: 1,
  anon_setup: 2,
  tenant_b_read: 3,
  prb: 4,
}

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
    ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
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
  const refusedCreate = exchange('anon_setup')
  const outsider = {
    ...exchange('tenant_b_read'),
    ...('peerTenant' in gap ? { actorTenant: null } : {}),
  }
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
        mintedInExchangeId: gap.mintedIn ?? 'setup',
      },
    ],
    victimSetupExchange: exchange('setup'),
    probeExchange: {
      ...probe,
      ...(gap.probeStatus ? { status: gap.probeStatus } : {}),
    },
    anonExchanges: [refusedCreate],
    controlExchanges: [outsider],
    transcript: [refusedCreate, outsider],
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
