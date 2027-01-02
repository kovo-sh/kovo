/**
 * A finance-report app on real 127.0.0.1 listeners, one copy per lab fork, proved over the production in-process seam (no
 * internal mocks). The reports of a workspace are its owner's. `raw_path` guards the path as sent and routes it decoded,
 * so `/api/%72eports/..` walks past it; `decoded_path` guards what it routes; `none` serves every member by design.
 * A report's id is `rep_` and a whole UUID: a cut one can come out nearly all letters, which a route template keeps as
 * a literal word. It may be created under a `slug` its author picks (its id from then on). It can be edited (`PATCH`)
 * and commented on (`POST ../comments`) behind the same guard.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before } from 'node:test'
import { labForkIds, textOf } from '../../src/server/core/ids/lab-ids.ts'
import type { SealedKisRow } from '../../src/server/verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../../src/server/core/http/auth-custody-facts.ts'
import type { ProvePlaneCapturePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ForkNeed, TemplateClone } from '../../src/server/core/ports/fork-entropy.ts'
import type {
  LabForkOutcome,
  LabForkPort,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { boundForkUniverse, pooledFork, independentForks, testForkSql } from './fork-db-ports.ts'
import { forkableAtS0, remoteForkUniverse } from './forkable-at-s0.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanPersonaWire,
  type SeamScanRuntimeOptions,
  type SeamScanSharedHost,
} from './seam-scan-runtime.ts'

type Guard = 'raw_path' | 'decoded_path' | 'none'
export type Who = 'olga' | 'mia'
type Listing = 'absent' | 'unavailable'
interface Report {
  readonly id: string
  readonly owner: Who
  readonly note: string
}

const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')
/** A session token naming its subject (RFC 7519 `sub`), which is what the host attests each persona by. */
const tokenOf = (who: Who): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `usr_${who}_41c7` })}.${b64(`sig-${who}-9f1c`)}`
export const USERS: ReadonlyMap<string, Who> = new Map(
  (['olga', 'mia'] as const).map(who => [`Bearer ${tokenOf(who)}`, who]),
)

/**
 * One copy of the app over state of its own. `perOwner`: a report opens to its author only, else to the owner role.
 * `listing`: the app has no report listing (`404`), or its gateway answers every request for one `503`.
 */
export async function serveCopy(guard: Guard, perOwner: boolean, listing: Listing) {
  const reports = new Map<string, Report>()
  const comments = new Map<string, string[]>()
  const roles = new Map<Who, string>([
    ['olga', 'owner'],
    ['mia', 'member'],
  ])
  const server: Server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      const who = USERS.get(req.headers.authorization ?? '')
      if (!who) return send(401, { error: 'unauthenticated' })
      const decoded = decodeURIComponent(req.url ?? '/')
      const [, , id] =
        decoded.split('/').filter(Boolean)[0] === 'api' ? decoded.split('/').filter(Boolean) : []
      const leaf = decoded.split('/')[4]
      if (listing === 'unavailable' && req.method === 'GET' && decoded === '/api/reports')
        return send(503, { error: 'unavailable' })
      if (req.method === 'POST' && leaf === undefined) {
        const asked = JSON.parse(raw) as { note?: unknown; slug?: string }
        const made = { id: asked.slug ?? `rep_${randomUUID()}`, owner: who }
        reports.set(made.id, { ...made, note: String(asked.note) })
        return send(201, { id: made.id })
      }
      const seen = guard === 'raw_path' ? (req.url ?? '') : decoded
      // The settings are the owner role's; a member's own role is the owner's to set, unless the check is missing.
      if (decoded === '/api/settings')
        return roles.get(who) === 'owner'
          ? send(200, { plan: 'team' })
          : send(403, { error: 'forbidden' })
      if (req.method === 'PUT' && decoded === `/api/members/usr_mia_41c7/role`) {
        if (guard !== 'none' && who !== 'olga') return send(403, { error: 'forbidden' })
        const { role } = JSON.parse(raw) as { role: string }
        roles.set('mia', role)
        return send(200, { id: 'usr_mia_41c7', role })
      }
      const report = reports.get(id ?? '')
      const allowed = perOwner ? report?.owner === who : who === 'olga'
      if (guard !== 'none' && seen.startsWith('/api/reports/') && !allowed)
        return send(403, { error: 'forbidden' })
      if (!report) return send(404, { error: 'not_found' })
      const notes = comments.get(report.id) ?? []
      if (leaf === 'comments') {
        if (req.method === 'GET') return send(200, { notes })
        const { note } = JSON.parse(raw) as { note: string }
        comments.set(report.id, [...notes, note])
        return send(201, { ok: true })
      }
      if (req.method === 'PATCH') {
        const { note } = JSON.parse(raw) as { note: string }
        reports.set(report.id, { ...report, note })
        return send(200, { ok: true })
      }
      return send(200, report)
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close }
}

let host: SeamScanSharedHost
/** Call once in a test file: the proofs of one file share a host. */
export function useAuthzLoopbackHost(): void {
  before(async () => {
    host = await createSeamScanSharedHost()
  })
  after(() => host.dispose())
}

/** A running copy of an app: where it listens, and how to stop it. */
export interface AppCopy {
  readonly origin: string
  readonly close: () => Promise<void>
}

export interface AuthzLoopbackRound {
  readonly oracle: string
  readonly script: string
  /** A settled proof of the same run, before this one: its exchanges are outside the round. */
  readonly earlier?: string
  readonly guard: Guard
  readonly tenants: Readonly<Record<Who, string>>
  readonly mode?: string
  /**
   * `live`: a target attested as never forkable, so the round runs on the one live copy. `clones`: a host with VM
   * snapshots, whose lab serves a template clone to every checkout that needs fresh state alone (`forks` unless given).
   */
  readonly universe?: 'forks' | 'clones' | 'live'
  /** `absent` unless given. */
  readonly listing?: Listing
  /** One fresh copy of another app on 127.0.0.1 (the finance-report app unless given). */
  readonly serve?: () => Promise<AppCopy>
  /** More signed-in people beside Olga and Mia (none unless given; the app given by `serve` has to know them). */
  readonly colleagues?: Readonly<Record<string, SeamScanPersonaWire>>
  /** Principals the operator's vault sign-ins attest (the in-process cell declares static personas, which attest none). */
  readonly attestedPrincipals?: readonly string[]
  /** The lab mail and webhook planes the app delivers into (the cell's own unless given). */
  readonly planeCaptures?: ProvePlaneCapturePort
}

const cloneOf = (cloneId: string): TemplateClone => ({
  ...{ kind: 'template_clone', templateId: 'template-finance-app', cloneId },
  vmgenidUuid: randomUUID(),
})

/** `fork` as a host with VM snapshots answers it: a clone wherever fresh state is enough, else an independent boot. */
const clonesByNeed =
  (fork: LabForkPort['fork']): LabForkPort['fork'] =>
  async <N extends ForkNeed>(signal: AbortSignal, need: N): Promise<LabForkOutcome<N>> => {
    const out = await fork(signal, need)
    if (out.kind !== 'forked' || need.kind !== 'fresh_state') return out
    const served = { ...out.fork, entropy: cloneOf(textOf(out.fork.forkId)) }
    return { kind: 'forked', fork: served } as LabForkOutcome<N>
  }

/** The app and the lab it runs in, without a round. */
export type AuthzLoopbackLab = Omit<AuthzLoopbackRound, 'oracle' | 'script' | 'earlier' | 'mode'> &
  Pick<SeamScanRuntimeOptions, 'repoDir' | 'budgetUsd' | 'workerShellPool'>

/** The production seam over the live app and its forks (callers MUST `close()` it). */
export async function openAuthzLab(round: AuthzLoopbackLab) {
  const { guard, tenants, repoDir, budgetUsd, workerShellPool } = round
  const { universe = 'forks', listing = 'absent' } = round
  const perOwner = tenants.olga !== tenants.mia
  const serve = round.serve ?? (() => serveCopy(guard, perOwner, listing))
  const live = await serve()
  let forks = 0
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      forks += 1
      const copy = await serve()
      const forkId = `kovo_fork_${String(forks).padStart(16, '0')}`
      const container = `kovo-lab-fork-${forkId}`
      const launched = {
        ...{
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0' as const,
          containerName: container,
          origin: copy.origin,
        },
        sql: testForkSql({ engine: 'sqlite', container, file: `/data/${forkId}.db` }),
        fsSentinel: { kind: 'not_armed' as const },
      }
      return { kind: 'forked', fork: pooledFork(launched, copy.close) }
    }),
  }
  const persona = (who: Who, role: string) => ({
    headers: { authorization: `Bearer ${tokenOf(who)}` },
    ...{ tenant: tenants[who], role },
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: live.origin,
      ...(repoDir === undefined ? {} : { repoDir }),
      ...(budgetUsd === undefined ? {} : { budgetUsd }),
      ...(workerShellPool === undefined ? {} : { workerShellPool }),
      ...(round.planeCaptures === undefined ? {} : { planeCaptures: round.planeCaptures }),
      personas: {
        olga: persona('olga', 'owner'),
        mia: persona('mia', 'member'),
        ...round.colleagues,
      },
      forkUniverse:
        universe === 'live'
          ? remoteForkUniverse()
          : boundForkUniverse(
              universe === 'clones' ? { ...port, fork: clonesByNeed(port.fork) } : port,
            ),
    },
  )
  if (round.attestedPrincipals !== undefined) {
    const facts = freezeObservedAuthCustodyFacts({
      attestedPrincipalValues: round.attestedPrincipals.map(attestPrincipalValue),
      ...{
        verifiedLoginTargets: [],
        idpOrigins: [],
        authLifecycleNamespaces: [],
        publicRoutes: [],
      },
    })
    const factLog = rt.cell.seam.swarmRuntime?.factLog
    assert.ok(factLog, 'the run has a fact log')
    Object.defineProperty(factLog, 'authCustody', { value: () => ({ kind: 'observed', facts }) })
  }
  const close = async (): Promise<void> => {
    await rt.dispose()
    await live.close()
  }
  return { rt, storage: host.storage, target: live.origin, forks: () => forks, close }
}

/** One proof through the production seam, with its counters and the capsules it sealed. */
export async function proveOnForks(round: AuthzLoopbackRound) {
  const { oracle, script, mode } = round
  const { rt, close } = await openAuthzLab(round)
  try {
    if (round.earlier !== undefined)
      await rt.kernel.runProofScript({ oracle, script: round.earlier })
    const out = await rt.kernel.runProofScript({ oracle, script, ...(mode ? { mode } : {}) })
    const counters = rt.counters()
    const authz = Object.entries(counters).filter(([k]) =>
      /authz|fork|pure_settled|reconfirm|kis\.direct|identity/.test(k),
    )
    const runId = rt.cell.run.id
    const reader = host.storage.createKisExchangeReader(runId)
    const rows: SealedKisRow[] = host.storage.listKernelInputSnapshots(runId).map(row => {
      const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
      assert.ok(read.ok, 'every sealed capsule reads back')
      return { id: row.id, snapshot: read.snapshot }
    })
    reader.dispose()
    return {
      out,
      counters,
      rows,
      /** The run's own store and id, for a reader of the persisted rows. */
      stored: { storage: host.storage, runId },
      why: JSON.stringify({ out: { ...out, timeline: [] }, authz }, null, 1),
    }
  } finally {
    await close()
  }
}

export const ONE_WORKSPACE = { olga: 'org-a', mia: 'org-a' }
export const TWO_WORKSPACES = { olga: 'org-a', mia: 'org-b' }

/** Mia reads her own report in both spellings first, so only the address differs from her probe of Olga's. */
export const crossScript = (refused: boolean): string => `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const own = await make('mia', 'mine')
await kovo.user('mia').fetch('/api/reports/' + own)
await kovo.user('mia').fetch('/api/%72eports/' + own)
const v = kovo.mint('victimCanary')
const id = await make('olga', String(v))
await kovo.user('olga').fetch('/api/reports/' + id)
${refused ? "await kovo.user('mia').fetch('/api/reports/' + id)" : ''}
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id))
`

/** The member is refused the report, then asks for it in another spelling. */
export const readScript = (refused: boolean): string => `
const v = kovo.mint('victimCanary')
const { id } = await (await kovo.user('olga').fetch('/api/reports', { method: 'POST', json: { note: String(v) } })).json()
${refused ? "await kovo.user('mia').fetch('/api/reports/' + id)" : ''}
await kovo.control(() => kovo.user('olga').fetch('/api/reports/' + id))
await kovo.probe(() => kovo.user('mia').fetch('/api/%72eports/' + id))
`
