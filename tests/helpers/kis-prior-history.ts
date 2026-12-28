/**
 * A synthetic run history for the KIS sanitizer: one growing list of prior exchanges that every proof of the run settles
 * against, with credentials on every recorded plane. Each proof mints its own canary and re-captures the shared history
 * as fresh objects, exactly as a live capture does.
 */
import { createHash } from 'node:crypto'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'

const hex = (seed: string): string => createHash('sha256').update(seed).digest('hex')
const b64 = (v: unknown): string => Buffer.from(JSON.stringify(v)).toString('base64url')

/** The bearer of principal `n`: a compact JWS, so its seal keeps the JWS shape. */
export const bearerOf = (n: number): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: `user-${n}`, iat: 1_700_000_000 + n })}.${hex(`sig-${n}`).slice(0, 43)}`

/** A share token some exchange issues in a credential field and another one spells as a path segment. */
export const shareTokenOf = (n: number): string => `shr_${hex(`share-${n}`).slice(0, 24)}`

const rowsOf = (n: number, rows: number): object[] =>
  Array.from({ length: rows }, (_, i) => ({
    id: `rec_${hex(`${n}/${i}`).slice(0, 12)}`,
    title: `Quarterly report ${n}-${i}`,
    url: `https://app-a.example.test/api/reports/${n * 100 + i}?page=${i}&sort=name`,
    note: 'plain prose with a colon: value, and an equals=sign for the header and pair patterns',
    updated_at: '2026-01-02T03:04:05.000Z',
  }))

/** The `n`th exchange of the run, as a freshly captured fact. */
export function priorFactOf(n: number, rows: number): KisFact {
  const user = n % 5
  const base = {
    ...{ exchangeId: `x${n}`, seq: n + 1, origin: 'https://app-a.example.test', status: 200 },
    ...{
      actorPersona: `user_${user}`,
      actorTenant: `t-${user % 2}`,
      sentOrder: 2 * n,
      doneOrder: 2 * n + 1,
    },
    credentialFingerprint: `fp-user-${user}`,
  }
  const requestHeaders = {
    authorization: `Bearer ${bearerOf(user)}`,
    cookie: `sid=${hex(`sid-${user}`)}; theme=dark`,
    accept: 'application/json',
  }
  const responseHeaders = {
    'content-type': 'application/json',
    etag: `W/"${hex(`etag-${n}`).slice(0, 20)}"`,
  }
  switch (n % 4) {
    case 0: {
      const body = JSON.stringify({ share_token: shareTokenOf(n), rows: rowsOf(n, rows) })
      return {
        ...base,
        ...{ method: 'POST', path: '/api/shares', requestHeaders },
        requestBody: JSON.stringify({ title: `t${n}`, password: `hunter2-${user}` }),
        responseHeaders: { ...responseHeaders, 'content-length': String(Buffer.byteLength(body)) },
        responseBody: body,
      }
    }
    case 1:
      return {
        ...base,
        ...{ method: 'GET', path: `/api/shares/${shareTokenOf(n - 1)}`, requestHeaders },
        responseHeaders,
        responseBody: JSON.stringify({
          relayed: `see ${shareTokenOf(n - 1)}`,
          rows: rowsOf(n, rows),
        }),
      }
    case 2:
      return {
        ...base,
        ...{ method: 'POST', path: `/login?next=%2Fhome&token=${hex(`q-${n}`)}` },
        requestHeaders: { ...requestHeaders, 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: `email=user${user}%40example.test&csrf_token=${hex(`csrf-${n}`)}&password=hunter2-${user}`,
        responseHeaders: {
          ...{ 'content-type': 'text/html', location: `/home?session_id=${hex(`s-${n}`)}` },
          'set-cookie': `sid=${hex(`sid-${user}`)}; Path=/; HttpOnly`,
        },
        responseBody: `<html><body>${rowsOf(n, rows)
          .map(r => `<p>${JSON.stringify(r)}</p>`)
          .join('\n')}</body></html>`,
      }
    default:
      return {
        ...base,
        ...{ method: 'GET', path: `/api/reports/${n}?page=1`, requestHeaders, responseHeaders },
        responseBody: JSON.stringify({ rows: rowsOf(n, rows), api_key: `sk-${hex(`k-${n}`)}` }),
      }
  }
}

/** Proof `p` over the first `priors` exchanges of the run: its own canary, plus a probe that reads a prior share. */
export function proofCapsuleOf(p: number, priors: number, rows: number): KernelInputSnapshotV1 {
  const canary = `kovo-canary-${hex(`canary-${p}`).slice(0, 16)}`
  const probe: KisFact = {
    ...priorFactOf(1, rows),
    ...{
      exchangeId: `probe-${p}`,
      seq: priors + 1,
      sentOrder: 2 * priors,
      doneOrder: 2 * priors + 1,
    },
    ...{ actorPersona: 'user_3', actorTenant: 't-1' },
    responseBody: JSON.stringify({ note: canary, secret: `${canary}-tail`, owner: 'user_0' }),
  }
  return {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'probe_not_substantive', failedStage: null, policyPremise: null },
    facts: [...Array.from({ length: priors }, (_, n) => priorFactOf(n, rows)), probe],
    personas: [{ handle: 'user_0', tenantRef: 't-0', role: 'member' }],
    claims: {
      ...{
        mode: 'read',
        probe: probe.exchangeId,
        anchor: 'x0',
        anonControls: [],
        controls: ['x0'],
      },
      ...{ transcript: ['x0', probe.exchangeId], victimCanary: canary },
    },
    canaries: [
      {
        ...{ value: canary, purpose: 'victim', ownerPersona: 'user_0', ownerTenant: 't-0' },
        ...{ mintedInExchangeId: 'x0', mintedSeq: 1 },
      },
    ],
    verdict: {
      ...{ confirmed: false, reasonCode: 'probe_not_substantive', rejectedBy: 'tenancy' },
      reason: `saw Bearer ${bearerOf(0)}`,
    },
  }
}
