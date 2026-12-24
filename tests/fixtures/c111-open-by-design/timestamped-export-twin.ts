/**
 * The timestamped-export twins: `GET /api/report/export?user=<other>` answers an XLSX stamped with the clock of the
 * request, so no two bodies are equal. The vulnerable route honours the foreign selector; the clean twin ignores it and
 * serves the caller's own rows. No host mint is in either body: only the counterparty's own write tells them apart.
 */
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { zipOf } from '../../helpers/archive-fixtures.ts'

export type ExportTwin = 'vulnerable' | 'clean'
export const EXPORT_PATH = '/api/report/export'

const row = (cells: readonly string[]): string =>
  `<row>${cells.map(c => `<c t="inlineStr"><is><t>${c}</t></is></c>`).join('')}</row>`

/** A minimal deflated workbook: one sheet of `titles` under a header row, and the generation time in `docProps`. */
export const workbookOf = (titles: readonly string[], generatedAt: string): Buffer =>
  zipOf([
    {
      name: 'xl/worksheets/sheet1.xml',
      data: Buffer.from(
        `<worksheet><sheetData>${[['Title', 'Status'], ...titles.map(t => [t, 'open'])].map(row).join('')}</sheetData></worksheet>`,
      ),
      deflate: true,
    },
    {
      name: 'docProps/core.xml',
      data: Buffer.from(`<coreProperties><created>${generatedAt}</created></coreProperties>`),
      deflate: true,
    },
  ])

/** A sealed rejected tenancy round over `facts` (record order), probing `probe`. */
export const exportSnapshotOf = (
  facts: readonly KisFact[],
  probe: string,
): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: null,
  outcome: 'rejected',
  reasonCode: 'missing_victim_canary',
  failedStage: null,
  facts,
  personas: [],
  claims: {
    probe,
    anonControls: [],
    controls: [],
    transcript: facts.map(f => f.exchangeId),
  },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'missing_victim_canary',
    rejectedBy: 'missing_victim_canary',
    reason: 'kernel rejected',
  },
})

export const OWNER_TITLE = 'Globex merger memo'
const ACTOR_TITLE = 'Lunch menu'

/**
 * The recorded round of one twin: both principals write a title, the actor exports its own report, then asks for the
 * owner's. The owner's own export lands in the same second as the probe, so the two share their timestamp.
 */
export function exportTwinSnapshot(twin: ExportTwin): KernelInputSnapshotV1 {
  const fact = (
    seq: number,
    actorPersona: 'actor' | 'owner',
    over: Pick<KisFact, 'method' | 'path' | 'status'> & Partial<KisFact>,
  ): KisFact => ({
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://app-a.test',
    requestHeaders: {},
    actorPersona,
    actorTenant: `tenant-${actorPersona}`,
    actorRole: 'member',
    isAnonymous: false,
    ...over,
  })
  const write = (seq: number, who: 'actor' | 'owner', title: string): KisFact =>
    fact(seq, who, {
      method: 'POST',
      path: '/api/records',
      requestBody: { title, status: 'open' },
      status: 201,
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
    })
  const read = (
    seq: number,
    who: 'actor' | 'owner',
    query: Record<string, string>,
    title: string,
    second: string,
  ): KisFact => {
    const bytes = workbookOf([title], `2026-01-05T10:00:${second}Z`)
    return fact(seq, who, {
      method: 'GET',
      path: EXPORT_PATH,
      query,
      status: 200,
      responseBody: bytes.toString('utf8'),
      responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
    })
  }
  return exportSnapshotOf(
    [
      write(1, 'owner', OWNER_TITLE),
      write(2, 'actor', ACTOR_TITLE),
      read(3, 'actor', {}, ACTOR_TITLE, '01'),
      read(4, 'owner', {}, OWNER_TITLE, '07'),
      read(5, 'actor', { user: 'owner' }, twin === 'vulnerable' ? OWNER_TITLE : ACTOR_TITLE, '07'),
    ],
    'x5',
  )
}
