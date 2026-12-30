import { useEffect, useState } from 'react'
import { readAuditLogAction } from '../../actions-pro.ts'
import { Badge } from '../ui/badge.tsx'
import { Button } from '../ui/button.tsx'
import { Card } from '../ui/card.tsx'
import { ownsWorkspace } from './LicenseSettingsCard.tsx'
import type { WorkspaceAccess } from './LicenseSettingsCard.tsx'

type AuditLog = Extract<Awaited<ReturnType<typeof readAuditLogAction>>, { kind: 'entries' }>

const COLUMNS = ['Time (UTC)', 'Who', 'Action', 'Target', 'Result'] as const
const utcTime = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ')

function AuditEntries() {
  const [log, setLog] = useState<AuditLog | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function load(beforeSeq: number | null) {
    setLoading(true)
    setError('')
    try {
      const page = await readAuditLogAction({ data: { beforeSeq } })
      if (page.kind === 'entries') {
        setLog(prev => ({
          ...page,
          entries: beforeSeq === null ? page.entries : [...(prev?.entries ?? []), ...page.entries],
        }))
      }
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Kovo could not load the audit log.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void load(null)
  }, [])

  return (
    <Card className="overflow-hidden border-line">
      <div className="flex min-h-[47px] flex-wrap items-center gap-2.5 px-4 py-2.5">
        {log &&
          (log.chain.valid ? (
            <Badge variant="ok" data-testid="audit-chain-badge">
              Hash chain verified
            </Badge>
          ) : (
            <Badge
              variant="danger"
              data-testid="audit-chain-badge"
            >{`Hash chain broken at entry ${log.chain.brokenAtSeq ?? '?'}`}</Badge>
          ))}
        <span className="text-[12px] tabular-nums text-fg-subtle">
          {log ? `${log.chain.count} entries checked` : 'Checking…'}
        </span>
        <span className="min-w-2 flex-1" />
        <Button type="button" variant="outline" disabled={loading} onClick={() => void load(null)}>
          Refresh
        </Button>
      </div>
      {error && (
        <div
          role="alert"
          className="border-t border-line bg-danger-soft px-4 py-[9px] text-[12px] text-danger"
        >
          {error}
        </div>
      )}
      {log && log.entries.length > 0 && (
        <div className="overflow-x-auto border-t border-line">
          <table
            className="w-full border-collapse text-left text-[12px]"
            data-testid="audit-entries"
          >
            <thead className="text-fg-subtle">
              <tr>
                {COLUMNS.map(column => (
                  <th key={column} scope="col" className="px-4 py-2 font-medium whitespace-nowrap">
                    {column}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {log.entries.map(entry => (
                <tr key={entry.seq} className="border-t border-line text-fg">
                  <td className="px-4 py-2 whitespace-nowrap tabular-nums text-fg-muted">
                    {utcTime(entry.createdAt)}
                  </td>
                  <td className="px-4 py-2 whitespace-nowrap font-medium">{entry.actor}</td>
                  <td className="px-4 py-2 font-mono">{entry.action}</td>
                  <td className="px-4 py-2 text-fg-muted [overflow-wrap:anywhere]">
                    {entry.resourceId ?? entry.resourceKind}
                  </td>
                  <td className="px-4 py-2">
                    <Badge variant={entry.outcome === 'denied' ? 'danger' : 'neutral'}>
                      {entry.outcome}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {log?.olderThanSeq != null && (
        <div className="border-t border-line px-4 py-2.5">
          <Button
            type="button"
            variant="outline"
            disabled={loading}
            onClick={() => void load(log.olderThanSeq)}
          >
            Load older entries
          </Button>
        </div>
      )}
    </Card>
  )
}

/** Settings → Audit Log: who did what, newest first, with the hash chain checked on every load. */
export function AuditLogTab({ access }: { access: WorkspaceAccess }) {
  const note =
    access.license.kind === 'oss'
      ? 'The audit log page needs a Kovo Pro license. Add a key in the License tab.'
      : ownsWorkspace(access.actor)
        ? null
        : 'Only an admin can read the audit log.'
  return (
    <section
      className="flex flex-col gap-3.5"
      aria-labelledby="audit-heading"
      data-testid="audit-log"
    >
      <h2
        id="audit-heading"
        className="m-0 text-[16px] font-semibold leading-[22px] tracking-[-0.015em] text-fg"
      >
        Audit log
      </h2>
      {note ? (
        <Card className="border-line px-4 py-3.5 text-[12.5px] text-fg-muted">{note}</Card>
      ) : (
        <AuditEntries />
      )}
    </section>
  )
}
