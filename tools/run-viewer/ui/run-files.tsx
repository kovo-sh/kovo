/** A run's working files, with the ones that were not copied shown in their place. */
import { Notice } from '../../../src/components/run-timeline/page-frame.tsx'
import { NOTE, PRE } from '../../../src/components/run-timeline/detail-parts.tsx'
import { fmtN, plural } from '../../../src/components/run/format.ts'
import { assertNever } from '../../../src/shared/run-status.ts'
import type { FileContent, RunFiles } from '../shared.ts'
import { useJson } from './use-json.ts'

const filesPath = (runId: string): string => `/api/runs/${encodeURIComponent(runId)}/files`

export function RunFilesView({
  runId,
  file,
  onOpen,
}: {
  runId: string
  file: string | null
  onOpen: (path: string) => void
}) {
  const state = useJson<RunFiles>(filesPath(runId), null)
  if (state.kind === 'loading') return <p className={`${NOTE} p-[18px]`}>Loading…</p>
  if (state.kind === 'failed') return <p className={`${NOTE} p-[18px]`}>{state.message}</p>
  const { text, files } = state.data
  const prefix = (path: string) => path.replace(`/${runId}/`, '/')
  return (
    <>
      {text.kind === 'withheld' && <Notice>Working files are hidden: {text.reason}.</Notice>}
      <div className="flex min-h-0 flex-1">
        <ul
          aria-label="Working files"
          className="m-0 w-[380px] flex-none list-none overflow-auto border-r border-line p-0 text-[12.5px]"
        >
          {files.length === 0 && <li className="px-[18px] py-3 text-fg-subtle">No files.</li>}
          {files.map(({ path, state: kept }) => (
            <li key={path} className="border-b border-line">
              <a
                href={`?${new URLSearchParams({ view: 'files', file: path })}`}
                aria-current={path === file ? 'true' : undefined}
                className="block px-[18px] py-1.5 text-fg no-underline hover:bg-hover aria-[current]:bg-press"
                onClick={event => {
                  if (event.ctrlKey || event.metaKey || event.shiftKey) return
                  event.preventDefault()
                  onOpen(path)
                }}
              >
                <span className="block font-mono text-[12px] [overflow-wrap:anywhere]">
                  {prefix(path)}
                </span>
                {kept.kind === 'kept' ? (
                  <span className="text-fg-subtle">{plural(kept.bytes, 'byte')}</span>
                ) : (
                  <span className="text-warn-text">{kept.reason}</span>
                )}
              </a>
            </li>
          ))}
        </ul>
        <div className="min-w-0 flex-1 overflow-auto p-[18px]">
          {file === null ? (
            <p className={NOTE}>{fmtN(files.length)} files. Pick one to read it.</p>
          ) : (
            <FileView key={file} runId={runId} path={file} />
          )}
        </div>
      </div>
    </>
  )
}

/** One file's text, or why there is none. `path` is under the run's data folder. */
export function FileView({ runId, path }: { runId: string; path: string }) {
  const query = new URLSearchParams({ path })
  const state = useJson<FileContent>(`${filesPath(runId)}?${query}`, null)
  if (state.kind === 'loading') return <p className={NOTE}>Loading…</p>
  if (state.kind === 'failed') return <p className={NOTE}>{state.message}</p>
  const { data } = state
  switch (data.kind) {
    case 'text':
      return <pre className={PRE}>{data.text}</pre>
    case 'not_text':
      return <p className={NOTE}>This file is not text, so it is not shown.</p>
    case 'not_copied':
      return <p className={NOTE}>This file was {data.reason}.</p>
    case 'withheld':
      return <p className={NOTE}>Hidden: {data.reason}.</p>
    default:
      return assertNever(data)
  }
}
