// Worker inspector evidence helpers (split from `workflow-inspector.tsx`): the worker's shell & artifact cards and
// the read-only run-file viewer over the run's jailed, scrubbed `scratch/<runId>` / `artifacts/<runId>` roots
// (`listRunFilesAction` / `readRunFileSliceAction`). Nothing loads until the viewer disclosure is opened.
import { useEffect, useState } from 'react'
import { listRunFilesAction, readRunFileSliceAction } from '../../../actions.ts'
import type { WorkerSessionData } from '../../../shared/worker-session.ts'
import { Disclosure, InlineError, Section, Tag } from '../display.tsx'
import { fmtN, fmtTimeS, operatorErrorCopy } from '../format.ts'
import { Icon } from '../icons.tsx'
import { useLinks } from '../nav.tsx'
import { cn, runBtn, RW } from '../tw.ts'
import { LocalTime } from '../turn-format.ts'

const PRE = cn(RW.pre, 'my-1.5 mb-1 max-h-[260px] text-[11.5px] leading-[17px]')
const NONE = 'my-3 text-[12.5px] text-fg-subtle'
const ROW_BTN = [
  'flex h-auto min-h-7 w-full cursor-pointer items-center gap-2 whitespace-normal rounded-none border-0 bg-transparent',
  'px-[9px] py-1 text-left font-sans text-[12px] text-fg shadow-none transition-colors duration-[var(--d1)] hover:bg-hover',
  'disabled:cursor-default disabled:text-fg-subtle disabled:hover:bg-transparent',
].join(' ')

const ART_BTN = [
  'flex min-h-8 w-full cursor-pointer items-center gap-2 rounded-none border-0 bg-transparent px-[9px] text-left font-sans',
  'text-fg-subtle shadow-none transition-colors duration-[var(--d1)] hover:bg-hover',
].join(' ')
const EXIT_PILL = [
  'inline-flex h-[18px] flex-none items-center rounded-[9px] bg-sunk px-1.5 font-mono text-[10.5px]',
  'shadow-[inset_0_0_0_1px_var(--line-2)]',
].join(' ')

/** The worker's shell runs and artifacts (first card open). */
export function WorkerArtifacts({ arts }: { arts: WorkerSessionData['artifacts'] }) {
  const links = useLinks()
  const [open, setOpen] = useState<Record<string, boolean>>({})
  if (!arts.length) return null
  return (
    <Section title="Shell & artifacts" right={arts.length}>
      {arts.map((art, i) => {
        const isOpen = open[art.id] ?? i === 0
        const shell = !!art.command
        return (
          <div
            key={art.id}
            className="mb-1.5 overflow-hidden rounded-[7px] shadow-[inset_0_0_0_1px_var(--line)]"
          >
            <button
              type="button"
              className={ART_BTN}
              onClick={() => setOpen(o => ({ ...o, [art.id]: !isOpen }))}
              aria-expanded={isOpen}
            >
              {shell ? (
                <span className={cn(EXIT_PILL, art.exitStatus ? 'text-danger' : 'text-fg-muted')}>
                  exit {art.exitStatus ?? 0}
                </span>
              ) : (
                <Tag>{art.kind}</Tag>
              )}
              <code className="min-w-0 flex-1 truncate font-mono text-[11.5px] text-fg">
                {shell ? art.command : art.title}
              </code>
              <Icon name={isOpen ? 'chevU' : 'chevD'} size={12} />
            </button>
            {isOpen && (
              <div className="border-t border-line px-[9px] pb-2">
                <div className="flex items-center justify-between gap-2 pt-1.5 text-[11.5px] text-fg-subtle">
                  <span>
                    {art.title} · <LocalTime ms={art.createdAt} format={fmtTimeS} />
                  </span>
                  <button
                    type="button"
                    className={runBtn({ variant: 'ghost', size: 'xs' })}
                    onClick={() => links.evidence(art.id)}
                  >
                    Open
                    <Icon name="ext" />
                  </button>
                </div>
                {shell ? (
                  <>
                    {art.stdout && <pre className={PRE}>{art.stdout}</pre>}
                    {art.stderr && <pre className={cn(PRE, 'text-danger')}>{art.stderr}</pre>}
                    {!art.stdout && !art.stderr && <p className={NONE}>No stdout or stderr.</p>}
                  </>
                ) : art.preview === null ? (
                  <p className={NONE}>The saved file could not be read.</p>
                ) : (
                  <pre className={PRE}>{art.preview || '(empty artifact)'}</pre>
                )}
              </div>
            )}
          </div>
        )
      })}
    </Section>
  )
}

// ---------------------------------------------------------------- run files

type Root = 'scratch' | 'artifacts'
type Listing = Awaited<ReturnType<typeof listRunFilesAction>>
type Slice = Awaited<ReturnType<typeof readRunFileSliceAction>>
type Load<T> = { loading: true } | { loading: false; data: T } | { loading: false; error: string }

const ROOTS: [Root, string][] = [
  ['scratch', 'Scratch'],
  ['artifacts', 'Artifacts'],
]

const fmtBytes = (n: number) =>
  n < 1024
    ? `${fmtN(n)} B`
    : n < 1024 * 1024
      ? `${(n / 1024).toFixed(1)} KB`
      : `${(n / (1024 * 1024)).toFixed(1)} MB`

/** Collapsed-by-default viewer; mounts (and fetches) only when opened. */
export function RunFilesViewer({ runId, projectId }: { runId: string; projectId: string }) {
  return (
    <Disclosure title="Run files" right="read-only · scrubbed">
      <RunFilesBrowser runId={runId} projectId={projectId} />
    </Disclosure>
  )
}

function RunFilesBrowser({ runId, projectId }: { runId: string; projectId: string }) {
  const [root, setRoot] = useState<Root>('scratch')
  const [dir, setDir] = useState('')
  const [file, setFile] = useState<string | null>(null)
  const [nonce, setNonce] = useState(0)
  const [list, setList] = useState<Load<Listing>>({ loading: true })
  useEffect(() => {
    let live = true
    setList({ loading: true })
    listRunFilesAction({ data: { projectId, runId, root, path: dir } })
      .then(data => {
        if (live) setList({ loading: false, data })
      })
      .catch(err => {
        if (live) setList({ loading: false, error: operatorErrorCopy(err) })
      })
    return () => {
      live = false
    }
  }, [projectId, runId, root, dir, nonce])
  const crumbs = dir ? dir.split('/') : []
  const go = (next: string) => {
    setDir(next)
    setFile(null)
  }
  return (
    <div data-run-files="" className="min-w-0">
      <div
        className="mb-1.5 flex flex-wrap items-center gap-1"
        role="tablist"
        aria-label="Run file roots"
      >
        {ROOTS.map(([k, label]) => (
          <button
            key={k}
            type="button"
            role="tab"
            aria-selected={root === k}
            className={cn(
              runBtn({ variant: root === k ? 'ghostOn' : 'ghost', size: 'xs' }),
              'h-auto whitespace-normal shadow-none',
            )}
            onClick={() => {
              setRoot(k)
              go('')
            }}
          >
            {label}
          </button>
        ))}
        <button
          type="button"
          className={cn(runBtn({ variant: 'ghost', size: 'xs' }), 'ml-auto')}
          onClick={() => setNonce(n => n + 1)}
        >
          Refresh
        </button>
      </div>
      <nav
        aria-label="Run file path"
        className="mb-1.5 flex min-w-0 flex-wrap items-center gap-0.5 font-mono text-[11.5px] text-fg-subtle [overflow-wrap:anywhere]"
      >
        <button
          type="button"
          className={cn(runBtn({ variant: 'link' }), 'h-auto whitespace-normal shadow-none')}
          onClick={() => go('')}
        >
          {root}
        </button>
        {crumbs.map((c, i) => (
          <span key={i} className="inline-flex min-w-0 items-center gap-0.5">
            /
            <button
              type="button"
              className={cn(
                runBtn({ variant: 'link' }),
                'h-auto min-w-0 whitespace-normal break-all shadow-none',
              )}
              onClick={() => go(crumbs.slice(0, i + 1).join('/'))}
            >
              {c}
            </button>
          </span>
        ))}
      </nav>
      {list.loading ? (
        <p className={NONE}>Loading…</p>
      ) : 'error' in list ? (
        <InlineError title={list.error} onRetry={() => setNonce(n => n + 1)} />
      ) : (
        <FileList listing={list.data} selected={file} onDir={go} onFile={setFile} />
      )}
      {file && (
        <FilePreview
          key={`${root}:${file}`}
          runId={runId}
          projectId={projectId}
          root={root}
          path={file}
        />
      )}
    </div>
  )
}

function FileList({
  listing,
  selected,
  onDir,
  onFile,
}: {
  listing: Listing
  selected: string | null
  onDir: (path: string) => void
  onFile: (path: string) => void
}) {
  if (!listing.rootExists) return <p className={NONE}>This run has no files here yet.</p>
  if (!listing.entries.length) return <p className={NONE}>Empty directory.</p>
  return (
    <div className="mb-1.5 overflow-hidden rounded-[7px] shadow-[inset_0_0_0_1px_var(--line)]">
      {listing.entries.map(e => {
        const openable = e.path !== null && (e.kind === 'dir' || e.kind === 'file')
        const meta = e.kind === 'dir' ? 'dir' : e.kind === 'file' ? fmtBytes(e.sizeBytes) : e.kind
        return (
          <button
            key={e.name}
            type="button"
            disabled={!openable}
            aria-current={e.path !== null && e.path === selected ? 'true' : undefined}
            title={
              e.path === null
                ? 'Name contains a scrubbed secret'
                : e.kind === 'symlink'
                  ? 'Symlinks are never followed'
                  : undefined
            }
            className={cn(ROW_BTN, e.path !== null && e.path === selected && 'bg-press')}
            onClick={() => {
              if (e.path === null) return
              if (e.kind === 'dir') onDir(e.path)
              else onFile(e.path)
            }}
          >
            <Icon
              name={e.kind === 'dir' ? 'chevR' : e.kind === 'file' ? 'list' : 'slash'}
              size={11}
              className="flex-none text-fg-subtle"
            />
            <span className="min-w-0 flex-1 break-all font-mono text-[11.5px]">{e.name}</span>
            <span className="flex-none text-[11px] tabular-nums text-fg-subtle">{meta}</span>
          </button>
        )
      })}
      {listing.nextOffset !== null && (
        <p className="m-0 px-[9px] py-1 text-[11.5px] text-fg-subtle">
          Showing {fmtN(listing.entries.length)} of {fmtN(listing.totalEntries)} entries.
        </p>
      )}
    </div>
  )
}

/** One run file, read a page at a time. */
export function FilePreview({
  runId,
  projectId,
  root,
  path,
}: {
  runId: string
  projectId: string
  root: Root
  path: string
}) {
  const [pages, setPages] = useState<Slice[]>([])
  const [state, setState] = useState<{ loading: boolean; error?: string }>({ loading: true })
  const load = (offset: number) => {
    setState({ loading: true })
    readRunFileSliceAction({ data: { projectId, runId, root, path, offset } })
      .then(slice => {
        setPages(p => [...p, slice])
        setState({ loading: false })
      })
      .catch(err => setState({ loading: false, error: operatorErrorCopy(err) }))
  }
  useEffect(() => {
    load(0)
  }, [])
  const last = pages.at(-1)
  return (
    <div data-run-file-preview="" className="min-w-0">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 pt-1 text-[11.5px] text-fg-subtle">
        <code className="min-w-0 break-all font-mono text-fg">{path}</code>
        {last && (
          <span className="tabular-nums">
            {fmtBytes(last.endOffset)} of {fmtBytes(last.totalBytes)}
          </span>
        )}
      </div>
      {last?.binary ? (
        <p className={NONE}>Binary file — not shown.</p>
      ) : (
        pages.length > 0 && (
          <pre className={PRE}>{pages.map(p => p.text).join('') || '(empty file)'}</pre>
        )
      )}
      {state.error && (
        <InlineError title={state.error} onRetry={() => load(last?.nextOffset ?? 0)} />
      )}
      {state.loading ? (
        <p className={NONE}>Loading…</p>
      ) : (
        last?.nextOffset != null &&
        !state.error && (
          <button
            type="button"
            className={cn(
              runBtn({ variant: 'ghost', size: 'xs' }),
              'h-auto whitespace-normal shadow-none',
            )}
            onClick={() => load(last.nextOffset!)}
          >
            Load more
          </button>
        )
      )}
    </div>
  )
}
