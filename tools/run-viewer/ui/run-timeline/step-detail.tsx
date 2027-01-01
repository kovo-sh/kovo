/** One atomic step: when it ran, how it ended, and everything the host recorded about it. */
import { useState } from 'react'
import type { ReactNode } from 'react'
import type { LoopStepPage, TimelineStepPage } from './shown-answers.ts'
import { assertNever } from '../../../../src/shared/run-status.ts'
import { fmtN, plural } from '../../../../src/components/run/format.ts'
import { Icon } from '../../../../src/components/run/icons.tsx'
import { cn } from '../../../../src/components/run/tw.ts'
import { CopyPromptButton } from '../copy-prompt-button.tsx'
import { Block, Facts, NOTE, Table, Text, type FactRow } from './detail-parts.tsx'
import { LoopEndBody } from './loop-end-body.tsx'
import { LoopStepBody } from './loop-step-body.tsx'
import { PostLoopStepBody } from './post-loop-step-body.tsx'
import {
  atomStatus,
  endResultLabel,
  fmtSpan,
  reasonOf,
  resultLabel,
  stepTimeTexts,
} from './model.ts'
import { failedStepSubject } from './prompt-subjects.ts'
import { StatusLabel } from './timeline-table.tsx'

type Detail = NonNullable<Exclude<TimelineStepPage, { phase: string }>['detail']>
type SurfaceResult = Extract<Detail, { kind: 'endpoint_map_saved' }>['result']
type Skipped = Extract<SurfaceResult, { kind: 'skipped' }>
type Probe = Extract<Detail, { kind: 'origin_probed' }>
type StopReason = Extract<Probe['result'], { kind: 'stopped' }>['reason']
type SentRequest = Probe['requests'][number]
type LoginRequest = Extract<
  Extract<Detail, { kind: 'persona_login' }>['requests'],
  { kind: 'recorded' }
>['requests'][number]
type WrittenFile = Extract<Detail, { kind: 'sdk_docs_written' }>['files'][number]
/** Shows one written file's content; rendered only once its row is opened. */
type RenderFile = (path: string) => ReactNode

export function StepDetailView({
  page,
  now,
  renderFile,
}: {
  page: TimelineStepPage | LoopStepPage
  now: number
  renderFile: RenderFile
}) {
  const { row } = page
  const [started, took] = stepTimeTexts(row, now)
  return (
    <div className="flex flex-col gap-5 px-[18px] py-4" data-testid="timeline-step">
      <div className="flex flex-col gap-3">
        <h1 className="m-0 text-[16px] font-semibold text-fg [overflow-wrap:anywhere]">
          {row.name}
        </h1>
        <Facts
          rows={[
            ['Status', <StatusLabel key="status" status={atomStatus(row)} />],
            ...resultRows(page),
            ...('turn' in page
              ? ([
                  ['Agent', page.agent.name],
                  ...(page.turn ? [['Turn', page.turn.name] as const] : []),
                ] as const)
              : ([['Step', page.parent.name]] as const)),
            [row.startedAt === null ? 'When' : 'Started', started],
            ['Time', took],
          ]}
        />
      </div>
      <Outcome page={page} />
      {'turn' in page ? (
        <LoopStepBody page={page} renderFile={renderFile} />
      ) : 'phase' in page ? (
        page.phase === 'end_the_loop' ? (
          <LoopEndBody detail={page.detail} />
        ) : (
          <PostLoopStepBody page={page} />
        )
      ) : (
        page.detail && <DetailBody detail={page.detail} renderFile={renderFile} />
      )}
    </div>
  )
}

/** Only a tool call of the continuous loop, and a step of its end, has a result. */
function resultRows(page: TimelineStepPage | LoopStepPage): readonly FactRow[] {
  if ('phase' in page && page.phase === 'end_the_loop') {
    const ended = endResultLabel(page.row.result)
    return ended === null ? [] : [['Result', ended]]
  }
  if (!('turn' in page)) return []
  const { kind, result } = page.row
  if (kind !== 'tool_called' && kind !== 'relayed_tool_called') return []
  const reason = reasonOf(result)
  const label = result ? resultLabel(result) : page.row.state.kind === 'running' ? '—' : null
  return [
    ...(label === null ? [] : [['Result', label] as const]),
    ...(reason === null ? [] : [['Reason', reason] as const]),
  ]
}

type LoopState = LoopStepPage['row']['state']
const CUT_OFF: Record<Extract<LoopState, { kind: 'stopped' }>['reason'], string> = {
  run_stopped: 'This was cut off when the run stopped.',
  budget_spent: 'This was cut off because the run’s budget was spent.',
  deadline_passed: 'This was cut off when the run’s deadline passed.',
  stopped_by_root: 'This was cut off because the Root stopped the agent.',
  sibling_confirmed: 'This was cut off because another attempt of its group proved the agent’s lead.',
  empty_replies: 'The agent was stopped because the model kept replying with nothing.',
}

function Outcome({ page }: { page: TimelineStepPage | LoopStepPage }) {
  const { state } = page.row
  switch (state.kind) {
    case 'succeeded':
    case 'from_transcript':
      return null
    case 'running':
      return <p className={NOTE}>This step is still running. Its details appear when it ends.</p>
    case 'not_run':
      return <p className={NOTE}>Not run: {state.why}.</p>
    case 'stopped':
      return <p className={NOTE}>{CUT_OFF[state.reason]} That is not a failure.</p>
    case 'did_not_finish':
      return (
        <p className={cn(NOTE, 'text-danger')}>
          This step did not finish: the run stopped before the host recorded an end.
        </p>
      )
    case 'failed': {
      const { error } = state
      return (
        <Block title="Error">
          <div className="rounded-control bg-danger-soft px-3 py-2.5 text-danger" role="alert">
            <p className="m-0 font-mono text-[12px] font-medium [overflow-wrap:anywhere]">
              {[error.name, error.code].filter(Boolean).join(' · ')}
            </p>
            <p className="m-0 mt-1 whitespace-pre-wrap text-[12.5px] leading-[19px] [overflow-wrap:anywhere]">
              {error.message}
            </p>
          </div>
          {/* A step of an agent's turn gets its prompt in the chat, with the turn before it. */}
          {!('turn' in page) && (
            <div>
              <CopyPromptButton
                about={page.row.name}
                subject={() => failedStepSubject(page, error)}
              />
            </div>
          )}
        </Block>
      )
    }
    default:
      return assertNever(state)
  }
}

function DetailBody({ detail, renderFile }: { detail: Detail; renderFile: RenderFile }) {
  switch (detail.kind) {
    case 'personas_loaded':
      return (
        <Block title={plural(detail.personas.length, 'configured persona')}>
          <Table
            head={['Persona', 'Authenticates with', 'Signs in during Turn-0']}
            rows={detail.personas.map(persona => [
              persona.handle,
              persona.authKind,
              persona.signsIn ? 'Yes' : 'No',
            ])}
          />
        </Block>
      )
    case 'persona_login':
      return <LoginBody detail={detail} />
    case 'subdomains_found':
      return (
        <SurfaceBody
          result={detail.result}
          facts={ran => [
            ['Domains queried', fmtN(ran.queriedDomainCount)],
            ['Subdomains found', fmtN(ran.discoveredCount)],
            ['Added to scope', fmtN(ran.admittedCount)],
          ]}
        />
      )
    case 'mounted_repos_read':
      return (
        <SurfaceBody
          result={detail.result}
          facts={ran => [
            ['Repositories', fmtN(ran.repoCount)],
            ['Files', fmtN(ran.fileCount)],
          ]}
        />
      )
    case 'declared_surface_loaded':
      return (
        <SurfaceBody
          result={detail.result}
          facts={ran => [
            ['API specs', fmtN(ran.specCount)],
            ['Specs that could not be parsed', fmtN(ran.unparsedSpecCount)],
            ['Endpoints', fmtN(ran.endpointCount)],
            ['Parameters', fmtN(ran.parameterCount)],
            ['GraphQL routes', fmtN(ran.graphqlRouteCount)],
          ]}
        />
      )
    case 'origin_probed':
      return (
        <>
          <Facts
            rows={[
              ['Origin', detail.origin],
              ['Result', probeResult(detail.result)],
            ]}
          />
          <Requests requests={detail.requests} purposeOf={null} />
        </>
      )
    case 'endpoint_map_saved':
      return (
        <SurfaceBody
          result={detail.result}
          facts={ran => [
            ['Endpoints', fmtN(ran.endpointCount)],
            ['Parameters', fmtN(ran.parameterCount)],
          ]}
        />
      )
    case 'served_specs_checked':
      return (
        <>
          <SurfaceBody
            result={detail.result}
            facts={ran => [
              ['Origins checked', fmtN(ran.originCount)],
              ['Requests sent', fmtN(ran.requestCount)],
              ['Transport errors', fmtN(ran.transportErrorCount)],
              ['API specs found', fmtN(ran.specCount)],
              ['Endpoints', fmtN(ran.endpointCount)],
              ['Parameters', fmtN(ran.parameterCount)],
            ]}
          />
          {detail.result.kind === 'ran' && detail.result.stops.length > 0 && (
            <Block title="Origins stopped early">
              <Table
                head={['Origin', 'Reason']}
                rows={detail.result.stops.map(stop => [stop.origin, STOP_REASONS[stop.reason]])}
              />
            </Block>
          )}
        </>
      )
    case 'scratch_opened':
    case 'root_folder_created':
    case 'shared_folder_created':
    case 'root_bound_to_shared':
    case 'graph_overview_rendered':
    case 'surface_snapshot_read':
      return <p className={NOTE}>This step records only its time and outcome.</p>
    case 'sdk_docs_written':
    case 'persona_list_published':
    case 'operator_report_staged':
    case 'seed_manifest_published':
    case 'graph_summary_published':
    case 'repo_tree_and_routes_written':
    case 'structural_index_written':
    case 'route_coverage_written':
    case 'type_index_published':
    case 'manual_pages_published':
    case 'readme_published':
    case 'brief_repo_tree_published':
      return <Files files={detail.files} renderFile={renderFile} />
    case 'code_graph_not_run':
      return <p className={NOTE}>Not run: {SKIP_REASONS[detail.reason]}.</p>
    case 'repo_files_read':
      return (
        <>
          <Facts rows={[['Files read', fmtN(detail.fileCount)]]} />
          <Block title="Files skipped">
            {detail.skipped.length ? (
              <Table
                head={['Reason', 'Files']}
                rows={detail.skipped.map(skip => [skip.reason, fmtN(skip.fileCount)])}
              />
            ) : (
              <p className={NOTE}>None.</p>
            )}
          </Block>
        </>
      )
    case 'repo_files_parsed':
      return (
        <>
          <Facts
            rows={[
              ['Definitions', fmtN(detail.definitionCount)],
              ['Calls', fmtN(detail.callCount)],
            ]}
          />
          <Block title="Files with parse errors">
            <Lines items={detail.parseErrorFiles} />
          </Block>
        </>
      )
    case 'graph_database_written':
      return (
        <>
          <Facts rows={[['Edges', fmtN(detail.edgeCount)]]} />
          <Files files={detail.files} renderFile={renderFile} />
        </>
      )
    case 'api_specs_scanned':
      return (
        <Block title="Declared API specs">
          <Lines items={detail.specPaths} />
        </Block>
      )
    case 'spec_routes_added':
      return (
        <Facts
          rows={[
            ['From the project spec', plural(detail.projectSpecRouteCount, 'route')],
            ['From the served spec', plural(detail.servedSpecRouteCount, 'route')],
          ]}
        />
      )
    case 'coverage_ledger_loaded':
      return <Facts rows={[['Routes loaded', fmtN(detail.routeCount)]]} />
    case 'brief_rendered':
    case 'opening_message_assembled':
      return (
        <Text title="Full text" text={detail.text} />
      )
    default:
      return assertNever(detail)
  }
}

function LoginBody({ detail }: { detail: Extract<Detail, { kind: 'persona_login' }> }) {
  const { requests, refreshIntervalSec } = detail
  return (
    <>
      <Facts
        rows={[
          ['Persona', detail.handle],
          ['Adapter', detail.adapter ?? 'not recorded'],
          ['Sign-in origin', detail.signInOrigin ?? 'not recorded'],
          ['Refreshes', refreshIntervalSec === null ? 'no' : `every ${fmtN(refreshIntervalSec)} s`],
        ]}
      />
      {requests.kind === 'recorded' ? (
        <Requests requests={requests.requests} purposeOf={purposeOf} />
      ) : (
        <Block title="Requests">
          <p className={NOTE}>The requests of this sign-in were not recorded.</p>
        </Block>
      )}
    </>
  )
}

const REFUSAL_EXPECTED = '(401 or login redirect expected)'
const LOGIN_PURPOSES: Record<NonNullable<LoginRequest['purpose']>, string> = {
  browser_sign_in: 'Browser sign-in',
  csrf_prefetch: 'Get a CSRF token',
  sign_in: 'Sign in',
  token_refresh: 'Refresh the token',
  token_replay: 'Check the new token',
  token_baseline: `Baseline without the new token ${REFUSAL_EXPECTED}`,
  forged_token: `Made-up token ${REFUSAL_EXPECTED}`,
  session_replay: 'Session check: issued headers only',
  session_with_cookies: 'Session check: issued headers and cookies',
  session_recheck: 'Final session check',
  cookies_only: 'Session check: cookies only',
  header_left_out: 'One header left out (a 401 means the app needs it)',
  unauthenticated_baseline: `Unauthenticated baseline ${REFUSAL_EXPECTED}`,
  forged_credential: `Made-up credential ${REFUSAL_EXPECTED}`,
  stale_credential: `Credential from the earlier sign-in ${REFUSAL_EXPECTED}`,
  forged_identifier: `Made-up account identifier ${REFUSAL_EXPECTED}`,
  credential_missing: `Credential left out ${REFUSAL_EXPECTED}`,
}

const purposeOf = ({ purpose }: LoginRequest): string =>
  purpose === null ? 'not recorded' : LOGIN_PURPOSES[purpose]

/** `purposeOf` is null for requests that record no purpose: their table has no such column. */
function Requests<R extends SentRequest>({
  requests,
  purposeOf,
}: {
  requests: readonly R[]
  purposeOf: ((request: R) => string) | null
}) {
  return (
    <Block title="Requests">
      {requests.length ? (
        <Table
          head={['Method', 'Path', ...(purposeOf ? ['Purpose'] : []), 'Status', 'Time']}
          rows={requests.map(request => [
            request.method,
            request.path,
            ...(purposeOf ? [purposeOf(request)] : []),
            request.status === null ? 'no response' : String(request.status),
            fmtSpan(request.durationMs),
          ])}
        />
      ) : (
        <p className={NOTE}>No request was sent.</p>
      )}
    </Block>
  )
}

const SKIP_REASONS: Record<Skipped['reason'], string> = {
  already_mapped: 'the surface was already mapped',
  declared_surface_covers_target: 'the declared API surface already covers the target',
  not_public_target: 'the target is not public',
  no_repository: 'no repository',
  live_requests_not_allowed: 'live requests are not allowed for this run',
}

const STOP_REASONS: Record<StopReason, string> = {
  aborted: 'aborted',
  circuit_open: 'circuit breaker open',
  throttled: 'deferred by a rate limit',
  broker_denied: 'denied by the request broker',
  request_ceiling: 'request limit reached',
}

function probeResult(result: Probe['result']): string {
  switch (result.kind) {
    case 'answered':
      return 'answered'
    case 'unreachable':
      return `unreachable: ${result.reason}`
    case 'stopped':
      return `stopped early: ${STOP_REASONS[result.reason]}`
    default:
      return assertNever(result)
  }
}

/** A surface-mapping step: why it was skipped, or its counts and warnings. */
function SurfaceBody<Ran extends { readonly kind: 'ran'; readonly warnings: readonly string[] }>({
  result,
  facts,
}: {
  result: Ran | Skipped
  facts: (ran: Ran) => readonly FactRow[]
}) {
  if (result.kind === 'skipped')
    return <p className={NOTE}>Not run: {SKIP_REASONS[result.reason]}.</p>
  return (
    <>
      <Facts rows={facts(result)} />
      {result.warnings.length > 0 && (
        <Block title="Warnings">
          <Lines items={result.warnings} />
        </Block>
      )}
    </>
  )
}

function Lines({ items }: { items: readonly string[] }) {
  if (!items.length) return <p className={NOTE}>None.</p>
  return (
    <ul className="m-0 flex list-none flex-col gap-1 p-0 font-mono text-[12px] text-fg">
      {items.map((item, index) => (
        <li key={index} className="[overflow-wrap:anywhere]">
          {item}
        </li>
      ))}
    </ul>
  )
}

function Files({ files, renderFile }: { files: readonly WrittenFile[]; renderFile: RenderFile }) {
  return (
    <Block title={`${plural(files.length, 'file')} written`}>
      {files.map(file => (
        <FileRow key={file.path} file={file} renderFile={renderFile} />
      ))}
    </Block>
  )
}

function FileRow({ file, renderFile }: { file: WrittenFile; renderFile: RenderFile }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="max-w-[900px] rounded-control border border-line">
      <button
        type="button"
        aria-expanded={open}
        className={cn(
          'flex h-auto min-h-8 w-full cursor-pointer items-center gap-2 whitespace-normal rounded-control border-0',
          'bg-transparent px-2.5 py-1 text-left font-sans text-[12.5px] text-fg shadow-none hover:bg-hover',
        )}
        onClick={() => setOpen(!open)}
      >
        <Icon name={open ? 'chevD' : 'chevR'} size={12} className="text-fg-subtle" />
        <code className="min-w-0 flex-1 font-mono text-[12px] [overflow-wrap:anywhere]">
          {file.path}
        </code>
        <span className="flex-none tabular-nums text-fg-subtle">{plural(file.bytes, 'byte')}</span>
      </button>
      {open && <div className="border-t border-line px-2.5 pb-2">{renderFile(file.path)}</div>}
    </div>
  )
}
