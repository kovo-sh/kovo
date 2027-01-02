/**
 * How to repeat a finding by hand, read from what the run has on record. The replay spec of a finding names only the request
 * that shows it, twice; the whole way (the request that stores, the one that reads, the control) is in the exchanges the
 * proof cites. Nothing here is guessed: where the record lacks a step, the reader is told so.
 */
import { eq } from 'drizzle-orm'
import type { Finding } from '../../../../domain.ts'
import type {
  FindingReproduction,
  ReproductionStep,
  ReproductionSteps,
} from '../../../../shared/finding-reproduction.ts'
import { lookupVulnTaxonomy } from '../../../../vuln-taxonomy.ts'
import { listProjectPersonas } from '../../../boundary/custody/vault.ts'
import { FindingCodec } from '../../../core/dedup/finding-codec.ts'
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { ShownText } from '../../../../shared/brands.ts'
import type { RedactionPolicy } from '../../../redact.ts'
import {
  accountsThatOpened,
  confirmedControlIds,
} from '../../../storage/repos/proof-evidence-reads.ts'
import { findings, type ReplayProofReceiptRow } from '../../../storage/schema.ts'
import type { Store } from '../../../store.ts'
import { resolveOracleRoute } from '../../../verify/coding-prove/prove-oracle-routing.ts'
import { lastRoundOf, loadRequests } from './recorded-requests.ts'
import { browserWayNote, ownComputerNote, sendsKovoCheck } from './redacted-command.ts'
import { accountName, requestStepsOf } from './request-steps.ts'
import { code, holdsKovoCheck, joined, type Redactor, redactorOf, say } from './shown-text.ts'

export const NO_REQUEST = 'Kovo has no request on record that shows this finding.'
export const REQUEST_GONE = 'A request this finding rests on is no longer on record in full.'
const NO_STORING_REQUEST =
  'Kovo has the page that shows the content on record, but not the request that stored it.'
const NO_SCRIPT_ADDRESS =
  'Kovo has the page that ran the script on record, but not the address that carried the script.'
const OTHER_SITE =
  'A page of another website did this from the browser of a signed-in user. ' +
  'Kovo has on record what the account saw before and after, but not that page.'
const CALLED_BACK = say`After these steps the app called an address that Kovo watches. Put the address of a server of your own in its place and look for the call there.`

/** What a stored proof says of itself: the name of its check and the form it ran in. */
interface ProofKind {
  readonly route: ReturnType<typeof resolveOracleRoute>
  readonly storesContent: boolean
}

const RULE_PREFIX = 'coding_prove:'
/** Cross-site scripting: the proof is that the script ran in a browser. */
const SCRIPT_IN_BROWSER = 'CWE-79'

/** The proof of one check. A chain of proofs shares the column under other keys; its finding cites the requests itself. */
const singleProofOf = (stored: ReplayProofReceiptRow | null): ReplayProofReceiptRow | null =>
  stored !== null && 'receipt' in stored && 'verification' in stored ? stored : null

function proofKindOf(
  store: Store,
  runId: string,
  finding: Finding,
  receipt: ReplayProofReceiptRow | null,
): ProofKind {
  const rule = receipt?.verification.rule ?? ''
  const route = rule.startsWith(RULE_PREFIX)
    ? resolveOracleRoute(rule.slice(RULE_PREFIX.length))
    : null
  const artifact = store.findingsRepo.proveArtifact(runId, finding.id)
  const parsed: unknown = artifact === null ? null : JSON.parse(artifact.artifactJson)
  const mode =
    typeof parsed === 'object' && parsed !== null && 'mode' in parsed ? parsed.mode : null
  return { route, storesContent: mode === 'stored' || Boolean(finding.secondaryEndpoints?.length) }
}

/** The page whose script ran, opened in a browser: Kovo's proof was that it ran, so no request shows it. */
function openPageStep(
  opened: readonly (string | null)[],
  address: ShownText,
  note: ShownText,
  clean: Redactor,
): ReproductionStep {
  const [who, ...others] = opened
  const signedIn = say`the account that is to see the page (the run does not name one)`
  const as =
    who === undefined || others.length > 0
      ? say`Sign in to a browser as ${signedIn}`
      : who === null
        ? say`Without signing in, start a browser`
        : say`Sign in to a browser as ${accountName(who, clean)}`
  return {
    text: joined([say`${as} and open ${code(address)}.`, note], ' '),
    command: null,
    fills: [],
    look: say`An alert box opens: the page ran the script that was sent.`,
  }
}

function stepsOf(
  store: Store,
  runId: string,
  finding: Finding,
  receipt: ReplayProofReceiptRow | null,
  controls: ReadonlySet<string>,
  clean: Redactor,
): ReproductionSteps {
  const { route, storesContent } = proofKindOf(store, runId, finding, receipt)
  if (route?.spec.effectPlane === 'cross_site_boundary')
    return { kind: 'incomplete', why: OTHER_SITE }
  const cited = receipt?.receipt.exchangeIds.length
    ? receipt.receipt.exchangeIds
    : (finding.exchangeIds ?? [])
  const load = loadRequests(store, runId, cited, controls)
  if (load.kind === 'unreadable') return { kind: 'incomplete', why: REQUEST_GONE }
  const round = lastRoundOf(load.requests, clean.hides)
  const target = receipt?.receipt.target
  const page =
    route !== null && finding.cwe === SCRIPT_IN_BROWSER && target?.pathAndQuery !== undefined
      ? { origin: target.origin, pathAndQuery: target.pathAndQuery }
      : null
  // A page whose own address carries the script needs no storing request.
  const isInAddress = holdsKovoCheck(page?.pathAndQuery ?? '')
  const isStored = storesContent || receipt?.receipt.vulnClass === 'xss_stored'
  if (isStored && !isInAddress && !round.some(r => isStateChangingMethod(r.method)))
    return { kind: 'incomplete', why: NO_STORING_REQUEST }
  if (page !== null && !isInAddress && !round.some(sendsKovoCheck))
    return { kind: 'incomplete', why: NO_SCRIPT_ADDRESS }
  if (round.length === 0 && page === null) return { kind: 'no_request', why: NO_REQUEST }
  const proof = {
    storesContent: isStored && !isInAddress,
    computes: route?.spec.modes.some(m => m.requiredMints.includes('mathChallenge')) === true,
  }
  const last = round.at(-1)
  const opened =
    page === null || last === undefined
      ? []
      : accountsThatOpened(store.db, { ...page, runId, afterId: last.id, forkId: last.forkId })
  const steps = [...requestStepsOf(round, proof, clean)]
  if (page !== null) {
    const address = clean.knowing(round).address(`${page.origin}${page.pathAndQuery}`)
    const isKnown = round.some(r => r.origin === page.origin)
    const publish = isKnown ? say`` : ownComputerNote(page.origin, clean)
    const note = joined([publish, browserWayNote(page.origin, clean)], ' ')
    steps.push(openPageStep(opened, address, note, clean))
  }
  const final = steps.at(-1)
  if (final !== undefined && receipt?.receipt.oobEventIds.length)
    steps[steps.length - 1] = { ...final, look: joined([final.look, CALLED_BACK], ' ') }
  const accounts = accountsOf(store, runId, [...round.map(r => r.account), ...opened], clean)
  return { kind: 'steps', accounts, steps, script: scriptOf(steps) }
}

/** Each test account among `handles` once, with its role. */
export function accountsOf(
  store: Store,
  runId: string,
  handles: readonly (string | null)[],
  clean: Redactor,
): readonly ShownText[] {
  const run = store.run(runId)
  const roles = new Map(
    listProjectPersonas(store, run.projectId).map(p => [p.handle, p.roleLabel] as const),
  )
  const named = handles
    .filter(handle => handle !== null)
    .map(handle => {
      const role = roles.get(handle)
      const name = accountName(handle, clean)
      return role ? say`${name} (role: ${clean.text(role)})` : name
    })
  return [...new Set(named)]
}

/** The steps as one shell script: every sentence a comment, every command as it is. */
export const scriptOf = (steps: readonly ReproductionStep[]): ShownText =>
  joined(
    steps.map(({ text, command, fills, look }, i) =>
      joined(
        [
          say`# Step ${i + 1}. ${text}`,
          ...fills.map(fill => say`# [redacted] ${fill}`),
          ...(command === null ? [] : [command]),
          say`# ${look}`,
        ],
        '\n',
      ),
    ),
    '\n\n',
  )

/**
 * Every finding of the run, or the one asked for, with a plain title and the steps that show it.
 * `policy`: the run's, loaded fail-closed.
 */
export function findingReproductionsOf(
  store: Store,
  runId: string,
  options: { readonly policy: RedactionPolicy; readonly findingId?: string },
): readonly FindingReproduction[] {
  const clean = redactorOf(options.policy)
  const controls = confirmedControlIds(store.client, runId)
  const receipts = new Map(
    store.listReplaySpecs(runId).map(s => [s.findingId, singleProofOf(s.proofReceipt)]),
  )
  return store.db
    .select()
    .from(findings)
    .where(eq(findings.runId, runId))
    .all()
    .filter(row => options.findingId === undefined || row.id === options.findingId)
    .map((row): FindingReproduction => {
      const finding = FindingCodec.fromRow(row)
      const receipt = receipts.get(row.id) ?? null
      const known = lookupVulnTaxonomy(receipt?.receipt.vulnClass)
      const isProved = receipt?.verification.rule.startsWith(RULE_PREFIX) === true
      const written = clean.text(finding.title)
      const title = known !== null && isProved ? plainTitleOf(known.plainTitle, receipt) : null
      return {
        findingId: row.id,
        title: title === null ? written : clean.text(title),
        className: known?.label ?? null,
        note: title === null || written.startsWith(`${known?.label} on `) ? null : written,
        reproduction: stepsOf(store, runId, finding, receipt, controls, clean),
      }
    })
}

function plainTitleOf(what: string, { receipt }: ReplayProofReceiptRow): string {
  const { method, pathAndQuery } = receipt.target
  return pathAndQuery === undefined
    ? what
    : `${what} (${method ?? 'GET'} ${pathAndQuery.split('?', 1)[0]})`
}
