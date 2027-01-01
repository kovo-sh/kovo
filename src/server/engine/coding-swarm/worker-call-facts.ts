/**
 * What the run timeline says of one tool call besides its output (`observability/loop-call-facts.ts`), read from what the
 * worker loop already holds. It observes only: nothing here is awaited, and a reader that throws costs the record its
 * detail, never the call.
 */
import { mkdirSync, realpathSync } from 'node:fs'
import { isAbsolute, join, relative } from 'node:path'
import type { ExploreScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import { writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import {
  failedWith,
  type CallDetail,
  type CallEnd,
  type CallFacts,
  type CallRequest,
  type LeadMove,
  type ProofRequests,
  type SavedFile,
} from '../../observability/loop-call-facts.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { proveRunRecordOf, type ProveRunStage } from './run-artifacts.ts'
import { assertNever } from './seam-contracts.ts'
import type { SessionShellResult } from './session-shell.ts'
import type { SwarmBoard } from './swarm-board.ts'
import type { MinimalSwarmRuntime } from './worker-loop.ts'

/** Texts of relayed calls, beside the workspaces in the run's scratch root: no container mounts it. */
const RELAYED_TEXTS_DIR = 'timeline'

function moveOf(before: BoardLeadRow | undefined, { lead, state }: BoardLeadRow): LeadMove[] {
  const { seq, route } = lead
  const posted: LeadMove[] = before ? [] : [{ kind: 'posted', seq, route }]
  if (before?.state === state) return posted
  switch (state.kind) {
    case 'open':
      return before?.state.kind === 'claimed' ? [{ kind: 'reopened', seq, route }] : posted
    case 'claimed': {
      const same = before?.state.kind === 'claimed' && before.state.workerId === state.workerId
      return same ? posted : [...posted, { kind: 'claimed', seq, route }]
    }
    case 'acquitted':
    case 'reproduced_unadmitted':
    case 'routed':
      return [...posted, { kind: state.kind, seq, route }]
    case 'settled_confirmed':
      return [...posted, { kind: 'confirmed', seq, route }]
    case 'settled_policy_sealed':
      return [...posted, { kind: 'policy_sealed', seq, route }]
    default:
      return assertNever(state, 'BoardLeadState')
  }
}

/** Runs a synchronous board operation, and what it did to the board's leads. */
export function watchLeads<T>(
  { leads }: Pick<SwarmBoard, 'leads'>,
  run: () => T,
): { readonly value: T; readonly leads: readonly LeadMove[] } {
  const before = new Map(leads.rows().map(row => [row.lead.seq, row]))
  const value = run()
  return { value, leads: leads.rows().flatMap(row => moveOf(before.get(row.lead.seq), row)) }
}

/** One proof's requests, off the run's hop feed. */
class ProofRequestCollector {
  overlapped = false
  private readonly round1: CallRequest[] = []
  private readonly round2: CallRequest[] = []
  private readonly close: () => void

  constructor(tap: MinimalSwarmRuntime['hopTap'], workerId: string, closed: () => void) {
    const unsubscribe = tap.subscribe(
      ({ lane, exchangeId, persona, method, wireRoute, status }) => {
        if (lane.kind !== 'settled' || lane.workerId !== workerId) return
        const request = { exchangeId, persona, method, path: wireRoute, status }
        if (lane.roundId === 'prove-r1') this.round1.push(request)
        else if (lane.roundId === 'prove-r2') this.round2.push(request)
      },
    )
    this.close = () => {
      unsubscribe()
      closed()
    }
  }

  stop(): void {
    this.close()
  }

  read(): ProofRequests {
    if (this.overlapped) return { kind: 'proofs_overlapped' }
    return { kind: 'recorded', round1: this.round1, round2: this.round2 }
  }
}

/** One confirmed claim of a proof, as the board took it. */
export interface BoardedClaim {
  readonly oracle: string
  readonly receiptId: string
  /** False when the board already held a confirmation on the same evidence. */
  readonly scored: boolean
  readonly leads: readonly LeadMove[]
}

interface EndedProof {
  readonly stage: ProveRunStage
  readonly requests: ProofRequests
  /** The leads whose effect it sealed for the policy review. */
  readonly sealed: readonly LeadMove[]
  /** The proof's own claim, then every further one; empty unless a receipt reached the board. */
  readonly boarded: readonly BoardedClaim[]
}

/** A verdict the host or the kernel reached is a result; a script that never got one failed. */
export function proofEndOf({ stage, boarded }: Omit<EndedProof, 'sealed'>): CallEnd {
  const record = proveRunRecordOf('', stage)
  const { disposition, reasonCode, failedStage, errorClass, receiptId } = record
  const code = reasonCode ?? failedStage ?? errorClass ?? 'no_reason_code'
  switch (disposition) {
    case 'confirmed': {
      const [own, ...further] = boarded
      const alsoConfirmed = further.map(c => ({
        ...{ oracle: c.oracle, receiptId: c.receiptId, scored: c.scored },
      }))
      const claim = { receiptId: receiptId ?? '', scored: own?.scored ?? false }
      return { kind: 'result', result: { kind: 'confirmed', ...claim, alsoConfirmed } }
    }
    case 'rejected': {
      const { witnessKind, round } = record
      const witness = { kind: witnessKind ?? 'none', round, stage: failedStage }
      return { kind: 'result', result: { kind: 'rejected', reasonCode: code, witness } }
    }
    case 'dry_run':
      return stage.exitCode === 0
        ? { kind: 'result', result: { kind: 'finished' } }
        : { kind: 'result', result: { kind: 'refused', reason: code } }
    case 'preflight_refused':
      return failedWith('ProofScriptRefused', errorTextOf(stage), code)
    case 'errored':
      return failedWith('ProofScriptError', errorTextOf(stage), code)
    default:
      return assertNever(disposition, 'ProveRunDisposition')
  }
}

const errorTextOf = ({ outcome }: ProveRunStage): string =>
  outcome.typeError?.headline ?? outcome.hint ?? 'The proof script never reached a verdict.'

/** One session's readers. */
export class CallObserver {
  private readonly rt: Pick<MinimalSwarmRuntime, 'hopTap' | 'runScratchDir' | 'timeline'>
  private readonly workerId: string
  /** Where the session keeps its `r<N>.js` and `p<N>.js` scripts. */
  private readonly scriptsDir: string
  private readonly proofs = new Set<ProofRequestCollector>()

  constructor(rt: CallObserver['rt'], workerId: string, scriptsDir: string) {
    this.rt = rt
    this.workerId = workerId
    this.scriptsDir = scriptsDir
  }

  /** Keeps one text of a relayed call; null when the run has no scratch root of its own. */
  readonly save = (name: string, text: string): SavedFile | null => {
    const { runScratchDir } = this.rt
    if (!runScratchDir) return null
    const dir = join(runScratchDir, RELAYED_TEXTS_DIR)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    writeFileAtomic(join(dir, name), text, 0o600)
    return this.savedFile(dir, name)
  }

  shellAnswered(facts: CallFacts, { kind, output }: SessionShellResult): void {
    switch (kind) {
      case 'answered':
        return
      case 'refused':
        return facts.settle(() => ({
          ...{ kind: 'result', result: { kind: 'refused', reason: output.text } },
        }))
      case 'sandbox_fault':
        return facts.settle(() => failedWith('SandboxFault', output.text))
      default:
        return assertNever(kind, 'SessionShellResult')
    }
  }

  probeStarted(facts: CallFacts, roundId: string): void {
    facts.describe(() => this.probeOf(roundId, [], 0))
  }

  probeEnded(facts: CallFacts, roundId: string, out: ExploreScriptOutcome): void {
    facts.describe(() => {
      const requests = out.exchanges.map(({ exchangeId, persona, method, path, status }) => ({
        ...{ exchangeId, persona, method, path, status },
      }))
      return this.probeOf(roundId, requests, out.consoleLines.length)
    })
    if (out.ok) return
    const { name, message, reasonCode, errorClass } = out.error
    facts.settle(() => failedWith(name, message, reasonCode ?? errorClass))
  }

  /** Reads the requests of the proof about to run, until `stop`. */
  collectProofRequests(): Pick<ProofRequestCollector, 'stop' | 'read'> {
    const { hopTap } = this.rt
    const own: ProofRequestCollector = new ProofRequestCollector(hopTap, this.workerId, () =>
      this.proofs.delete(own),
    )
    this.proofs.add(own)
    // A hop names its agent and round, not its proof.
    if (this.proofs.size > 1) for (const proof of this.proofs) proof.overlapped = true
    return own
  }

  proofEnded(facts: CallFacts, seq: number, proof: EndedProof): void {
    facts.describe(() => {
      const { oracle, mode, opKey } = proveRunRecordOf('', proof.stage)
      return {
        ...{ kind: 'proof', proofId: `p${seq}`, script: this.scriptOf(`p${seq}`) },
        ...{ oracle, mode: mode ?? null, target: opKey },
        requests: proof.requests,
        leads: [...proof.sealed, ...proof.boarded.flatMap(({ leads }) => leads)],
      }
    })
    facts.settle(() => proofEndOf(proof))
  }

  private probeOf(
    roundId: string,
    requests: readonly CallRequest[],
    consoleLines: number,
  ): CallDetail {
    return { kind: 'probe', roundId, script: this.scriptOf(roundId), requests, consoleLines }
  }

  /** Null when it was not staged where the run-file viewer can open it. */
  private scriptOf(id: string): SavedFile | null {
    try {
      return this.savedFile(this.scriptsDir, `${id}.js`)
    } catch {
      return null // the page then says the script was not kept
    }
  }

  private savedFile(dir: string, name: string): SavedFile | null {
    const { runScratchDir, timeline } = this.rt
    if (!runScratchDir) return null
    const under = relative(realpathSync(runScratchDir), realpathSync(dir))
    if (isAbsolute(under) || under.startsWith('..')) return null
    return timeline.files(dir, [name])[0] ?? null
  }
}
