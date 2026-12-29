#!/usr/bin/env node
/**
 * merge-stream.sh's entry into the post-merge full sweep (QA aa7824a8a): the SAME helpers merge-batch's default gate
 * and landing use, no second implementation.
 *   mark   --repo <dir> --tip <sha> --base <sha> --state-dir <dir> --log <gate log>
 *          after a merged-tree gate PASS: `markScopedGatePass` marks the tip SCOPED_GATE unless the gate log proves
 *          the full fast lane. Exit INFRA_FAULT_EXIT when the mark cannot be written (the caller reports the gate
 *          unavailable: a scoped landing never loses its sweep).
 *   landed --repo <dir> --base-ref <ref> --sha <sha>
 *          after the base fast-forwarded to <sha>: `scheduleFullSweepAfterLanding` ledgers the sweep a marked tip owes
 *          (an unmarked tip owes nothing); GitHub Verify on main settles it.
 */
import { realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { markScopedGatePass } from './post-merge-full-sweep-mark.mts'
import { scheduleFullSweepAfterLanding } from './post-merge-full-sweep-owe.mts'

function cli(argv: readonly string[]): number {
  const [cmd, ...rest] = argv
  const flags = new Map<string, string>()
  for (let i = 0; i < rest.length; i += 2) flags.set(rest[i]!.replace(/^--/, ''), rest[i + 1] ?? '')
  const need = (k: string) => {
    const v = flags.get(k)
    if (!v) throw new Error(`merge-stream-sweep-mark ${cmd ?? ''}: missing --${k}`)
    return v
  }
  switch (cmd) {
    case 'mark': {
      const m = markScopedGatePass({
        repo: need('repo'),
        tipSha: need('tip'),
        baseSha: need('base'),
        stateDir: need('state-dir'),
        logPath: need('log'),
        env: process.env,
      })
      if (m.line) process.stderr.write(`[merge-stream] ${m.line}\n`)
      return m.ok ? 0 : INFRA_FAULT_EXIT
    }
    case 'landed':
      scheduleFullSweepAfterLanding(need('repo'), need('base-ref'), need('sha'))
      return 0
    default:
      throw new Error(`usage: merge-stream-sweep-mark.mts mark|landed ... (got '${cmd ?? ''}')`)
  }
}

const entry = process.argv[1]
if (entry && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  try {
    process.exitCode = cli(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-stream-sweep-mark: ${(err as Error).message}\n`)
    process.exitCode = INFRA_FAULT_EXIT // no mark written: the caller fails closed (gate unavailable)
  }
}
