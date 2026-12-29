/**
 * The gap a check-then-act fixture app leaves between its check and its write, counted in event-loop turns.
 *
 * App and prover share one event loop. After a stall longer than one `setTimeout(25)`, Node fires that timer before it
 * reads the sockets, so the first request of a burst would write before the app ever saw the second one. Each 1 ms timer
 * here needs a turn of its own, and every turn reads the sockets in between: a stall uses up one of them, not the gap.
 */
export async function loopTurnGap(turns: number): Promise<void> {
  for (let turn = 0; turn < turns; turn += 1) await new Promise<void>(r => setTimeout(r, 1))
}
