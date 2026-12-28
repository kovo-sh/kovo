/** The outage account of a hand-built worker pool or port: budget always left, no burn meter behind it. */
import type { RunOutageAccount } from '../../src/server/engine/coding-swarm/root-provider-outage.ts'

export const UNMETERED_OUTAGE: RunOutageAccount = {
  withinBudget: () => true,
  beginStall: () => () => {},
}
