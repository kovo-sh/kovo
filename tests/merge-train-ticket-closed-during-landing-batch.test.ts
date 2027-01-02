/** A ticket closed, held or orphaned while it lands: merge-batch over a claimed ticket. */
import { closedTicketCases } from './helpers/force-land-closed-ticket-cases.ts'

closedTicketCases('batch')
