/** Whether a status refuses a caller for who they are (pure): a 401 or a 403. */
import { foldStatus, outcomeIsAuthDenial } from './typed-outcome.ts'

export const isAuthRefusal = (status: number): boolean => outcomeIsAuthDenial(foldStatus(status))
