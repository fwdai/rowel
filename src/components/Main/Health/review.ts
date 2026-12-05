import { createContext, useContext } from 'react'
import { setHealthFilter } from '@/store'
import type { HealthFilter } from '@/health/rows'

/** Show the Health list narrowed to `filter`. */
export type Review = (filter: HealthFilter) => void

/**
 * How the report's ways into the list (an issue's card, the next step) open
 * it, whichever shell draws them. On the desktop the list stands beside the
 * report, so narrowing it is all a press has to do, and the store's setter is
 * the default. The phone holds its list as a screen pushed over the report,
 * in local state, so `Compact/Health` provides one that narrows the list and
 * pushes it — the way each shell provides its own `SectionNav` to the
 * settings bodies they share.
 */
const ReviewContext = createContext<Review>(setHealthFilter)

export const ReviewProvider = ReviewContext.Provider

export const useReview = () => useContext(ReviewContext)
