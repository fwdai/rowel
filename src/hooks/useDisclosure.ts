import { useId, useState } from 'react'

/**
 * A button that shows and hides a panel, where the two sit apart in the tree —
 * "How we check" among a row's verbs, the explainer under them. `toggle` is
 * spread on the button, which then says whether the panel is open and which
 * one it is; `id` goes on the panel, which is rendered only while `open`.
 * Shut until pressed, unless it `starts` open.
 */
export const useDisclosure = (starts = false) => {
  const [open, setOpen] = useState(starts)
  const id = useId()
  return {
    open,
    id,
    toggle: {
      'aria-expanded': open,
      'aria-controls': id,
      onClick: () => setOpen(was => !was)
    }
  }
}
