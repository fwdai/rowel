import { useId, useState } from 'react'

/**
 * A button that shows and hides a panel, where the two sit apart in the tree —
 * "How we check" among a row's verbs, the explainer under them. `toggle` is
 * spread on the button, which then says whether the panel is open and which
 * one it is; `id` goes on the panel, which is rendered only while `open`.
 */
export const useDisclosure = () => {
  const [open, setOpen] = useState(false)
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
