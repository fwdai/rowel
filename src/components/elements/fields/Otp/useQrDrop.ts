import { useEffect, useId, useState } from 'react'
import { claimImageDrops, isModalOpen, releaseImageDrops } from '@/store'
import { isImagePath } from '@/lib/fileTypes'
import { useWebviewDragDrop } from '@/hooks/useWebviewDragDrop'

/**
 * An image dropped on the window while a login is being edited, read as the
 * QR code of its one-time code. The window-wide card scan stands aside for as
 * long as this is mounted (`claimImageDrops`): what a picture means here is
 * the code, the way an env file dropped on the env editor is that file.
 *
 * Returns whether an image is being dragged over the window, which is what
 * the row lights up on. Nothing drags a file onto a phone, so there this
 * listens for nothing (see `useWebviewDragDrop`).
 */
export function useQrDrop(onImage: (path: string) => void): boolean {
  const id = useId()
  const [over, setOver] = useState(false)

  useEffect(() => {
    claimImageDrops(id)
    return () => releaseImageDrops(id)
  }, [id])

  useWebviewDragDrop(payload => {
    // Settings › Import is a dialog with a drop zone of its own.
    if (isModalOpen()) return
    if (payload.type === 'enter') setOver(payload.paths.some(isImagePath))
    else if (payload.type === 'leave') setOver(false)
    else if (payload.type === 'drop') {
      setOver(false)
      const image = payload.paths.find(isImagePath)
      if (image) onImage(image)
    }
  })

  return over
}
