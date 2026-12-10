import { useEffect, useRef, useState } from 'react'
import type { TKey } from '@/i18n'
import { scanOtpQr, scanOtpQrBytes, scanOtpQrClipboard, type OtpQr } from '@/api/tools'
import { shrinkPhoto } from '@/lib/photo'
import { useFields } from '../context'
import { QR_PROBLEM, QR_UNREADABLE, qrFill } from './qr'

/**
 * Reading a QR code into the draft's one-time-code key `name`, from wherever
 * the picture comes: a picked file's path, a photo the camera took, or
 * the clipboard. Rust reads it; a found link lands in the draft, with the
 * title and username it names where those are still blank, and the row's own
 * countdown is then the proof it works.
 *
 * `problem` is why the last picture filled nothing in, said only while the
 * row still holds what it held then: typing over it is the answer.
 */
export function useQrScan(name: string) {
  const { entry, set } = useFields()
  const value = typeof entry[name] === 'string' ? entry[name] : ''
  const [reading, setReading] = useState(false)
  const [problem, setProblem] = useState<{ value: string; text: TKey } | null>(null)

  // The draft as it is when the read comes back, not as it was when it began:
  // a title typed meanwhile is the user's, and is not overwritten; a code
  // typed meanwhile is the answer, and the picture's is let go.
  const latest = useRef(entry)
  useEffect(() => {
    latest.current = entry
  })

  // One read at a time: a paste while a picked picture is still being read
  // would otherwise race it for the row.
  const busy = useRef(false)
  const run = async (read: () => Promise<OtpQr>) => {
    if (busy.current) return
    busy.current = true
    setReading(true)
    setProblem(null)
    try {
      const result = await read()
      if (latest.current[name] !== entry[name]) return
      if (result.status === 'found') {
        for (const [key, filled] of Object.entries(qrFill(result, latest.current, name)))
          set?.(key, filled)
      } else {
        setProblem({ value, text: QR_PROBLEM[result.status] })
      }
    } catch {
      setProblem({ value, text: QR_UNREADABLE })
    } finally {
      busy.current = false
      setReading(false)
    }
  }

  return {
    reading,
    problem: problem?.value === value ? problem.text : null,
    fromPath: (path: string) => run(() => scanOtpQr(path)),
    // Cut down as a camera photo for the card scanner is: a QR code reads as
    // well from a fraction of the camera's pixels.
    fromFile: (file: File) =>
      run(async () => scanOtpQrBytes(new Uint8Array(await (await shrinkPhoto(file)).arrayBuffer()))),
    fromClipboard: () => run(scanOtpQrClipboard)
  }
}
