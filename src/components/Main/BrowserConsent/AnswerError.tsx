import { useTranslation } from 'react-i18next'
import { describeError } from '@/api/errors'
import Note from '@/components/elements/Note'

/**
 * Why Rust did not take a consent dialog's answer (`useConsentAnswer`), under
 * the buttons, so the person sees the dialog is still waiting on them. Nothing
 * while there is no refusal to show.
 */
export default function AnswerError({ error, testid }: { error: unknown; testid: string }) {
  const { t } = useTranslation()
  if (!error) return null
  return (
    <Note tone="bad" testid={testid} className="mt-3">
      {describeError(error) || t('Something went wrong')}
    </Note>
  )
}
