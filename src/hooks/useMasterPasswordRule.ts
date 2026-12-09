import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { masterPasswordError } from '@/services/masterPassword'

/**
 * The rule a new master password is held to, for a form that sets one: the
 * first run, and a change in Settings.
 *
 * `check` asks it of the password as it stands and resolves with what is wrong
 * with it, `null` when nothing is. The answer is kept with the password it is
 * about, and `problem` gives it only while the field still holds that
 * password. The rule awaits a chunk on first use, so an answer can land after
 * the field has moved on, and a verdict on what it held before is about
 * nothing on screen: it is never shown, and nothing has to remember to clear
 * it. A rule that could not be asked (the chunk never arrived) is a problem
 * too, said the same way.
 */
export function useMasterPasswordRule(password: string) {
  const { t } = useTranslation()
  const [verdict, setVerdict] = useState<{ password: string; problem: string | null }>()

  const check = async (): Promise<string | null> => {
    const problem = await masterPasswordError(password, t).catch(() =>
      t('Something went wrong')
    )
    setVerdict({ password, problem })
    return problem
  }

  return { problem: verdict?.password === password ? verdict.problem : null, check }
}
