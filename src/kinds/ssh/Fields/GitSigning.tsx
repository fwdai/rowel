import { useTranslation } from 'react-i18next'
import { CopyValue, FieldRow } from '@/components/elements/fields'
import { VALUE } from '@/components/elements/tokens'
import { shellQuote } from '@/utils/shellQuote'

/**
 * The git setting that makes this key the one commits are signed with, as a
 * line to run: the public key itself (`key::`), so git asks the SSH agent for
 * the signature and no key file is needed. The rest of the setup is in
 * Settings › Browser & agents › SSH agent. `signingKey` is the key as
 * `keyInfo.signingKey` read it off the item, and is quoted as one word of the
 * command, so nothing in it is read by the shell it is pasted into.
 */
export default function GitSigning({ signingKey }: { signingKey: string }) {
  const { t } = useTranslation()
  const line = `git config --global user.signingkey ${shellQuote(`key::${signingKey}`)}`
  return (
    <FieldRow label="Git signing">
      {() => (
        <CopyValue
          value={line}
          label={`${t('Git signing')} · ${t('Copy')}`}
          testid="entry-value-git-signing"
          className={`${VALUE} text-text`}
        >
          {line}
        </CopyValue>
      )}
    </FieldRow>
  )
}
