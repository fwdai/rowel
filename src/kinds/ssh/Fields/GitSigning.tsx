import { useTranslation } from 'react-i18next'
import { CopyValue, FieldRow } from '@/components/elements/fields'
import { VALUE } from '@/components/elements/tokens'

/**
 * The git setting that makes this key the one commits are signed with, as a
 * line to run: the public key itself (`key::`), so git asks the SSH agent for
 * the signature and no key file is needed. The rest of the setup is in
 * Settings › Browser & agents › SSH agent. The comment is left off: the
 * algorithm and the key are all git reads, and a comment could carry a quote.
 */
export default function GitSigning({ publicKey }: { publicKey: string }) {
  const { t } = useTranslation()
  const key = publicKey.trim().split(/\s+/).slice(0, 2).join(' ')
  const line = `git config --global user.signingkey "key::${key}"`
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
