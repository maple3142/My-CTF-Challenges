'use client'

import { startTransition, useRef, useState, type SubmitEvent } from 'react'
import type { Textfield } from '@spectrum-web-components/textfield'
import { errorMessage } from '@/lib/errors'
import { useRouter } from 'next/navigation'

export function CreatePreviewForm({
	createPreviewAction
}: {
	createPreviewAction: (url: string) => Promise<{ previewUrl: string } | { error: string }>
}) {
	const router = useRouter()
	const address = useRef<Textfield>(null)
	const [busy, setBusy] = useState(false)
	const [error, setError] = useState('')

	async function submit(event: SubmitEvent<HTMLFormElement>) {
		event.preventDefault()
		if (busy) return
		const field = address.current
		if (!field) return
		// Spectrum validates required fields immediately; enable this on the first submit.
		field.required = true
		await field.updateComplete
		if (!field.focusElement.reportValidity()) return
		const url = field.value
		setError('')
		setBusy(true)
		startTransition(async () => {
			try {
				const result = await createPreviewAction(url)
				if ('error' in result) {
					setError(result.error)
					setBusy(false)
				} else router.push(result.previewUrl)
			} catch (cause) {
				setError(errorMessage(cause, 'Could not create a preview.'))
				setBusy(false)
			}
		})
	}

	return (
		<sp-card className="panel">
			<h2 slot="heading" className="spectrum-Heading spectrum-Heading--sizeS">
				Create a website preview
			</h2>
			<form
				slot="footer"
				onSubmit={submit}
				className="form-section"
				aria-label="Create a website preview"
				aria-busy={busy}
			>
				<sp-field-label for="website-url">Website URL</sp-field-label>
				<sp-textfield
					ref={address}
					id="website-url"
					name="url"
					type="url"
					placeholder="https://example.com"
					autocomplete="url"
					onKeyDown={event => {
						if (event.key === 'Enter') {
							event.preventDefault()
							event.currentTarget.closest('form')?.requestSubmit()
						}
					}}
				>
					<sp-help-text slot="help-text">
						Create an unlisted preview, then request an official review.
					</sp-help-text>
				</sp-textfield>
				<sp-button variant="accent" disabled={busy} type="submit">
					{busy ? 'Creating…' : 'Create Preview'}
				</sp-button>
				{error && (
					<sp-help-text variant="negative" role="alert">
						{error}
					</sp-help-text>
				)}
			</form>
		</sp-card>
	)
}
