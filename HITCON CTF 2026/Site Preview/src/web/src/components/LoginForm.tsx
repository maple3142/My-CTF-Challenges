'use client'

import { useRef, useTransition, type SubmitEvent } from 'react'
import type { Textfield } from '@spectrum-web-components/textfield'

export function LoginForm({
	loginAction,
	invalid
}: {
	loginAction: (password: string) => Promise<void>
	invalid: boolean
}) {
	const password = useRef<Textfield>(null)
	const [busy, startTransition] = useTransition()

	async function submit(event: SubmitEvent<HTMLFormElement>) {
		event.preventDefault()
		if (busy) return
		const field = password.current
		if (!field) return
		field.required = true
		await field.updateComplete
		if (!field.focusElement.reportValidity()) return
		const value = field.value
		startTransition(async () => {
			await loginAction(value)
		})
	}

	return (
		<sp-card className="panel">
			<h2 slot="heading" className="spectrum-Heading spectrum-Heading--sizeS">
				Sign in
			</h2>
			<form slot="footer" onSubmit={submit} className="form-section" aria-label="Login" aria-busy={busy}>
				<sp-field-label for="login-password">Password</sp-field-label>
				<sp-textfield
					ref={password}
					id="login-password"
					name="token"
					type="password"
					placeholder="Enter your password"
					autocomplete="current-password"
					onKeyDown={event => {
						if (event.key === 'Enter') {
							event.preventDefault()
							event.currentTarget.closest('form')?.requestSubmit()
						}
					}}
				/>
				<sp-button variant="accent" disabled={busy} type="submit">
					{busy ? 'Logging in…' : 'Login'}
				</sp-button>
				{invalid && (
					<sp-help-text variant="negative" role="alert">
						Incorrect password. Try again.
					</sp-help-text>
				)}
			</form>
		</sp-card>
	)
}
