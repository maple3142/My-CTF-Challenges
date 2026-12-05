'use client'

import { useState, useTransition, type SubmitEvent } from 'react'

export type CaptureLogState = { content?: Uint8Array; error?: string }

export function CaptureLogPanel({ showLogAction }: { showLogAction: () => Promise<CaptureLogState> }) {
	const [state, setState] = useState<CaptureLogState>({})
	const [pending, startTransition] = useTransition()
	const buttonLabel = state.content !== undefined ? 'Refresh log' : 'Show log'

	function submit(event: SubmitEvent<HTMLFormElement>) {
		event.preventDefault()
		if (pending) return
		startTransition(async () => setState(await showLogAction()))
	}

	return (
		<sp-card className="settings-panel capture-log-panel" aria-labelledby="capture-log-heading">
			<form slot="heading" onSubmit={submit} className="capture-log-toolbar" aria-busy={pending}>
				<div>
					<h2 id="capture-log-heading" className="spectrum-Heading spectrum-Heading--sizeS">
						Capture log
					</h2>
					<p>View snapshot capture results and errors. Refresh the log for the latest entries.</p>
				</div>
				<sp-button variant="secondary" treatment="outline" type="submit" disabled={pending}>
					{pending ? 'Loading…' : buttonLabel}
				</sp-button>
			</form>
			<div slot="footer" className="capture-log-body">
				{state.error && (
					<sp-help-text variant="negative" role="alert">
						{state.error}
					</sp-help-text>
				)}
				{!state.error && state.content && (
					<>
						<sp-help-text>
							<code>capture.log</code>
						</sp-help-text>
						<sp-textfield
							className="capture-log-output"
							label="Capture log entries"
							multiline
							rows={12}
							readonly
							value={new TextDecoder().decode(state.content)}
						/>
					</>
				)}
				{!state.error && !state.content && (
					<p className="capture-log-empty" role="status">
						{state.content !== undefined
							? 'No captures recorded yet.'
							: 'Select Show log to load capture results.'}
					</p>
				)}
			</div>
		</sp-card>
	)
}
