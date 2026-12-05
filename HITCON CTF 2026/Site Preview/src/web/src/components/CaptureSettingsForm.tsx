'use client'

import { useRef, useState, useTransition, type SubmitEvent } from 'react'
import type { Textfield } from '@spectrum-web-components/textfield'

export type UpdateSettingState = {
	status: 'idle' | 'denied' | 'success'
	output: string
}

export type CaptureSettingRow = {
	path: string
	value: string
	action: (value: unknown) => Promise<UpdateSettingState>
}

const initialState: UpdateSettingState = { status: 'idle', output: '' }

const settingDetails: Record<string, { label: string; description: string; unit: string }> = {
	'viewport.width': { label: 'Browser width', description: 'Width of the browser used for captures.', unit: 'px' },
	'viewport.height': { label: 'Browser height', description: 'Height of the browser used for captures.', unit: 'px' },
	timeoutMs: { label: 'Capture timeout', description: 'How long to wait for the website to load.', unit: 'ms' },
	jpegQuality: {
		label: 'JPEG quality',
		description: 'Higher quality produces sharper images and larger files.',
		unit: '/ 100'
	}
}

const settingGroups = [
	{
		title: 'Browser size',
		description: 'Set the browser dimensions used to capture a website.',
		paths: ['viewport.width', 'viewport.height']
	},
	{
		title: 'Loading & image quality',
		description: 'Balance loading time, image detail, and file size.',
		paths: ['timeoutMs', 'jpegQuality']
	}
]

function CaptureSettingField({ row }: { row: CaptureSettingRow }) {
	const details = settingDetails[row.path]
	const field = useRef<Textfield>(null)
	const [state, setState] = useState(initialState)
	const [pending, startTransition] = useTransition()

	function submit(event: SubmitEvent<HTMLFormElement>) {
		event.preventDefault()
		if (pending || !field.current) return
		const value = Number(field.current.value)
		startTransition(async () => setState(await row.action(value)))
	}

	return (
		<form onSubmit={submit} className="setting-row" aria-label={details.label} aria-busy={pending}>
			<div>
				<sp-field-label for={`setting-${row.path}`}>{details.label}</sp-field-label>
				<p id={`help-${row.path}`}>{details.description}</p>
			</div>
			<div className="setting-controls">
				<div className="setting-value">
					<sp-textfield
						ref={field}
						id={`setting-${row.path}`}
						name={row.path}
						value={row.value}
						aria-describedby={`help-${row.path} unit-${row.path}`}
						onKeyDown={event => {
							if (event.key === 'Enter') {
								event.preventDefault()
								event.currentTarget.closest('form')?.requestSubmit()
							}
						}}
					/>
				</div>
				<sp-help-text id={`unit-${row.path}`}>{details.unit}</sp-help-text>
				<sp-button
					variant="secondary"
					treatment="outline"
					disabled={pending}
					type="submit"
					aria-label={`Save ${details.label.toLowerCase()}`}
				>
					{pending ? 'Saving…' : 'Save'}
				</sp-button>
			</div>
			{state.status !== 'idle' && (
				<sp-help-text
					className="setting-output"
					variant={state.status === 'denied' ? 'negative' : 'neutral'}
					role="status"
				>
					{state.status === 'success' ? 'Saved. Applies to new snapshots.' : state.output}
				</sp-help-text>
			)}
		</form>
	)
}

export function CaptureSettingsForm({ rows }: { rows: CaptureSettingRow[] }) {
	return (
		<div className="settings-groups">
			{settingGroups.map(group => (
				<sp-card key={group.title} className="settings-panel" aria-label={group.title}>
					<div slot="heading">
						<h3 className="spectrum-Heading spectrum-Heading--sizeS">{group.title}</h3>
						<p>{group.description}</p>
					</div>
					<div slot="footer">
						{rows
							.filter(row => group.paths.includes(row.path))
							.map((row, index) => (
								<div key={row.path}>
									{index > 0 && <sp-divider size="s" />}
									<CaptureSettingField row={row} />
								</div>
							))}
					</div>
				</sp-card>
			))}
		</div>
	)
}
