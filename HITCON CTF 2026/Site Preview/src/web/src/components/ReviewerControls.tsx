'use client'

import { useState, useTransition } from 'react'
import { errorMessage } from '@/lib/errors'
import type { ApprovedSnapshot } from '@/lib/store'

async function captureSnapshot(url: string): Promise<ApprovedSnapshot | { error: string }> {
	const response = await fetch('/api/snapshot', {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ url })
	})
	return response.json()
}

export function ReviewerControls({
	url,
	approveAction,
	rejectAction
}: {
	url: string
	approveAction: (snapshot: ApprovedSnapshot) => Promise<{ error?: string }>
	rejectAction: () => Promise<{ error?: string }>
}) {
	const [busy, startTransition] = useTransition()
	const [decision, setDecision] = useState<'approve' | 'reject'>('approve')
	const [error, setError] = useState('')

	function decide(value: 'approve' | 'reject') {
		if (busy) return
		setDecision(value)
		setError('')
		startTransition(async () => {
			try {
				let result: { error?: string }
				if (value === 'approve') {
					const snapshot = await captureSnapshot(url)
					if ('error' in snapshot) {
						setError(snapshot.error)
						return
					}
					result = await approveAction(snapshot)
				} else {
					result = await rejectAction()
				}
				if (result.error) setError(result.error)
			} catch (cause) {
				setError(errorMessage(cause, 'Could not save the review decision.'))
			}
		})
	}

	return (
		<sp-card className="panel">
			<h2 slot="heading" className="spectrum-Heading spectrum-Heading--sizeS">
				Reviewer decision
			</h2>
			<section slot="footer" className="form-section" aria-busy={busy}>
				<p className="spectrum-Body">
					Approve to capture the submitted website and publish its snapshot. Reject to remove any public
					snapshot. You can change the decision without a review request.
				</p>
				<sp-button-group vertical>
					<sp-button variant="accent" onClick={() => decide('approve')} disabled={busy}>
						{busy && decision === 'approve' ? 'Capturing and approving…' : 'Approve'}
					</sp-button>
					<sp-button variant="negative" onClick={() => decide('reject')} disabled={busy}>
						{busy && decision === 'reject' ? 'Rejecting…' : 'Reject'}
					</sp-button>
				</sp-button-group>
				{error && (
					<sp-help-text variant="negative" role="alert">
						{error}
					</sp-help-text>
				)}
			</section>
		</sp-card>
	)
}
