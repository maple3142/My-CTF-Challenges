'use client'

import { useEffect, useState, useTransition } from 'react'
import { useRouter } from 'next/navigation'
import { errorMessage } from '@/lib/errors'
import type { ReviewStatus } from '@/lib/store'
import { reviewStatusPresentation } from '@/lib/preview'

export function ReviewControls({
	requestReviewAction,
	status,
	submitting,
	reviewRequestedAt,
	siteOrigin
}: {
	requestReviewAction: () => Promise<{ error?: string }>
	status: ReviewStatus
	submitting: boolean
	reviewRequestedAt?: number
	siteOrigin: string
}) {
	const router = useRouter()
	const [busy, startTransition] = useTransition()
	const [error, setError] = useState('')
	const requestedAt = reviewRequestedAt === undefined ? undefined : new Date(reviewRequestedAt)
	const statusText = reviewStatusPresentation[status].label
	let buttonText = 'Request Review'
	if (busy || submitting) buttonText = 'Submitting for review…'
	else if (error) buttonText = 'Retry Review'

	useEffect(() => {
		const refresh = () => router.refresh()
		window.addEventListener('focus', refresh)
		return () => window.removeEventListener('focus', refresh)
	}, [router])

	useEffect(() => {
		if (!submitting) return
		const timer = window.setInterval(() => router.refresh(), 3000)
		return () => window.clearInterval(timer)
	}, [router, submitting])

	function requestReview() {
		if (busy || submitting) return
		setError('')
		startTransition(async () => {
			try {
				const result = await requestReviewAction()
				if (result.error) setError(result.error)
			} catch (cause) {
				setError(errorMessage(cause, 'Could not request a review.'))
			}
		})
	}

	return (
		<sp-card className="panel">
			<h2 slot="heading" className="spectrum-Heading spectrum-Heading--sizeS">
				Website review
			</h2>
			<section slot="footer" className="form-section" aria-busy={busy || submitting}>
				<p className="spectrum-Body" role="status">
					<strong>{statusText}</strong>
				</p>
				<p className="spectrum-Body">
					Request the reviewer visit to this website. The revierer is authenticated on {siteOrigin}.
				</p>
				{requestedAt !== undefined && (
					<sp-help-text>
						Requested <time dateTime={requestedAt.toISOString()}>{requestedAt.toUTCString()}</time>
					</sp-help-text>
				)}
				<sp-button variant="accent" onClick={requestReview} disabled={busy || submitting}>
					{buttonText}
				</sp-button>
				{error && (
					<sp-help-text variant="negative" role="alert">
						{error}
					</sp-help-text>
				)}
			</section>
		</sp-card>
	)
}
