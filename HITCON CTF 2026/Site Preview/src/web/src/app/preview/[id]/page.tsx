import { refresh } from 'next/cache'
import { notFound } from 'next/navigation'
import { SiteShell } from '@/components/SiteShell'
import { PreviewViewer } from '@/components/PreviewViewer'
import { ReviewControls } from '@/components/ReviewControls'
import { ReviewerControls } from '@/components/ReviewerControls'
import { getTokenRole } from '@/lib/auth'
import {
	approveSnapshot,
	getPreview,
	rejectPreview,
	updatePreview,
	type ApprovedSnapshot,
	type Preview
} from '@/lib/store'
import { actionError, getOrigin, RequestError } from '@/lib/http'
import { EmbedControls } from '@/components/EmbedControls'
import { reviewStatusPresentation } from '@/lib/preview'

function getBotUrl(path: string) {
	const origin = process.env.REVIEWER_BOT_ORIGIN
	if (!origin) throw new Error('Reviewer bot integration is not configured')
	try {
		return new URL(path, origin)
	} catch {
		throw new Error('REVIEWER_BOT_ORIGIN is invalid')
	}
}

async function reviewWebsite(url: string) {
	const endpoint = getBotUrl('/submit')
	const response = await fetch(endpoint, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ url }),
		cache: 'no-store'
	})
	if (response.status === 400) {
		const { error } = await response.json()
		throw new RequestError(error)
	}
	if (!response.ok) throw new Error(`Reviewer bot failed (${response.status})`)
	return await response.json()
}

let botInfo: { site: string } | null = null

async function getBotInfo() {
	if (botInfo) return botInfo
	const endpoint = getBotUrl('/info')
	const response = await fetch(endpoint, { cache: 'no-store' })
	if (!response.ok) throw new Error(`Reviewer bot failed (${response.status})`)
	botInfo = await response.json()
	if (!botInfo || typeof botInfo.site !== 'string') throw new Error('Reviewer bot returned invalid info')
	return botInfo
}

function requestReview(preview: Preview) {
	updatePreview(preview.id, { reviewSubmitting: true, reviewRequestedAt: Date.now() })
}

export default async function PreviewPage({ params }: { params: Promise<{ id: string }> }) {
	const { id } = await params
	const preview = getPreview(id) ?? notFound()
	const status = reviewStatusPresentation[preview.status]
	const reviewer = (await getTokenRole()) === 'reviewer'

	async function requestReviewAction() {
		'use server'

		try {
			if (!preview.reviewSubmitting) {
				requestReview(preview)
				try {
					await reviewWebsite(preview.url)
					rejectPreview(preview.id)
				} catch (error) {
					if (error instanceof RequestError) throw error
					console.error('Unable to review website:', error)
					throw new RequestError('The reviewer is temporarily unavailable. Try again.')
				} finally {
					updatePreview(preview.id, { reviewSubmitting: false })
					refresh()
				}
			}
			refresh()
			return {}
		} catch (error) {
			return actionError(error)
		}
	}

	async function approveAction(snapshot: ApprovedSnapshot) {
		'use server'

		if ((await getTokenRole()) !== 'reviewer') return actionError(new RequestError('Reviewer access is required.'))
		try {
			approveSnapshot(preview.id, snapshot)
			refresh()
			return {}
		} catch (error) {
			return actionError(error)
		}
	}

	async function rejectAction() {
		'use server'

		if ((await getTokenRole()) !== 'reviewer') return actionError(new RequestError('Reviewer access is required.'))
		try {
			rejectPreview(preview.id)
			refresh()
			return {}
		} catch (error) {
			return actionError(error)
		}
	}

	const info = await getBotInfo()
	const siteOrigin = getOrigin(info.site)

	return (
		<SiteShell>
			<main className="page-content">
				<sp-link href="/">Back to new preview</sp-link>
				<div className="page-heading">
					<div className="preview-heading-text">
						<span className="spectrum-Detail spectrum-Detail--sizeS">Unlisted preview</span>
						<h1 className="spectrum-Heading spectrum-Heading--sizeL">{preview.hostname}</h1>
						<sp-link href={preview.url} target="_blank" rel="noopener noreferrer">
							{preview.url}
						</sp-link>
					</div>
					<sp-status-light variant={status.variant}>{status.label}</sp-status-light>
				</div>
				<div className="preview-grid">
					<PreviewViewer key={`${id}:${preview.revision}`} id={id} />
					<aside className="preview-details">
						<ReviewControls
							requestReviewAction={requestReviewAction}
							status={preview.status}
							submitting={preview.reviewSubmitting ?? false}
							reviewRequestedAt={preview.reviewRequestedAt}
							siteOrigin={siteOrigin}
						/>
						{reviewer && (
							<ReviewerControls
								url={preview.url}
								approveAction={approveAction}
								rejectAction={rejectAction}
							/>
						)}
						<EmbedControls id={id} hostname={preview.hostname} />
					</aside>
				</div>
			</main>
		</SiteShell>
	)
}
