import type { ReviewStatus } from './store'

export const reviewStatusPresentation = {
	approved: { label: 'Approved', variant: 'positive' },
	rejected: { label: 'Rejected', variant: 'negative' },
	pending: { label: 'Not reviewed', variant: 'neutral' }
} as const

export type PreviewMetadata = {
	title: string
	url: string
	hostname: string
	reviewStatus: ReviewStatus
	imageState: 'none' | 'loading' | 'ready' | 'error'
}

export type RenderEmbedPayload =
	{ type: 'render-embed:resize'; height: number } | { type: 'render-embed:metadata'; metadata: PreviewMetadata }
