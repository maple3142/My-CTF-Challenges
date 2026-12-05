'use client'

/* eslint-disable @next/next/no-img-element -- approved screenshot bytes are supplied by the store */
import { useCallback, useEffect, useRef, useState } from 'react'
import type { Preview } from '@/lib/store'
import { reviewStatusPresentation, type PreviewMetadata, type RenderEmbedPayload } from '@/lib/preview'

type RendererPreview = Pick<Preview, 'url' | 'status' | 'title' | 'hostname' | 'approvedSnapshot'>

function getPreviewMetadata(
	preview: Pick<Preview, 'title' | 'url' | 'hostname' | 'status'>,
	imageState: PreviewMetadata['imageState']
): PreviewMetadata {
	return {
		title: preview.title,
		url: preview.url,
		hostname: preview.hostname,
		reviewStatus: preview.status,
		imageState
	}
}

function getPlaceholder(status: Preview['status'], imageState: PreviewMetadata['imageState']) {
	if (imageState === 'error') {
		return { title: 'Snapshot unavailable', description: 'The approved image could not be loaded.' }
	}
	if (status === 'rejected') {
		return { title: 'Review rejected', description: 'This website was rejected. No public snapshot is available.' }
	}
	return {
		title: 'No approved snapshot',
		description: 'A snapshot will be published here when a reviewer approves this website.'
	}
}

export function SnapshotRenderer({ preview }: { preview: RendererPreview }) {
	const content = useRef<HTMLDivElement>(null)
	const [imageState, setImageState] = useState<PreviewMetadata['imageState']>(
		preview.approvedSnapshot ? 'loading' : 'none'
	)
	const status = reviewStatusPresentation[preview.status]
	const placeholder = getPlaceholder(preview.status, imageState)
	const imageRef = useCallback((image: HTMLImageElement | null) => {
		if (image?.complete) setImageState(image.naturalWidth ? 'ready' : 'error')
	}, [])

	useEffect(() => {
		function send(payload: RenderEmbedPayload) {
			if (window.parent !== window) window.parent.postMessage(payload, '*')
		}
		const element = content.current
		if (!element) return
		const resize = () => {
			send({ type: 'render-embed:resize', height: Math.ceil(element.getBoundingClientRect().height) })
		}
		function report() {
			send({ type: 'render-embed:metadata', metadata: getPreviewMetadata(preview, imageState) })
			resize()
		}
		const observer = new ResizeObserver(resize)
		observer.observe(element)
		report()
		return () => {
			observer.disconnect()
		}
	}, [preview, imageState])

	return (
		<div ref={content} className="render-snapshot">
			<header className="render-header">
				<div className="render-heading">
					<span className="render-eyebrow">Website snapshot</span>
					<h1>{preview.hostname}</h1>
				</div>
				<sp-status-light variant={status.variant}>{status.label}</sp-status-light>
			</header>
			<sp-divider size="s" />
			{preview.approvedSnapshot && imageState !== 'error' ? (
				<div className="render-image" aria-busy={imageState === 'loading'}>
					<img
						ref={imageRef}
						className="snapshot-image"
						src={preview.approvedSnapshot.dataUrl}
						alt={`Approved snapshot of ${preview.hostname}`}
						width={preview.approvedSnapshot.width}
						height={preview.approvedSnapshot.height}
						onLoad={() => setImageState('ready')}
						onError={() => setImageState('error')}
					/>
					{imageState === 'loading' && (
						<div className="render-loading">
							<sp-progress-circle label="Loading snapshot…" />
						</div>
					)}
				</div>
			) : (
				<sp-illustrated-message className="snapshot-pending" role="status">
					<div className="render-placeholder-icon" aria-hidden="true">
						<svg
							width="28"
							height="28"
							viewBox="0 0 28 28"
							fill="none"
							stroke="currentColor"
							strokeWidth="1.5"
						>
							<rect x="3" y="5" width="22" height="18" rx="3" />
							<path d="M3 11h22M7 8h1m2 0h1M9 18l3-3 3 3 3-2 3 4" />
						</svg>
					</div>
					<h2 slot="heading">{placeholder.title}</h2>
					<p slot="description">{placeholder.description}</p>
				</sp-illustrated-message>
			)}
			<sp-divider size="s" />
			<footer className="render-footer">
				<sp-link href={preview.url} target="_blank" rel="noopener noreferrer">
					Visit website <span aria-hidden="true">↗</span>
				</sp-link>
				<span>SitePreview</span>
			</footer>
		</div>
	)
}
