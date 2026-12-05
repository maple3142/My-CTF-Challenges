import { notFound } from 'next/navigation'
import { getPreview } from '@/lib/store'
import { SnapshotRenderer } from '@/components/SnapshotRenderer'

export default async function RenderPage({ params }: { params: Promise<{ id: string }> }) {
	const { id } = await params
	const preview = getPreview(id)
	if (!preview) notFound()
	return (
		<SnapshotRenderer
			preview={{
				url: preview.url,
				status: preview.status,
				title: preview.title,
				hostname: preview.hostname,
				approvedSnapshot: preview.approvedSnapshot
			}}
		/>
	)
}
