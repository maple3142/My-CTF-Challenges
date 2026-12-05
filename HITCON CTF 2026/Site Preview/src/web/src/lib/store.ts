import { randomUUID } from 'node:crypto'

export type ReviewStatus = 'pending' | 'rejected' | 'approved'
export type ApprovedSnapshot = { dataUrl: string; width: number; height: number }
export type Preview = {
	id: string
	url: string
	hostname: string
	title: string
	status: ReviewStatus
	revision: number
	reviewRequestedAt?: number
	reviewSubmitting?: boolean
	approvedSnapshot?: ApprovedSnapshot
}

const records = new Map<string, Preview>()

export function createPreview(url: URL): Preview {
	const preview: Preview = {
		id: randomUUID(),
		url: url.href,
		hostname: url.hostname,
		title: url.hostname,
		status: 'pending',
		revision: 0
	}
	records.set(preview.id, preview)
	return preview
}

export function getPreview(id: string) {
	return records.get(id)
}

export function updatePreview(id: string, changes: Partial<Preview>) {
	const preview = records.get(id)
	if (!preview) throw new Error('Preview no longer exists')
	Object.assign(preview, changes)
}

export function approveSnapshot(id: string, snapshot: ApprovedSnapshot) {
	const preview = records.get(id)
	if (!preview) throw new Error('Preview no longer exists')
	preview.approvedSnapshot = snapshot
	preview.status = 'approved'
	preview.revision++
}

export function rejectPreview(id: string) {
	const preview = records.get(id)
	if (!preview) throw new Error('Preview no longer exists')
	delete preview.approvedSnapshot
	preview.status = 'rejected'
	preview.revision++
}
