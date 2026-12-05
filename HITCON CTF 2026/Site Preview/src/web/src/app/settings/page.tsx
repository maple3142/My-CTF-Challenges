import { readFile } from 'node:fs/promises'
import { notFound } from 'next/navigation'
import { CaptureSettingsForm, type UpdateSettingState } from '@/components/CaptureSettingsForm'
import { CaptureLogPanel, type CaptureLogState } from '@/components/CaptureLogPanel'
import { SiteShell } from '@/components/SiteShell'
import { getTokenRole } from '@/lib/auth'
import { captureLogPath } from '@/lib/capture-log'
import { actionError } from '@/lib/http'
import { capturePaths, getSetting, setSetting } from '@/lib/settings'

export default async function CaptureSettingsPage() {
	if ((await getTokenRole()) !== 'operator') notFound()

	const logPath = captureLogPath

	async function showLogAction(): Promise<CaptureLogState> {
		'use server'

		if ((await getTokenRole()) !== 'operator') return { error: 'Operator access is required.' }
		try {
			return { content: await readFile(logPath) }
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { content: new Uint8Array() }
			return actionError(error)
		}
	}

	const rows = capturePaths.map(path => {
		const settingPath: string = path

		async function updateSetting(value: unknown): Promise<UpdateSettingState> {
			'use server'

			if ((await getTokenRole()) !== 'operator') return { status: 'denied', output: 'Operator JWT required.' }
			setSetting(settingPath.split('.'), value)
			return { status: 'success', output: `${settingPath} is now ${String(getSetting(settingPath.split('.')))}.` }
		}

		return { path, value: String(getSetting(path.split('.'))), action: updateSetting }
	})

	return (
		<SiteShell>
			<main className="page-content settings-page">
				<sp-link href="/">Back to SitePreview</sp-link>
				<div className="page-heading settings-heading">
					<div>
						<span className="spectrum-Detail spectrum-Detail--sizeS">Operator tools</span>
						<h1 className="spectrum-Heading spectrum-Heading--sizeL">Settings &amp; logs</h1>
						<p className="spectrum-Body settings-intro">
							Manage snapshot capture settings and view capture results.
						</p>
					</div>
				</div>
				<section aria-labelledby="capture-settings-heading">
					<h2 id="capture-settings-heading" className="spectrum-Heading spectrum-Heading--sizeM">
						Capture settings
					</h2>
					<p className="spectrum-Body settings-intro">
						Choose the browser size, loading timeout, and image quality for reviewer snapshots.
					</p>
					<CaptureSettingsForm rows={rows} />
					<p className="spectrum-Body spectrum-Body--sizeS settings-note">
						Save each setting separately. Changes apply to all new snapshots on this instance and reset when
						the app restarts. Existing snapshots are unchanged.
					</p>
				</section>
				<CaptureLogPanel showLogAction={showLogAction} />
			</main>
		</SiteShell>
	)
}
