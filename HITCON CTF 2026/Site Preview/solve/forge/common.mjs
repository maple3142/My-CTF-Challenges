import { createCipheriv, randomBytes } from 'node:crypto'
import jwt from 'jsonwebtoken'

// Callers supply the claims, signing key, and JWT options.
export function signJwt(claims, privateKey, options) {
	return jwt.sign(claims, privateKey, options)
}

// The caller must start Node with --conditions react-server and use the same
// React build mode as the target application.
export async function encodeFlight(value) {
	const { renderToReadableStream } = await import('next/dist/compiled/react-server-dom-webpack/server.node.js')
	return new Response(renderToReadableStream(value, {})).text()
}

export async function decodeFlight(
	flight,
	serverConsumerManifest = {
		moduleLoading: null,
		moduleMap: {},
		serverModuleMap: {}
	}
) {
	const { createFromReadableStream } = await import('next/dist/compiled/react-server-dom-webpack/client.node.js')
	return createFromReadableStream(
		new ReadableStream({
			start(controller) {
				controller.enqueue(new TextEncoder().encode(flight))
				controller.close()
			}
		}),
		{ serverConsumerManifest }
	)
}

// Next.js inline Server Action captures use AES-GCM over actionId + Flight.
// The returned base64 is IV (16 bytes) + ciphertext + GCM tag (16 bytes).
export function encryptFlightCapture({ actionId, flight, key }) {
	const keyBytes = Buffer.isBuffer(key) ? key : Buffer.from(key)
	if (keyBytes.length !== 32) throw new Error(`Expected a 32-byte action key, got ${keyBytes.length}`)
	const iv = randomBytes(16)
	const cipher = createCipheriv('aes-256-gcm', keyBytes, iv)
	const encrypted = Buffer.concat([cipher.update(actionId + flight, 'utf8'), cipher.final()])
	return Buffer.concat([iv, encrypted, cipher.getAuthTag()]).toString('base64')
}

export async function encodeActionReply(args) {
	const { encodeReply } = await import('next/dist/compiled/react-server-dom-webpack/client.node.js')
	return encodeReply(args)
}

// --- Shared CLI + operator-action helpers (used by pollute.mjs, read-log.mjs) ---

// Reads `--name value` from process.argv, or returns the fallback.
export function option(name, fallback) {
	const position = process.argv.indexOf(name)
	return position < 0 ? fallback : process.argv[position + 1]
}

// Role-only operator JWT, the shape the current app's getTokenRole accepts.
export function operatorToken(params) {
	if (!params.rsaPrivateKeyPem) throw new Error('Set rsaPrivateKeyPem in forge/params.mjs')
	return signJwt({ role: 'operator' }, params.rsaPrivateKeyPem, {
		algorithm: 'RS256',
		issuer: 'sitepreview',
		audience: 'sitepreview',
		noTimestamp: true
	})
}

// Loads and validates the 32-byte Server Action encryption key from params.
export function actionKey(params) {
	if (!params.serverActionEncryptionKeyBase64) throw new Error('Set serverActionEncryptionKeyBase64 in forge/params.mjs')
	const key = Buffer.from(params.serverActionEncryptionKeyBase64, 'base64')
	if (key.length !== 32) throw new Error(`Expected a 32-byte action key, got ${key.length}`)
	return key
}

// Forges an operator-authenticated inline Server Action call: `capture` is the
// bound-args array encrypted into the Flight capture; `args` are the extra
// client reply arguments the action takes after it. Returns the fetch Response.
export async function callOperatorAction({ base, path, actionId, capture, args = [], params }) {
	const flight = await encodeFlight(capture)
	const encrypted = encryptFlightCapture({ actionId, flight, key: actionKey(params) })
	const actionBody = await encodeActionReply([encrypted, ...args])
	return fetch(`${base}${path}`, {
		method: 'POST',
		headers: {
			...(typeof actionBody === 'string' ? { 'content-type': 'text/plain;charset=UTF-8' } : {}),
			'next-action': actionId,
			origin: base,
			cookie: `${params.jwtCookieName ?? 'token'}=${operatorToken(params)}`
		},
		body: actionBody
	})
}
