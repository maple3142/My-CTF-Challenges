// Copy to params.mjs and fill in values from the target production build.
// Keep the private key's BEGIN/END lines and all embedded newlines.
export const params = {
	baseUrl: 'http://127.0.0.1:3000',
	captureUrl: 'file:///etc/hostname',
	rsaPrivateKeyPem: `-----BEGIN PRIVATE KEY-----
REPLACE_WITH_PRIVATE_KEY_BODY
-----END PRIVATE KEY-----
`,
	serverActionEncryptionKeyBase64: '',
	settingsActionId: '',
	logActionId: '',
	jwtCookieName: 'token'
}
