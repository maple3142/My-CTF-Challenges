import { generateKeyPairSync } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'

mkdirSync('.local', { recursive: true })
const { privateKey, publicKey } = generateKeyPairSync('rsa', {
	modulusLength: 8192,
	privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
	publicKeyEncoding: { type: 'spki', format: 'pem' }
})
writeFileSync('.local/jwt-private', privateKey, { mode: 0o600 })
writeFileSync('.local/jwt-public', publicKey)
console.log('Local RSA keys and operator token created in .local/.')
