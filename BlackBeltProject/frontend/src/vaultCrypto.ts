// Browser-side encryption for saved vault values. The server only receives ciphertext.
let activeVaultKey: CryptoKey | null = null

function hexToBytes(hex: string): Uint8Array {
	if (!/^[0-9a-f]+$/i.test(hex) || hex.length % 2 !== 0) {
		throw new Error('Vault encryption salt is invalid.')
	}
	return Uint8Array.from(hex.match(/.{2}/g)?.map((pair) => Number.parseInt(pair, 16)) ?? [])
}

function bytesToBase64(bytes: Uint8Array): string {
	let binary = ''
	bytes.forEach((byte) => { binary += String.fromCharCode(byte) })
	return btoa(binary)
}

function base64ToBytes(value: string): Uint8Array {
	const binary = atob(value)
	const bytes = new Uint8Array(binary.length)
	for (let index = 0; index < binary.length; index += 1) {
		bytes[index] = binary.charCodeAt(index)
	}
	return bytes
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
	return new Uint8Array(bytes).buffer
}

// Derive a separate AES key from the typed master passphrase and public account salt.
export async function deriveVaultKey(passphrase: string, saltHex: string): Promise<CryptoKey> {
	const salt = hexToBytes(saltHex)
	const passphraseBytes = new TextEncoder().encode(passphrase)
	const passphraseKey = await crypto.subtle.importKey(
		'raw',
		toArrayBuffer(passphraseBytes),
		'PBKDF2',
		false,
		['deriveKey'],
	)
	return crypto.subtle.deriveKey(
		{
			name: 'PBKDF2',
			salt: toArrayBuffer(salt),
			iterations: 150_000,
			hash: 'SHA-256',
		},
		passphraseKey,
		{ name: 'AES-GCM', length: 256 },
		false,
		['encrypt', 'decrypt'],
	)
}

export function setActiveVaultKey(key: CryptoKey): void {
	activeVaultKey = key
}

export function getActiveVaultKey(): CryptoKey | null {
	return activeVaultKey
}

export function clearActiveVaultKey(): void {
	activeVaultKey = null
}

// AES-GCM creates authenticated ciphertext and a unique 12-byte IV for every value.
export async function encryptVaultValue(value: string): Promise<string> {
	if (!value) return ''
	if (!activeVaultKey) throw new Error('Unlock your vault before saving items.')
	const iv = crypto.getRandomValues(new Uint8Array(12))
	const plaintext = new TextEncoder().encode(value)
	const ciphertext = await crypto.subtle.encrypt(
		{ name: 'AES-GCM', iv: toArrayBuffer(iv) },
		activeVaultKey,
		toArrayBuffer(plaintext),
	)
	return `v1:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(ciphertext))}`
}

// Leave older plaintext values readable while existing entries are gradually migrated.
export async function decryptVaultValue(value: string): Promise<string> {
	if (!value) return ''
	if (!value.startsWith('v1:')) return value
	if (!activeVaultKey) throw new Error('Unlock your vault before viewing items.')
	const parts = value.split(':')
	if (parts.length !== 3) throw new Error('This vault value could not be decrypted.')
	try {
		const iv = base64ToBytes(parts[1])
		const ciphertext = base64ToBytes(parts[2])
		const plaintext = await crypto.subtle.decrypt(
			{ name: 'AES-GCM', iv: toArrayBuffer(iv) },
			activeVaultKey,
			toArrayBuffer(ciphertext),
		)
		return new TextDecoder().decode(plaintext)
	} catch {
		throw new Error('The vault could not be unlocked with this passphrase.')
	}
}
