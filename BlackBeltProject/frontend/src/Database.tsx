// This file describes what a vault item looks like and talks to the vault API.
import { apiRequest } from './api'
import { decryptVaultValue, encryptVaultValue } from './vaultCrypto'

// One saved item holds the login details plus a few dates and display settings.
export type VaultItem = {
	id: number
	name: string
	username: string
	password: string
	url: string
	category: string
	color: string
	notes?: string
	createdAt?: number
	lastEditedAt?: number | null
}

// Ask the server for every vault item that belongs to the signed-in account.
export async function getUserPasswords(): Promise<VaultItem[]> {
	const response = await apiRequest<{ items: VaultItem[] }>('/vault')
	return Promise.all(response.items.map(async (item) => ({
		...item,
		password: await decryptVaultValue(item.password),
		notes: await decryptVaultValue(item.notes ?? ''),
	})))
}

// Replace the server's copy of the vault with the current React state.
export async function saveUserPasswords(items: VaultItem[]): Promise<void> {
	const encryptedItems = await Promise.all(items.map(async (item) => ({
		...item,
		password: await encryptVaultValue(item.password),
		notes: await encryptVaultValue(item.notes ?? ''),
	})))
	await apiRequest<{ ok: true }>('/vault', {
		method: 'PUT',
		body: JSON.stringify({ items: encryptedItems }),
	})
}
