// Vault data types and API operations for loading and saving the current user's entries.
import { apiRequest } from './api'

// A vault entry includes display metadata, credentials, and optional edit timestamps.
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

// Load all vault entries owned by the currently authenticated session.
export async function getUserPasswords(): Promise<VaultItem[]> {
	const response = await apiRequest<{ items: VaultItem[] }>('/vault')
	return response.items
}

// Replace the authenticated user's server-side vault with the provided entry list.
export async function saveUserPasswords(items: VaultItem[]): Promise<void> {
	await apiRequest<{ ok: true }>('/vault', {
		method: 'PUT',
		body: JSON.stringify({ items }),
	})
}
