// This file describes what a vault item looks like and talks to the vault API.
import { apiRequest } from './api'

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
	return response.items
}

// Replace the server's copy of the vault with the current React state.
export async function saveUserPasswords(items: VaultItem[]): Promise<void> {
	await apiRequest<{ ok: true }>('/vault', {
		method: 'PUT',
		body: JSON.stringify({ items }),
	})
}
