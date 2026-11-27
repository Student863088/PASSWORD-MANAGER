// Account settings for profile pictures, sign-in updates, and permanent account deletion.
import { useState } from 'react'
import type { ChangeEvent } from 'react'
import type { FormEvent } from 'react'
import { deleteAccount, saveProfilePicture, updateAccount } from './user'
import { checkPwnedPassword } from './api'
import './App.css'

// Props bind this view to the active account and a profile-picture callback.
type SettingsProps = {
	username: string
	isDemo: boolean
	profilePicture: string | null
	onProfilePictureChange: (image: string | null) => void
}

// The settings component manages profile, sign-in, and account deletion interactions.
function Settings({ username, isDemo, profilePicture, onProfilePictureChange }: SettingsProps) {
	// Sign-in update state stores the confirmation passphrase and proposed account details.
	const [currentPassphrase, setCurrentPassphrase] = useState('')
	const [newUsername, setNewUsername] = useState(username)
	const [newPassphrase, setNewPassphrase] = useState('')
	const [message, setMessage] = useState('')
	const [isError, setIsError] = useState(false)
	const [isSaving, setIsSaving] = useState(false)
	// Profile-picture state separates an uncommitted preview from persisted image feedback.
	const [pictureMessage, setPictureMessage] = useState('')
	const [isPictureError, setIsPictureError] = useState(false)
	const [pendingProfilePicture, setPendingProfilePicture] = useState<string | null>(null)
	// Deletion state requires a passphrase and tracks progress and server feedback.
	const [deletePassphrase, setDeletePassphrase] = useState('')
	const [isDeleting, setIsDeleting] = useState(false)
	const [deleteMessage, setDeleteMessage] = useState('')
	const [isDeleteError, setIsDeleteError] = useState(false)

	// Validate the selected image and convert it to a preview data URL.
	function handleProfilePictureChange(event: ChangeEvent<HTMLInputElement>) {
		const file = event.target.files?.[0]
		// Resetting the native input lets users choose the same file again later.
		event.target.value = ''
		if (!file) return
		if (!file.type.startsWith('image/')) {
			setIsPictureError(true)
			setPictureMessage('Choose an image file.')
			return
		}
		if (file.size > 2 * 1024 * 1024) {
			setIsPictureError(true)
			setPictureMessage('Choose an image smaller than 2 MB.')
			return
		}

		// Browser file reading keeps the image preview entirely in the client.
		const reader = new FileReader()
		reader.onload = () => {
			if (typeof reader.result !== 'string') return
			setPendingProfilePicture(reader.result)
			setIsPictureError(false)
			setPictureMessage('Preview ready. Save the picture to apply it.')
		}
		reader.onerror = () => {
			setIsPictureError(true)
			setPictureMessage('Unable to read this image.')
		}
		reader.readAsDataURL(file)
	}

	// Persist the previewed image through local browser storage.
	function savePendingProfilePicture() {
		if (!pendingProfilePicture) return
		try {
			saveProfilePicture(username, pendingProfilePicture)
			onProfilePictureChange(pendingProfilePicture)
			setPendingProfilePicture(null)
			setIsPictureError(false)
			setPictureMessage('Profile picture updated.')
		} catch {
			setIsPictureError(true)
			setPictureMessage('Unable to save this image in browser storage.')
		}
	}

	// Remove the saved picture and clear any preview still awaiting confirmation.
	function removeProfilePicture() {
		try {
			saveProfilePicture(username, null)
			onProfilePictureChange(null)
			setPendingProfilePicture(null)
			setIsPictureError(false)
			setPictureMessage('Profile picture removed.')
		} catch {
			setIsPictureError(true)
			setPictureMessage('Unable to remove this image.')
		}
	}

	// Submit account updates, reload on success, and keep the form available on failure.
	async function handleSubmit(event: FormEvent<HTMLFormElement>) {
		event.preventDefault()
		setMessage('')
		// Avoid an API call when neither username nor passphrase was changed.
		if (newUsername.trim().toLowerCase() === username.toLowerCase() && !newPassphrase) {
			setMessage('No sign-in details changed.')
			setIsError(false)
			return
		}
		setIsSaving(true)
		try {
			if (newPassphrase) {
				setMessage('Checking the new passphrase...')
				try {
					const breach = await checkPwnedPassword(newPassphrase)
					if (breach.pwned) {
						setIsError(true)
						setMessage(`This passphrase has appeared in ${breach.count.toLocaleString()} known breach${breach.count === 1 ? '' : 's'}. Choose a different passphrase.`)
						setIsSaving(false)
						return
					}
				} catch {
					// An unavailable breach service does not prevent the user from changing their passphrase.
				}
			}
			await updateAccount(username, currentPassphrase, {
				username: newUsername,
				passphrase: newPassphrase || undefined,
			})
			window.location.reload()
		} catch (error) {
			setIsError(true)
			setMessage(error instanceof Error ? error.message : 'Unable to update this account.')
			setIsSaving(false)
		}
	}

	// Require explicit confirmation before permanently deleting the account and vault.
	async function handleDeleteAccount() {
		if (!window.confirm('Permanently delete your account and all of its saved vault entries? This cannot be undone.')) return
		setIsDeleting(true)
		setIsDeleteError(false)
		setDeleteMessage('')
		try {
			await deleteAccount(deletePassphrase, username)
			window.location.reload()
		} catch (error) {
			setIsDeleteError(true)
			setDeleteMessage(error instanceof Error ? error.message : 'Unable to delete this account.')
			setIsDeleting(false)
		}
	}

	return (
		<div className="settings-page">
			<header className="settings-heading">
				<p className="eyebrow">ACCOUNT</p>
				<h1>Account settings</h1>
				<p>Manage your profile and sign-in details.</p>
			</header>
			<section className="settings-profile" aria-labelledby="profile-picture-heading">
				<div className="profile-picture-preview">
					{pendingProfilePicture || profilePicture ? <img src={pendingProfilePicture ?? profilePicture ?? ''} alt="Account profile preview" /> : <span>{username.slice(0, 2).toUpperCase()}</span>}
				</div>
				<div className="profile-picture-details">
					<h2 id="profile-picture-heading">Profile picture</h2>
					<p>Choose an image up to 2 MB.</p>
					<div className="profile-picture-actions">
						<label className="primary profile-image-picker">
							{profilePicture ? 'Change picture' : 'Add picture'}
							<input type="file" accept="image/*" onChange={handleProfilePictureChange} />
						</label>
						{pendingProfilePicture && <button type="button" className="primary" onClick={savePendingProfilePicture}>Save picture</button>}
						{profilePicture && <button type="button" className="profile-image-remove" onClick={removeProfilePicture}>Remove</button>}
					</div>
					{pictureMessage && <p className={`settings-message ${isPictureError ? 'error' : ''}`} role={isPictureError ? 'alert' : 'status'}>{pictureMessage}</p>}
				</div>
			</section>
			{isDemo ? (
				<p className="settings-notice">The demo vault is not linked to a registered account. Sign out and create an account to edit sign-in details.</p>
			) : (
				<>
				<form className="settings-form" onSubmit={handleSubmit}>
					<label className="settings-field">
						<span>Current passphrase</span>
						<input type="password" autoComplete="current-password" value={currentPassphrase} onChange={(event) => setCurrentPassphrase(event.target.value)} required />
					</label>
					<label className="settings-field">
						<span>Username</span>
						<input type="text" autoComplete="username" value={newUsername} onChange={(event) => setNewUsername(event.target.value)} minLength={3} maxLength={32} pattern="[a-zA-Z0-9._-]+" required />
					</label>
					<label className="settings-field">
						<span>New passphrase</span>
						<input type="password" autoComplete="new-password" value={newPassphrase} onChange={(event) => setNewPassphrase(event.target.value)} minLength={newPassphrase ? 8 : undefined} />
						<small>Leave blank to keep your current passphrase. Use at least 8 characters to change it.</small>
					</label>
					{message && <p className={`settings-message ${isError ? 'error' : ''}`} role={isError ? 'alert' : 'status'}>{message}</p>}
					<div className="settings-actions"><button type="submit" className="primary" disabled={isSaving}>{isSaving ? 'Saving...' : 'Save changes'}</button></div>
				</form>
				<section className="settings-danger" aria-labelledby="delete-account-heading">
					<h2 id="delete-account-heading">Delete account</h2>
					<p>This permanently removes your sign-in account and all saved vault entries. Enter your current passphrase to confirm.</p>
					<label className="settings-field">
						<span>Current passphrase</span>
						<input type="password" autoComplete="current-password" value={deletePassphrase} onChange={(event) => setDeletePassphrase(event.target.value)} required />
					</label>
					{deleteMessage && <p className={`settings-message ${isDeleteError ? 'error' : ''}`} role={isDeleteError ? 'alert' : 'status'}>{deleteMessage}</p>}
					<button type="button" className="danger-button" onClick={handleDeleteAccount} disabled={isDeleting || !deletePassphrase}>{isDeleting ? 'Deleting...' : 'Delete my account'}</button>
				</section>
				</>
			)}
		</div>
	)
}

export default Settings