// This is the main vault screen: search, filtering, item editing, settings, and sign-out all live here.
import { useEffect, useMemo, useState } from 'react'
import type { FormEvent } from 'react'
import { getUserPasswords, saveUserPasswords } from './Database'
import type { VaultItem } from './Database'
import { clearCurrentUser, getProfilePicture } from './user'
import { checkPwnedPassword } from './api'
import Settings from './Settings.tsx'
import Admin from './Admin.tsx'
import { deriveVaultKey, getActiveVaultKey, setActiveVaultKey } from './vaultCrypto'
import './App.css'

type AppProps = { username: string; userId: string; vaultSalt: string }

// Build a 20-character password with the browser's cryptographic random number generator.
function generateRandomPassword(): string {
  const characters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?'
  const passwordLength = 20
  const cutoff = Math.floor(256 / characters.length) * characters.length
  const password: string[] = []

  while (password.length < passwordLength) {
    const randomBytes = new Uint8Array(passwordLength - password.length)
    window.crypto.getRandomValues(randomBytes)
    for (const byte of randomBytes) {
      if (byte < cutoff) password.push(characters[byte % characters.length])
      if (password.length === passwordLength) break
    }
  }

  return password.join('')
}

// Turn a saved timestamp into an easy label like "Today" or "5 days ago".
function daysAgo(timestamp: number | undefined): string {
  if (timestamp === undefined) return 'Date unavailable'
  const days = Math.max(0, Math.floor((Date.now() - timestamp) / 86_400_000))
  if (days === 0) return 'Today'
  return `${days} day${days === 1 ? '' : 's'} ago`
}

// This component owns the vault items, page navigation, filters, and pop-up form.
function App({ username, userId, vaultSalt }: AppProps) {
  const displayName = username.charAt(0).toUpperCase() + username.slice(1)
  // Set up the profile, vault, selected item, and UI state for this visit.
  const [profilePicture, setProfilePicture] = useState(() => getProfilePicture(username))
  const [items, setItems] = useState<VaultItem[]>([])
  const [itemsLoaded, setItemsLoaded] = useState(false)
  const [storageError, setStorageError] = useState('')
  
  const [selectedId, setSelectedId] = useState(1)
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('All items')
  const [showPassword, setShowPassword] = useState(false)
  const [isAdding, setIsAdding] = useState(false)
  const [editingId, setEditingId] = useState<number | null>(null)
  const [copied, setCopied] = useState('')
  const [generatedPassword, setGeneratedPassword] = useState('')
  const [generatorMessage, setGeneratorMessage] = useState('')
  const [breachMessage, setBreachMessage] = useState('')
  const [isCheckingPassword, setIsCheckingPassword] = useState(false)
  const [isAccountMenuOpen, setIsAccountMenuOpen] = useState(false)
  const [activePage, setActivePage] = useState<'vault' | 'settings' | 'admin'>('vault')
  const [draft, setDraft] = useState({ name: '', username: '', password: '', url: '', category: 'Personal', notes: '' })
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(() => getActiveVaultKey())
  const [unlockPassphrase, setUnlockPassphrase] = useState('')
  const [unlockError, setUnlockError] = useState('')

  async function unlockVault(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setUnlockError('')
    try {
      const key = await deriveVaultKey(unlockPassphrase, vaultSalt)
      setActiveVaultKey(key)
      setVaultKey(key)
      setUnlockPassphrase('')
    } catch (error) {
      setUnlockError(error instanceof Error ? error.message : 'Unable to unlock the vault.')
    }
  }

  // Load the server vault once, and ignore a late response if the page closes.
  useEffect(() => {
    if (!vaultKey) return
    let cancelled = false
    getUserPasswords().then((storedItems) => {
      if (cancelled) return
      setItems(storedItems)
      setItemsLoaded(true)
    }).catch((error: unknown) => {
      if (cancelled) return
      setStorageError(error instanceof Error ? error.message : 'Unable to load your vault.')
    })
    return () => { cancelled = true }
  }, [vaultKey])

  // Wait 200 ms after edits before saving, so quick changes do not spam the API.
  useEffect(() => {
    if (!itemsLoaded || !vaultKey) return
    let cancelled = false
    const timeout = window.setTimeout(() => {
      saveUserPasswords(items).then(() => {
        if (!cancelled) setStorageError('')
      }).catch((error: unknown) => {
        if (!cancelled) setStorageError(error instanceof Error ? error.message : 'Unable to save your vault.')
      })
    }, 200)
    return () => {
      cancelled = true
      window.clearTimeout(timeout)
    }
  }, [items, itemsLoaded, vaultKey])

  // Clear the old breach message when the user picks a different vault item.
  useEffect(() => {
    setBreachMessage('')
  }, [selectedId])

  const categories = ['All items', ...Array.from(new Set(items.map((item) => item.category)))]
  // Combine the search box and category filter to decide which items should show.
  const visibleItems = useMemo(() => items.filter((item) => {
    const matchesQuery = `${item.name} ${item.username} ${item.url}`.toLowerCase().includes(query.toLowerCase())
    return matchesQuery && (category === 'All items' || item.category === category)
  }), [items, query, category])
  const selected = items.find((item) => item.id === selectedId) ?? visibleItems[0]

  // Copy one field and briefly change its button to say "Copied".
  function copyValue(value: string, label: string) {
    navigator.clipboard?.writeText(value)
    setCopied(label)
    window.setTimeout(() => setCopied(''), 1400)
  }

  // Check the selected password only when asked and show the breach count, not the hash.
  async function checkSelectedPassword() {
    if (!selected?.password) return
    setIsCheckingPassword(true)
    setBreachMessage('Checking this password...')
    try {
      const breach = await checkPwnedPassword(selected.password)
      setBreachMessage(breach.pwned
        ? `This password has appeared in ${breach.count.toLocaleString()} known breach${breach.count === 1 ? '' : 's'}. Consider changing it.`
        : 'No known breach was found for this password.')
    } catch {
      setBreachMessage('The breach-check service is temporarily unavailable.')
    } finally {
      setIsCheckingPassword(false)
    }
  }

  // Make a new random password and show it, or explain if generation fails.
  function generatePassword() {
    try {
      setGeneratedPassword(generateRandomPassword())
      setGeneratorMessage('')
    } catch (error) {
      setGeneratorMessage(error instanceof Error ? error.message : 'Unable to generate a password.')
    }
  }

  // Copy the generated password and tell the user whether the clipboard worked.
  async function copyGeneratedPassword() {
    try {
      await navigator.clipboard.writeText(generatedPassword)
      setGeneratorMessage('Copied to clipboard.')
    } catch {
      setGeneratorMessage('Unable to copy the password. Check clipboard permissions.')
    }
  }

  // The item form will either update an existing entry or add a new one.
  async function addItem(event: FormEvent) {
    event.preventDefault()
    setIsCheckingPassword(true)
    setBreachMessage('Checking this password...')
    try {
      const breach = await checkPwnedPassword(draft.password)
      if (breach.pwned) {
        setBreachMessage(`This password has appeared in ${breach.count.toLocaleString()} known breach${breach.count === 1 ? '' : 's'}. Choose a different password.`)
        setIsCheckingPassword(false)
        return
      }
    } catch {
      // A down breach service should not stop the user from saving an item.
    } finally {
      setIsCheckingPassword(false)
    }
    if (editingId !== null) {
      setItems((current) => current.map((item) => item.id === editingId ? { ...item, ...draft, lastEditedAt: Date.now() } : item))
      setSelectedId(editingId)
    } else {
      const createdAt = Date.now()
      const newItem = { ...draft, id: createdAt, createdAt, lastEditedAt: null, color: '#0f766e' }
      setItems((current) => [newItem, ...current])
      setSelectedId(newItem.id)
    }
    setEditingId(null)
    setDraft({ name: '', username: '', password: '', url: '', category: 'Personal', notes: '' })
    setIsAdding(false)
  }

  // Copy an entry into the form fields, then open the edit version of the dialog.
  function editItem(item: VaultItem) {
    setDraft({ name: item.name, username: item.username, password: item.password, url: item.url, category: item.category, notes: item.notes ?? '' })
    setBreachMessage('')
    setEditingId(item.id)
    setIsAdding(true)
  }

  // Clear the form and open it for a new vault item.
  function openNewItemModal() {
    setEditingId(null)
    setBreachMessage('')
    setDraft({ name: '', username: '', password: '', url: '', category: 'Personal', notes: '' })
    setIsAdding(true)
  }

  // Close the item dialog and stop editing the old item.
  function closeItemModal() {
    setBreachMessage('')
    setIsAdding(false)
    setEditingId(null)
  }

  // Delete the selected item and pick another item for the details panel.
  function deleteSelected() {
    if (!selected) return
    setItems((current) => current.filter((item) => item.id !== selected.id))
    setSelectedId(items.find((item) => item.id !== selected.id)?.id ?? 0)
  }

  // Clear local login state and reload so the login page appears.
  function signOut() {
    clearCurrentUser()
    window.location.reload()
  }

  useEffect(() => {
    if (vaultKey || userId !== 'demo') return
    deriveVaultKey('demo', vaultSalt).then((key) => {
      setActiveVaultKey(key)
      setVaultKey(key)
    }).catch(() => {
      setUnlockError('Unable to unlock the demo vault.')
    })
  }, [vaultKey, userId, vaultSalt])

  if (!vaultKey) {
    return (
      <main className="login-page">
        <section className="login-card">
          <p className="login-eyebrow">YOUR PRIVATE SPACE</p>
          <h1>Unlock your vault</h1>
          <p className="login-copy">Enter your master passphrase to decrypt saved passwords.</p>
          <form onSubmit={unlockVault}>
            <label className="login-label" htmlFor="vault-passphrase">MASTER PASSPHRASE</label>
            <div className="passphrase-input">
              <input
                id="vault-passphrase"
                type="password"
                value={unlockPassphrase}
                onChange={(event) => setUnlockPassphrase(event.target.value)}
                autoComplete="current-password"
                required
                autoFocus
              />
            </div>
            {unlockError && <p className="login-error" role="alert">{unlockError}</p>}
            <button className="unlock-button" type="submit">Unlock vault</button>
          </form>
          <button className="demo-button" type="button" onClick={signOut}>Sign out</button>
        </section>
      </main>
    )
  }

  return (
    <main className="app-shell">
      <aside className="sidebar">
          <div className="brand"><img className="brand-logo" src="/logo.png" alt="Syncript" /></div>
        <nav>
          <div className="nav-label">VAULT</div>
          <button className={`nav-item ${activePage === 'vault' ? 'active' : ''}`} onClick={() => { setActivePage('vault'); setCategory('All items') }}><span>▦</span> All items <b>{items.length}</b></button>
          {categories.slice(1).map((itemCategory) => <button className="nav-item" key={itemCategory} onClick={() => { setActivePage('vault'); setCategory(itemCategory) }}><span>◇</span>{itemCategory}</button>)}
        </nav>
        <section className="password-generator" aria-labelledby="password-generator-title">
          <h2 id="password-generator-title">Password generator</h2>
          <p>Make a strong, random password.</p>
          <output className="generated-password" aria-live="polite">{generatedPassword || 'Your password will appear here'}</output>
          <div className="generator-actions">
            <button type="button" onClick={generatePassword}>Generate</button>
            <button type="button" onClick={copyGeneratedPassword} disabled={!generatedPassword}>Copy</button>
          </div>
          {generatorMessage && <p className="generator-message" role="status">{generatorMessage}</p>}
        </section>
        <div className="sidebar-bottom"><button className={`nav-item ${activePage === 'settings' ? 'active' : 'muted'}`} onClick={() => setActivePage('settings')}><span>⚙</span> Settings</button><div className="local-note"><span className="status-dot" />Shared CSV vault<br /><small>Demo only — vault passwords are stored as readable text on the server.</small></div></div>
      </aside>

      <section className="content">
        <header className="topbar"><div className="breadcrumbs"><span>Vault</span><span>/</span><strong>{activePage === 'settings' ? 'Settings' : activePage === 'admin' ? 'Admin' : 'All items'}</strong></div><div className="top-actions"><button className={`admin-nav-button ${activePage === 'admin' ? 'active' : ''}`} type="button" onClick={() => setActivePage('admin')}>Admin</button><div className="account-menu"><button className="avatar mini" type="button" aria-label="Open account menu" aria-haspopup="menu" aria-expanded={isAccountMenuOpen} onClick={() => setIsAccountMenuOpen((open) => !open)}>{profilePicture ? <img src={profilePicture} alt="" /> : username.slice(0, 2).toUpperCase()}</button>{isAccountMenuOpen && <div className="account-menu-popover" role="menu"><button type="button" role="menuitem" onClick={signOut}>Sign out</button></div>}</div></div></header>
        {activePage === 'settings' ? <Settings username={username} isDemo={userId === 'demo'} profilePicture={profilePicture} onProfilePictureChange={setProfilePicture} /> : activePage === 'admin' ? <Admin /> : <div className="workspace">
          <div className="intro"><div><p className="eyebrow">YOUR PRIVATE SPACE</p><h1>Good day, {displayName} <span>✦</span></h1><p className="subhead">Keep your digital life in one quiet place.</p></div><button className="primary" onClick={openNewItemModal}><span>＋</span> Add item</button></div>
          <div className="section-head"><div><h2>All items <span>{items.length}</span></h2><p>Everything you have saved in your vault</p></div><div className="view-tools"><label className="search"><span>⌕</span><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search vault" /></label></div></div>
          {storageError && <p className="settings-message error" role="alert">{storageError}</p>}
          {!itemsLoaded && !storageError && <p role="status">Loading your shared vault...</p>}
          <div className="vault-layout">
            <div className="item-list">{visibleItems.map((item) => <button className={`vault-item ${selected?.id === item.id ? 'selected' : ''}`} key={item.id} onClick={() => { setSelectedId(item.id); setShowPassword(false) }}><span className="site-icon" style={{ background: item.color }}>{item.name.charAt(0)}</span><span className="item-copy"><strong>{item.name}</strong><small>{item.username}</small></span></button>)}{visibleItems.length === 0 && <div className="empty">No items match your search.</div>}</div>
            {selected && <article className="detail-panel"><div className="detail-head"><div className="detail-title"><span className="site-icon large" style={{ background: selected.color }}>{selected.name.charAt(0)}</span><div><h2>{selected.name}</h2><a href={`https://${selected.url}`} target="_blank">{selected.url} ↗</a></div></div><div><button className="icon-button" aria-label="Edit saved item" title="Edit saved item" onClick={() => editItem(selected)}>•••</button></div></div><div className="detail-fields"><div className="field"><label>USERNAME <button onClick={() => copyValue(selected.username, 'username')}>{copied === 'username' ? 'Copied' : 'Copy'}</button></label><p>{selected.username}</p></div><div className="field"><label>PASSWORD <span><button onClick={checkSelectedPassword} disabled={isCheckingPassword}>{isCheckingPassword ? 'Checking...' : 'Check breach'}</button><button onClick={() => copyValue(selected.password, 'password')}>{copied === 'password' ? 'Copied' : 'Copy'}</button></span></label><p className="password"><span>{showPassword ? selected.password : '••••••••••••'}</span><button onClick={() => setShowPassword(!showPassword)}>{showPassword ? 'Hide' : 'Show'}</button></p>{breachMessage && <p className="settings-message" role="status">{breachMessage}</p>}</div><div className="field"><label>NOTES</label><p className="notes">{selected.notes?.trim() || 'No notes added'}</p></div></div><div className="detail-footer"><div className="item-dates"><small>Created {daysAgo(selected.createdAt)}</small><small>Last edited {selected.lastEditedAt === null ? 'not yet' : selected.lastEditedAt === undefined ? 'not recorded' : daysAgo(selected.lastEditedAt)}</small></div><button className="delete" onClick={deleteSelected}>Delete item</button></div></article>}
          </div>
        </div>}
      </section>
      {isAdding && <div className="modal-backdrop" onMouseDown={(event) => event.target === event.currentTarget && closeItemModal()}><form className="modal" onSubmit={addItem}><div className="modal-head"><div><p className="eyebrow">{editingId === null ? 'NEW ENTRY' : 'EDIT ENTRY'}</p><h2>{editingId === null ? 'Add to your vault' : 'Edit saved item'}</h2></div><button type="button" className="close" onClick={closeItemModal}>×</button></div>{(['name', 'username', 'password', 'url'] as const).map((field) => <label className="form-field" key={field}>{field === 'name' ? 'Name' : field === 'username' ? 'Username' : field === 'password' ? 'Password' : 'Website'}<input required={field !== 'url'} type={field === 'password' ? 'password' : 'text'} value={draft[field]} onChange={(event) => setDraft({ ...draft, [field]: event.target.value })} placeholder={field === 'name' ? 'e.g. Linear' : field === 'username' ? 'you@example.com' : field === 'password' ? 'Enter a strong password' : 'linear.app'} /></label>)}<label className="form-field">Notes<textarea value={draft.notes} onChange={(event) => setDraft({ ...draft, notes: event.target.value })} placeholder="Add any useful details" rows={3} /></label><label className="form-field">Category<select value={draft.category} onChange={(event) => setDraft({ ...draft, category: event.target.value })}><option>Personal</option><option>Work</option><option>Development</option><option>Finance</option></select></label>{breachMessage && <p className="settings-message" role="status">{breachMessage}</p>}<button className="primary full" type="submit" disabled={isCheckingPassword}>{isCheckingPassword ? 'Checking password...' : editingId === null ? 'Save item' : 'Update item'}</button></form></div>}
    </main>
  )
}

export default App
