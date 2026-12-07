/**
 * @jest-environment node
 */
/**
 * Call-key verdict vectors, v3: one rule for the PWA and both native SDKs. The vector file and the key file are written by
 * scripts/gen-call-key-vectors.js. This test checks both against SHA256SUMS, checks every fingerprint against the real OpenPGP
 * functions, and runs the PWA decision (decideTrustedRoute) on each case.
 *
 * Verdicts are not asserted per case. The cases where the PWA verdict still differs from the v3 verdict are pinned as a baseline,
 * and the baseline shrinks as the PWA rule is brought to v3.
 */
import { createHash } from 'crypto'
import { readFileSync } from 'fs'
import { join } from 'path'
import { readKey } from 'openpgp'
import { decideTrustedRoute, refreshRecipient, type RecipientChat, type RecipientLookup } from '../../utils/recipientPublicKey'
import { openPgpEncryptionKeyFingerprintOfArmor, openPgpFingerprintOfArmor, storedKeyFingerprint } from '../../utils/pgpFingerprint'

type ChainRead = {
	kind: 'ok'
	publicArmored: string
	routersArmoreds: string
	userPgpKeyID: string
	source: { chainId: number; contract: string; queriedAddress: string } | null
}
type FailRead = { kind: 'fail'; code: 'recipient_no_record' | 'network_error' | 'internal_error'; reason?: string }
type Case = {
	id: string
	v2?: string
	description: string
	contactAddress: string
	storedVerifiedFingerprint: string | null
	read: ChainRead | FailRead
	expect: {
		fingerprint: string | null
		encryptionFingerprint: string | null
		verdict: string
		firstPin: boolean
		replacesPin: string | null
		sendDecision: 'send' | 'hold'
	}
}
type Vectors = { schema: string; whitelist: Array<{ chainId: number; contract: string }>; cases: Case[] }

const DIR = __dirname
const V2_SHA256 = 'eddb139cec377d00a9753b691659b3e56475eece791fd71fcce9c19405ead79e'
const CASE_COUNT = 54
const VERDICTS = ['pass_same', 'pass_first_contact', 'pass_changed', 'deny_mismatch', 'unconfirmed']

const bytesOf = (name: string): Buffer => readFileSync(join(DIR, name))
const sha256 = (b: Buffer): string => createHash('sha256').update(b).digest('hex')
const sums = readFileSync(join(DIR, 'SHA256SUMS'), 'utf8')
const sumOf = (name: string): string | undefined => sums.split('\n').find((l) => l.endsWith(`  ${name}`))?.slice(0, 64)

const v3Bytes = bytesOf('firstContactChainTrust.v3.json')
const v3 = JSON.parse(v3Bytes.toString('utf8')) as Vectors

// Cases whose PWA verdict (decideTrustedRoute) differs from v3 today, as "id pwa v3". Pinned at the current baseline; a later change shrinks this list to [].
// FC-51: the PWA holds a key that replaces the pin (fingerprint_changed); v3 passes it as pass_changed (to be fixed by a later change: replacement rule).
// FC-60, FC-62, FC-63, FC-66, FC-67, FC-68: two or more usable encryption subkeys, or a revoked, expired or sign-only newer subkey. The PWA takes the
// key openpgp selects and the record names it (pass_first_contact); v3 denies every such ambiguity (to be fixed by a later change: exactly one clean encryption subkey).
const BASELINE_ROWS: string[] = [
	'FC-51 deny_mismatch pass_changed',
	'FC-60 pass_first_contact deny_mismatch',
	'FC-62 pass_first_contact deny_mismatch',
	'FC-63 pass_first_contact deny_mismatch',
	'FC-66 pass_first_contact deny_mismatch',
	'FC-67 pass_first_contact deny_mismatch',
	'FC-68 pass_first_contact deny_mismatch',
]

function lookupOf(read: ChainRead | FailRead): RecipientLookup {
	if (read.kind === 'ok') {
		return { status: 'ok', publicArmored: read.publicArmored, routersArmoreds: read.routersArmoreds, userPgpKeyID: read.userPgpKeyID, source: read.source ?? undefined }
	}
	if (read.code === 'recipient_no_record') return { status: 'no_record' }
	if (read.code === 'internal_error') return { status: 'internal_error', reason: read.reason ?? 'internal' }
	return { status: 'network_error', reason: read.reason ?? 'network' }
}

async function pwaVerdict(c: Case): Promise<string> {
	const chat: RecipientChat = {
		address: c.contactAddress,
		chatData: { verifiedFingerprint: c.storedVerifiedFingerprint ? storedKeyFingerprint(c.storedVerifiedFingerprint) : undefined },
	}
	const fresh = await refreshRecipient(chat, async () => lookupOf(c.read))
	const d = decideTrustedRoute(chat, fresh)
	if (d.ok) {
		if (d.firstPin) return 'pass_first_contact'
		// a trusted key that replaces the pinned one is pass_changed (the v3 rule); the PWA reaches this branch only after a later change lands
		const replaces = fresh.ok && !!c.storedVerifiedFingerprint && fresh.fingerprint !== c.storedVerifiedFingerprint.toLowerCase()
		return replaces ? 'pass_changed' : 'pass_same'
	}
	if (d.code === 'route_unconfirmed' || d.code === 'recipient_key_unavailable') return 'unconfirmed'
	if (d.code === 'fingerprint_changed' || d.code === 'first_fetch_pending' || d.code === 'recipient_no_record' || d.code === 'recipient_key_invalid') {
		return 'deny_mismatch'
	}
	return `unexpected:${d.code}`
}

describe('call-key vectors v3: files', () => {
	it('the v2 vector file is unchanged', () => {
		expect(sha256(bytesOf('firstContactChainTrust.v2.json'))).toBe(V2_SHA256)
		expect(sumOf('firstContactChainTrust.v2.json')).toBe(V2_SHA256)
	})

	it('the v3 vector file and the key file match SHA256SUMS', () => {
		expect(sha256(v3Bytes)).toBe(sumOf('firstContactChainTrust.v3.json'))
		expect(sha256(bytesOf('callKeyVectorKeys.v3.json'))).toBe(sumOf('callKeyVectorKeys.v3.json'))
	})

	it('the key file holds public keys only', () => {
		expect(bytesOf('callKeyVectorKeys.v3.json').toString('utf8')).not.toContain('PRIVATE KEY BLOCK')
	})

	it(`has ${CASE_COUNT} cases with unique ids, the five verdicts only, and no sdkStricter field`, () => {
		expect(v3.cases).toHaveLength(CASE_COUNT)
		expect(new Set(v3.cases.map((c) => c.id)).size).toBe(CASE_COUNT)
		expect(v3Bytes.toString('utf8')).not.toContain('"sdkStricter"')
		for (const c of v3.cases) expect(VERDICTS).toContain(c.expect.verdict)
	})
})

describe('each case through the real OpenPGP functions', () => {
	for (const c of v3.cases) {
		it(`${c.id}: fingerprints equal the vector`, async () => {
			if (c.read.kind !== 'ok') {
				expect(c.expect.fingerprint).toBeNull()
				return
			}
			const armor = c.read.publicArmored
			if (c.expect.fingerprint === null) {
				await expect(openPgpFingerprintOfArmor(armor)).rejects.toThrow()
				return
			}
			expect(await openPgpFingerprintOfArmor(armor)).toBe(c.expect.fingerprint)
			// an encryption key that cannot be selected reads as '' (refreshRecipient maps the failure to the empty value)
			expect(await openPgpEncryptionKeyFingerprintOfArmor(armor).catch(() => '')).toBe(c.expect.encryptionFingerprint)
		})
	}
})

describe('the PWA decision against the v3 verdict', () => {
	it('the cases that still differ are exactly the recorded baseline', async () => {
		const rows: string[] = []
		for (const c of v3.cases) {
			const pwa = await pwaVerdict(c)
			if (pwa !== c.expect.verdict) rows.push(`${c.id} ${pwa} ${c.expect.verdict}`)
		}
		expect(rows).toEqual(BASELINE_ROWS)
	})

	it('FC-01, the normal account key, has one encryption subkey and is first contact on the PWA rule', async () => {
		const c = v3.cases.find((x) => x.id === 'FC-01')
		expect(c?.read.kind).toBe('ok')
		const armor = c && c.read.kind === 'ok' ? c.read.publicArmored : ''
		expect((await readKey({ armoredKey: armor })).subkeys).toHaveLength(1)
		expect(c && (await pwaVerdict(c))).toBe('pass_first_contact')
	})

	it('FC-74, the RSA-2048 primary with an RSA-2048 encryption subkey, is first contact on the PWA rule (algorithm support: see rule)', async () => {
		const c = v3.cases.find((x) => x.id === 'FC-74')
		expect(c && (await pwaVerdict(c))).toBe('pass_first_contact')
	})
})
