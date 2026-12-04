import { api } from './api'
import type { AuthResult, PasskeyInfo } from './types'

// WebAuthn 的二进制字段使用 base64url 传输，浏览器 API 需要 ArrayBuffer。
function base64urlToBytes(value: string): Uint8Array {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function bytesToBase64url(value: ArrayBuffer | ArrayBufferView | null): string {
  if (!value) return ''
  const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type JsonRecord = Record<string, unknown>

// 服务端下发的 WebAuthn JSON：字段与浏览器 DOM 类型同名，但二进制字段是 base64url 字符串。
interface WebAuthnCredentialDescriptorJSON {
  id: string
  type?: string
  transports?: string[]
  [key: string]: unknown
}

interface WebAuthnUserEntityJSON {
  id: string
  name: string
  displayName: string
  [key: string]: unknown
}

interface WebAuthnCreationOptionsJSON {
  challenge: string
  rp: PublicKeyCredentialRpEntity
  user: WebAuthnUserEntityJSON
  pubKeyCredParams: PublicKeyCredentialParameters[]
  timeout?: number
  attestation?: AttestationConveyancePreference
  authenticatorSelection?: AuthenticatorSelectionCriteria
  excludeCredentials?: WebAuthnCredentialDescriptorJSON[]
  extensions?: AuthenticationExtensionsClientInputs
  [key: string]: unknown
}

interface WebAuthnRequestOptionsJSON {
  challenge: string
  timeout?: number
  rpId?: string
  allowCredentials?: WebAuthnCredentialDescriptorJSON[]
  userVerification?: UserVerificationRequirement
  extensions?: AuthenticationExtensionsClientInputs
  [key: string]: unknown
}

function isRecord(value: unknown): value is JsonRecord {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function readString(record: JsonRecord, key: string): string {
  const value = record[key]
  return typeof value === 'string' ? value : ''
}

// 后端可能直接返回 publicKey 内层对象，也可能包一层 { publicKey }。
function unwrapPublicKey(raw: unknown): JsonRecord {
  if (!isRecord(raw)) throw new Error('invalid passkey options')
  return isRecord(raw.publicKey) ? raw.publicKey : raw
}

function parseCreationOptions(raw: unknown): PublicKeyCredentialCreationOptions {
  const options = unwrapPublicKey(raw) as unknown as WebAuthnCreationOptionsJSON
  const user = isRecord(options.user) ? options.user : {}
  const exclude = Array.isArray(options.excludeCredentials) ? options.excludeCredentials : []
  return {
    ...options,
    challenge: base64urlToBytes(readString(options, 'challenge')),
    user: {
      ...user,
      id: base64urlToBytes(readString(user, 'id'))
    },
    excludeCredentials: exclude.filter(isRecord).map((item) => ({
      ...item,
      id: base64urlToBytes(readString(item, 'id'))
    }))
  } as unknown as PublicKeyCredentialCreationOptions
}

function parseRequestOptions(raw: unknown): PublicKeyCredentialRequestOptions {
  const options = unwrapPublicKey(raw) as unknown as WebAuthnRequestOptionsJSON
  const allow = Array.isArray(options.allowCredentials) ? options.allowCredentials : []
  return {
    ...options,
    challenge: base64urlToBytes(readString(options, 'challenge')),
    allowCredentials: allow.filter(isRecord).map((item) => ({
      ...item,
      id: base64urlToBytes(readString(item, 'id'))
    }))
  } as unknown as PublicKeyCredentialRequestOptions
}

// 浏览器返回的是 ArrayBuffer，需要显式序列化后交给后端校验。
// 直接 JSON.stringify(credential) 会得到空对象。
export function serializeCredential(credential: PublicKeyCredential): Record<string, unknown> {
  const response = credential.response
  const result: Record<string, unknown> = {
    id: credential.id,
    rawId: bytesToBase64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults?.() ?? {}
  }
  if ('attestationObject' in response) {
    const attestation = response as AuthenticatorAttestationResponse
    result.response = {
      clientDataJSON: bytesToBase64url(attestation.clientDataJSON),
      attestationObject: bytesToBase64url(attestation.attestationObject),
      transports: attestation.getTransports?.() ?? []
    }
  } else {
    const assertion = response as AuthenticatorAssertionResponse
    result.response = {
      clientDataJSON: bytesToBase64url(assertion.clientDataJSON),
      authenticatorData: bytesToBase64url(assertion.authenticatorData),
      signature: bytesToBase64url(assertion.signature),
      userHandle: assertion.userHandle ? bytesToBase64url(assertion.userHandle) : null
    }
  }
  return result
}

export function passkeySupported(): boolean {
  return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials
}

export function passkeySecureContext(): boolean {
  if (typeof window === 'undefined') return false
  if (window.isSecureContext) return true
  return location.hostname === 'localhost' || location.hostname === '127.0.0.1' || location.hostname === '[::1]'
}

export function isPasskeyCancelled(error: unknown): boolean {
  return (
    typeof DOMException !== 'undefined' &&
    error instanceof DOMException &&
    (error.name === 'NotAllowedError' || error.name === 'AbortError')
  )
}

interface CeremonyResponse {
  session_id: string
  options: unknown
}

export async function loginWithPasskey(): Promise<AuthResult> {
  if (!passkeySupported()) throw new Error('passkey unsupported')
  const begin = await api.post<CeremonyResponse>('/auth/passkey/login/begin')
  const credential = (await navigator.credentials.get({
    publicKey: parseRequestOptions(begin.options)
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('passkey cancelled')
  return api.post<AuthResult>('/auth/passkey/login/finish', {
    session_id: begin.session_id,
    credential: serializeCredential(credential)
  })
}

export async function registerPasskey(name: string, reauth?: { password?: string; totp?: string }): Promise<PasskeyInfo> {
  if (!passkeySupported()) throw new Error('passkey unsupported')
  const begin = await api.post<CeremonyResponse>('/auth/passkeys/register/begin', {
    password: reauth?.password || '',
    totp: reauth?.totp || ''
  })
  const credential = (await navigator.credentials.create({
    publicKey: parseCreationOptions(begin.options)
  })) as PublicKeyCredential | null
  if (!credential) throw new Error('passkey cancelled')
  return api.post<PasskeyInfo>('/auth/passkeys/register/finish', {
    session_id: begin.session_id,
    name,
    credential: serializeCredential(credential)
  })
}
