import { describe, expect, it } from 'vitest'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { base58Encode, crypto, mlDsa44Sign, mlDsa44Verify, mlDsa65Sign, mlDsa65Verify, mlDsa87Sign, mlDsa87Verify } from '../src'

const bytesCrypto = crypto({ output: 'Bytes' })

const cases = [
  [44, ml_dsa44, mlDsa44Sign, bytesCrypto.mlDsa44Sign, mlDsa44Verify],
  [65, ml_dsa65, mlDsa65Sign, bytesCrypto.mlDsa65Sign, mlDsa65Verify],
  [87, ml_dsa87, mlDsa87Sign, bytesCrypto.mlDsa87Sign, mlDsa87Verify],
] as const

describe('ML-DSA signing and verification', () => {
  for (const [level, algorithm, sign, signBytes, verify] of cases) {
    it(`ML-DSA-${level} defaults to a transaction-ready Base64 proof and supports explicit Base58`, () => {
      const { publicKey, secretKey } = algorithm.keygen(new Uint8Array(32))
      const message = Uint8Array.of(1, 2, 3)
      const method = `mlDsa${level}Sign` as const
      for (const signer of [sign, crypto()[method], crypto({})[method]]) {
        const proof = signer(secretKey, message)
        expect(proof).toMatch(/^base64:/)
        const raw = Buffer.from(proof.slice(7), 'base64')
        expect(algorithm.verify(raw, message, publicKey)).toBe(true)
        expect(verify(message, proof, publicKey)).toBe(true)
        expect(verify(message, proof + '!', publicKey)).toBe(false)
      }
      const base58 = crypto({ output: 'Base58' })[method](secretKey, message)
      expect(base58).toMatch(/^[1-9A-HJ-NP-Za-km-z]+$/)
      expect(verify(message, base58, publicKey)).toBe(true)
    })

    it(`ML-DSA-${level} verifies signatures and rejects altered inputs`, () => {
      const seed = Uint8Array.from({ length: algorithm.lengths.seed! }, (_, i) => i)
      const { publicKey, secretKey } = algorithm.keygen(seed)
      const message = Uint8Array.from([1, 2, 3])
      const signature = signBytes(secretKey, message)

      expect(signature).toBeInstanceOf(Uint8Array)
      expect(algorithm.verify(signature, message, publicKey)).toBe(true)
      expect(verify(message, sign(base58Encode(secretKey), [1, 2, 3]), publicKey)).toBe(true)
      expect(verify(message, algorithm.sign(message, secretKey), publicKey)).toBe(true)
      expect(verify(message, signature, publicKey)).toBe(true)
      expect(verify(Uint8Array.from(message).reverse(), signature, publicKey)).toBe(false)
      expect(verify(message, signature.slice(0, -1), publicKey)).toBe(false)
      expect(verify(message, signature, publicKey.slice(0, -1))).toBe(false)
    })
  }
})
