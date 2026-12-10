import { describe, expect, it } from 'vitest'
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { mlDsa44Verify, mlDsa65Verify, mlDsa87Verify } from '../src/crypto/ml-dsa'

const cases = [
  [44, ml_dsa44, mlDsa44Verify],
  [65, ml_dsa65, mlDsa65Verify],
  [87, ml_dsa87, mlDsa87Verify],
] as const

describe('ML-DSA verification', () => {
  for (const [level, algorithm, verify] of cases) {
    it(`ML-DSA-${level} verifies the RIDE test message and rejects altered inputs`, () => {
      const seed = Uint8Array.from({ length: algorithm.lengths.seed! }, (_, i) => i)
      const { publicKey, secretKey } = algorithm.keygen(seed)
      const message = Uint8Array.from([1, 2, 3])
      const signature = algorithm.sign(message, secretKey)

      expect(verify(message, signature, publicKey)).toBe(true)
      expect(verify(Uint8Array.from(message).reverse(), signature, publicKey)).toBe(false)
      expect(verify(message, signature.slice(0, -1), publicKey)).toBe(false)
      expect(verify(message, signature, publicKey.slice(0, -1))).toBe(false)
    })
  }
})
