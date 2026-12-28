import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js'
import { TBinaryIn } from './interface'
import { base64Decode, base64Encode } from '../conversions/base-xx'
import { _fromIn } from '../conversions/param'

const algorithms = { 44: ml_dsa44, 65: ml_dsa65, 87: ml_dsa87 } as const
export type TMlDsaLevel = keyof typeof algorithms

export const mlDsa44Sign = (secretKey: TBinaryIn, bytes: TBinaryIn) => algorithms[44].sign(_fromIn(bytes), _fromIn(secretKey))
export const mlDsa65Sign = (secretKey: TBinaryIn, bytes: TBinaryIn) => algorithms[65].sign(_fromIn(bytes), _fromIn(secretKey))
export const mlDsa87Sign = (secretKey: TBinaryIn, bytes: TBinaryIn) => algorithms[87].sign(_fromIn(bytes), _fromIn(secretKey))

export const mlDsaVerify = (level: TMlDsaLevel, publicKey: TBinaryIn, bytes: TBinaryIn, signature: TBinaryIn): boolean => {
  try {
    const algorithm = algorithms[level]
    if (!algorithm) return false
    if (typeof signature === 'string' && signature.startsWith('base64:')) {
      const encoded = signature.slice(7)
      if (encoded.length !== Math.ceil(algorithm.lengths.signature! / 3) * 4) return false
      signature = base64Decode(encoded)
      // The decoder skips invalid characters, so require canonical Base64.
      if (base64Encode(signature) !== encoded) return false
    }
    return algorithm.verify(_fromIn(signature), _fromIn(bytes), _fromIn(publicKey))
  } catch { return false }
}

export const mlDsa44Verify = (bytes: TBinaryIn, signature: TBinaryIn, publicKey: TBinaryIn): boolean => mlDsaVerify(44, publicKey, bytes, signature)
export const mlDsa65Verify = (bytes: TBinaryIn, signature: TBinaryIn, publicKey: TBinaryIn): boolean => mlDsaVerify(65, publicKey, bytes, signature)
export const mlDsa87Verify = (bytes: TBinaryIn, signature: TBinaryIn, publicKey: TBinaryIn): boolean => mlDsaVerify(87, publicKey, bytes, signature)
