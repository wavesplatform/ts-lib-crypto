import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'
import { mlDsa44Verify } from '@waves/ts-lib-crypto'

// ML-DSA key generation is deterministic when given a 32-byte seed.
const seed = Uint8Array.from({ length: ml_dsa44.lengths.seed! }, (_, i) => i)
const { publicKey, secretKey } = ml_dsa44.keygen(seed)

const message = new TextEncoder().encode('Waves ML-DSA example')
const signature = ml_dsa44.sign(message, secretKey)

ml_dsa44.verify(signature, message, publicKey) // true
mlDsa44Verify(message, signature, publicKey) // true

// For ML-DSA-65 and ML-DSA-87, use ml_dsa65/ml_dsa87 for keygen/sign,
// and mlDsa65Verify/mlDsa87Verify for verification.
