import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js'
import { crypto, mlDsa44Verify } from '@waves/ts-lib-crypto'

const { mlDsa44Sign } = crypto({ output: 'Bytes' })
// ML-DSA key generation is deterministic when given a 32-byte seed.
const seed = Uint8Array.from({ length: ml_dsa44.lengths.seed! }, (_, i) => i)
const { publicKey, secretKey } = ml_dsa44.keygen(seed)

const message = new TextEncoder().encode('Waves ML-DSA example')
const signature = mlDsa44Sign(secretKey, message)

ml_dsa44.verify(signature, message, publicKey) // true
mlDsa44Verify(message, signature, publicKey) // true
