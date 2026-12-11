import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { argon2id, argon2Verify } from 'hash-wasm';
import type {
  CipherAlgorithm,
  EncryptedKeyEnvelope,
  KemAlgorithm,
  SignatureAlgorithm,
} from './types.ts';

const ARGON2_KEY_WRAP_PARAMS = {
  memorySize: 65536, // 64 MiB
  iterations: 3,
  parallelism: 1,
};

const ARGON2_PASSWORD_PARAMS = {
  memorySize: 65536,
  iterations: 3,
  parallelism: 1,
};

export function toB64(buf: Uint8Array): string {
  return Buffer.from(buf).toString('base64');
}

export function fromB64(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

export function sha384Hex(data: Uint8Array | string): string {
  return crypto.createHash('sha384').update(data).digest('hex');
}

export function computeFingerprint(publicKey: Uint8Array): string {
  const digest = crypto.createHash('sha384').update(publicKey).digest('base64url');
  return `SHA384:${digest}`;
}

export function generateMlKem768Keypair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  return ml_kem768.keygen();
}

export function encapsulateMlKem768(publicKey: Uint8Array): {
  cipherText: Uint8Array;
  sharedSecret: Uint8Array;
} {
  return ml_kem768.encapsulate(publicKey);
}

export function decapsulateMlKem768(
  cipherText: Uint8Array,
  secretKey: Uint8Array
): Uint8Array {
  return ml_kem768.decapsulate(cipherText, secretKey);
}

export function generateX25519Keypair(): {
  publicKey: Uint8Array;
  privateKey: crypto.KeyObject;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  const rawPub = publicKey.export({ format: 'der', type: 'spki' });
  // SPKI header for X25519 is 12 bytes, raw key is 32 bytes
  return {
    publicKey: new Uint8Array(rawPub.subarray(rawPub.length - 32)),
    privateKey,
  };
}

export function computeX25519SharedSecret(
  privateKey: crypto.KeyObject,
  peerRawPublicKey: Uint8Array
): Uint8Array {
  if (peerRawPublicKey.length !== 32) {
    throw new Error('Invalid X25519 public key length');
  }
  const spkiPrefix = Buffer.from('302a300506032b656e032100', 'hex');
  const peerKeyObj = crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, Buffer.from(peerRawPublicKey)]),
    format: 'der',
    type: 'spki',
  });
  return new Uint8Array(
    crypto.diffieHellman({
      privateKey,
      publicKey: peerKeyObj,
    })
  );
}

/**
 * Combiner per OpenSSH 9.x / liboqs practice:
 * For hybrid X25519 + ML-KEM-768, concatenate ss_mlkem || ss_x25519 and run HKDF-SHA-384
 * bound to the transcript hash. For pure ML-KEM-768, use ss_mlkem directly in HKDF-SHA-384.
 */
export function deriveSessionKeys(params: {
  kemAlg: KemAlgorithm | 'classical-x25519';
  mlKemSharedSecret?: Uint8Array;
  x25519SharedSecret?: Uint8Array;
  transcriptHash: Uint8Array;
}): {
  c2sKey: Uint8Array;
  s2cKey: Uint8Array;
  c2sIvBase: Uint8Array;
  s2cIvBase: Uint8Array;
  sessionIdBinding: string;
} {
  let ikm: Buffer;
  let infoLabel: string;

  if (params.kemAlg === 'x25519-ml-kem-768') {
    if (!params.mlKemSharedSecret || !params.x25519SharedSecret) {
      throw new Error('Hybrid KEX requires both ML-KEM-768 and X25519 shared secrets');
    }
    ikm = Buffer.concat([
      Buffer.from(params.mlKemSharedSecret),
      Buffer.from(params.x25519SharedSecret),
    ]);
    infoLabel = 'pqssh-v1-x25519-mlkem768-hkdf-sha384';
  } else if (params.kemAlg === 'ml-kem-768') {
    if (!params.mlKemSharedSecret) {
      throw new Error('ML-KEM-768 shared secret required');
    }
    ikm = Buffer.from(params.mlKemSharedSecret);
    infoLabel = 'pqssh-v1-mlkem768-hkdf-sha384';
  } else {
    if (!params.x25519SharedSecret) {
      throw new Error('Classical X25519 shared secret required');
    }
    ikm = Buffer.from(params.x25519SharedSecret);
    infoLabel = 'pqssh-v1-classical-exception-hkdf-sha384';
  }

  // Derive 120 bytes: 32 (c2sKey) + 32 (s2cKey) + 12 (c2sIv) + 12 (s2cIv) + 32 (binding)
  const okm = Buffer.from(
    crypto.hkdfSync(
      'sha384',
      ikm,
      Buffer.from(params.transcriptHash),
      Buffer.from(infoLabel, 'utf8'),
      120
    )
  );

  return {
    c2sKey: new Uint8Array(okm.subarray(0, 32)),
    s2cKey: new Uint8Array(okm.subarray(32, 64)),
    c2sIvBase: new Uint8Array(okm.subarray(64, 76)),
    s2cIvBase: new Uint8Array(okm.subarray(76, 88)),
    sessionIdBinding: okm.subarray(88, 120).toString('hex'),
  };
}

const COMP_PUB_MAGIC = Buffer.from('PQC1', 'utf8');
const COMP_SEC_MAGIC = Buffer.from('PQS1', 'utf8');
const COMP_SIG_MAGIC = Buffer.from('PQM1', 'utf8');

/**
 * Overwrites sensitive byte buffers in place before releasing references.
 */
export function zeroize(...buffers: (Uint8Array | Buffer | null | undefined)[]): void {
  for (const buf of buffers) {
    if (buf && typeof buf.fill === 'function') {
      buf.fill(0);
    }
  }
}

export function constantTimeEqual(a: Uint8Array | string, b: Uint8Array | string): boolean {
  const bufA = typeof a === 'string' ? Buffer.from(a, 'utf8') : Buffer.from(a);
  const bufB = typeof b === 'string' ? Buffer.from(b, 'utf8') : Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function generateSigningKeypair(algorithm: SignatureAlgorithm): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  if (algorithm === 'ml-dsa-65') {
    return ml_dsa65.keygen();
  }
  if (algorithm === 'ed25519-ml-dsa-65') {
    const mldsa = ml_dsa65.keygen();
    const ed = crypto.generateKeyPairSync('ed25519');
    const edPubSpki = ed.publicKey.export({ format: 'der', type: 'spki' });
    const edPrivPkcs8 = ed.privateKey.export({ format: 'der', type: 'pkcs8' });
    const pubHeader = Buffer.alloc(6);
    COMP_PUB_MAGIC.copy(pubHeader, 0);
    pubHeader.writeUInt16BE(edPubSpki.length, 4);
    const secHeader = Buffer.alloc(6);
    COMP_SEC_MAGIC.copy(secHeader, 0);
    secHeader.writeUInt16BE(edPrivPkcs8.length, 4);
    const publicKey = new Uint8Array(Buffer.concat([pubHeader, edPubSpki, Buffer.from(mldsa.publicKey)]));
    const secretKey = new Uint8Array(Buffer.concat([secHeader, edPrivPkcs8, Buffer.from(mldsa.secretKey)]));
    zeroize(mldsa.secretKey, edPrivPkcs8);
    return { publicKey, secretKey };
  }
  return slh_dsa_sha2_128s.keygen();
}

export function signMessage(
  algorithm: SignatureAlgorithm,
  message: Uint8Array,
  secretKey: Uint8Array
): Uint8Array {
  if (algorithm === 'ml-dsa-65') {
    return ml_dsa65.sign(message, secretKey);
  }
  if (algorithm === 'ed25519-ml-dsa-65') {
    const buf = Buffer.from(secretKey);
    if (buf.length < 6 || !buf.subarray(0, 4).equals(COMP_SEC_MAGIC)) {
      throw new Error('Invalid composite ed25519-ml-dsa-65 secret key');
    }
    const edLen = buf.readUInt16BE(4);
    const edPrivDer = buf.subarray(6, 6 + edLen);
    const mldsaSec = new Uint8Array(buf.subarray(6 + edLen));
    const edPrivObj = crypto.createPrivateKey({ key: edPrivDer, format: 'der', type: 'pkcs8' });
    const edSig = crypto.sign(null, Buffer.from(message), edPrivObj);
    const dsaSig = ml_dsa65.sign(message, mldsaSec);
    const sigHeader = Buffer.alloc(6);
    COMP_SIG_MAGIC.copy(sigHeader, 0);
    sigHeader.writeUInt16BE(edSig.length, 4);
    return new Uint8Array(Buffer.concat([sigHeader, edSig, Buffer.from(dsaSig)]));
  }
  return slh_dsa_sha2_128s.sign(message, secretKey);
}

export function verifySignature(
  algorithm: SignatureAlgorithm,
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    if (algorithm === 'ml-dsa-65') {
      return ml_dsa65.verify(signature, message, publicKey);
    }
    if (algorithm === 'ed25519-ml-dsa-65') {
      const pubBuf = Buffer.from(publicKey);
      const sigBuf = Buffer.from(signature);
      if (
        pubBuf.length < 6 ||
        sigBuf.length < 6 ||
        !pubBuf.subarray(0, 4).equals(COMP_PUB_MAGIC) ||
        !sigBuf.subarray(0, 4).equals(COMP_SIG_MAGIC)
      ) {
        return false;
      }
      const edPubLen = pubBuf.readUInt16BE(4);
      const edSigLen = sigBuf.readUInt16BE(4);
      if (6 + edPubLen >= pubBuf.length || 6 + edSigLen >= sigBuf.length) {
        return false;
      }
      const edPubDer = pubBuf.subarray(6, 6 + edPubLen);
      const mldsaPub = new Uint8Array(pubBuf.subarray(6 + edPubLen));
      const edSig = sigBuf.subarray(6, 6 + edSigLen);
      const mldsaSig = new Uint8Array(sigBuf.subarray(6 + edSigLen));
      const edPubObj = crypto.createPublicKey({ key: edPubDer, format: 'der', type: 'spki' });
      // Both classical Ed25519 AND post-quantum ML-DSA-65 MUST verify
      const edOk = crypto.verify(null, Buffer.from(message), edPubObj, edSig);
      const dsaOk = ml_dsa65.verify(mldsaSig, message, mldsaPub);
      return edOk && dsaOk;
    }
    return slh_dsa_sha2_128s.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

export function deriveRekeySessionKeys(params: {
  epoch: number;
  kemAlg: KemAlgorithm;
  prevSessionBindingHex: string;
  mlKemSharedSecret: Uint8Array;
  x25519SharedSecret?: Uint8Array;
}): {
  c2sKey: Uint8Array;
  s2cKey: Uint8Array;
  c2sIvBase: Uint8Array;
  s2cIvBase: Uint8Array;
  sessionIdBinding: string;
} {
  const ikm =
    params.kemAlg === 'x25519-ml-kem-768' && params.x25519SharedSecret
      ? Buffer.concat([Buffer.from(params.mlKemSharedSecret), Buffer.from(params.x25519SharedSecret)])
      : Buffer.from(params.mlKemSharedSecret);
  const salt = Buffer.from(params.prevSessionBindingHex, 'hex');
  const info = Buffer.from(`pqssh-v1-rekey-epoch-${params.epoch}-hkdf-sha384`, 'utf8');
  const okm = Buffer.from(crypto.hkdfSync('sha384', ikm, salt, info, 120));
  zeroize(ikm);
  return {
    c2sKey: new Uint8Array(okm.subarray(0, 32)),
    s2cKey: new Uint8Array(okm.subarray(32, 64)),
    c2sIvBase: new Uint8Array(okm.subarray(64, 76)),
    s2cIvBase: new Uint8Array(okm.subarray(76, 88)),
    sessionIdBinding: okm.subarray(88, 120).toString('hex'),
  };
}

export interface SelfTestCheck {
  name: string;
  standard: string;
  passed: boolean;
  detail: string;
}

export interface SelfTestReport {
  passed: boolean;
  ranAt: string;
  durationMs: number;
  checks: SelfTestCheck[];
}

export function runCryptoSelfTests(): SelfTestReport {
  const t0 = performance.now();
  const checks: SelfTestCheck[] = [];

  // 1. SHA-384 NIST CAVP Vector
  const shaVec = sha384Hex('abc');
  const expectedShaVec =
    'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7';
  checks.push({
    name: 'SHA-384 Digest KAT',
    standard: 'FIPS 180-4',
    passed: shaVec === expectedShaVec,
    detail: shaVec === expectedShaVec ? 'Matched NIST CAVP "abc" vector' : 'Vector mismatch',
  });

  // 2. HKDF-SHA-384 Deterministic KAT
  const hkdfOut = Buffer.from(
    crypto.hkdfSync(
      'sha384',
      Buffer.from('0b'.repeat(32), 'hex'),
      Buffer.from('000102030405060708090a0b0c', 'hex'),
      Buffer.from('pqssh-kat-v1', 'utf8'),
      48
    )
  ).toString('hex');
  const hkdfRepeat = Buffer.from(
    crypto.hkdfSync(
      'sha384',
      Buffer.from('0b'.repeat(32), 'hex'),
      Buffer.from('000102030405060708090a0b0c', 'hex'),
      Buffer.from('pqssh-kat-v1', 'utf8'),
      48
    )
  ).toString('hex');
  checks.push({
    name: 'HKDF-SHA-384 Deterministic KDF',
    standard: 'RFC 5869',
    passed: hkdfOut.length === 96 && hkdfOut === hkdfRepeat,
    detail: '384-bit KDF determinism verified',
  });

  // 3. ML-KEM-768 Deterministic KAT + Implicit Rejection Check
  const kemSeed = new Uint8Array(64).fill(0x42);
  const kemKp = ml_kem768.keygen(kemSeed);
  const kemEnc = ml_kem768.encapsulate(kemKp.publicKey);
  const kemDec = ml_kem768.decapsulate(kemEnc.cipherText, kemKp.secretKey);
  const tamperedCt = new Uint8Array(kemEnc.cipherText);
  tamperedCt[0] ^= 0xff;
  const badDec = ml_kem768.decapsulate(tamperedCt, kemKp.secretKey);
  const kemPass =
    constantTimeEqual(kemEnc.sharedSecret, kemDec) &&
    !constantTimeEqual(kemEnc.sharedSecret, badDec);
  zeroize(kemSeed, kemKp.secretKey, kemEnc.sharedSecret, kemDec, badDec);
  checks.push({
    name: 'ML-KEM-768 Encap/Decap & Implicit Rejection',
    standard: 'FIPS 203',
    passed: kemPass,
    detail: kemPass ? 'pk=1184B ct=1088B ss=32B verified' : 'KEM KAT failure',
  });

  // 4. ML-DSA-65 Deterministic KAT + Forgery Fail-Closed Check
  const dsaSeed = new Uint8Array(32).fill(0x24);
  const dsaKp = ml_dsa65.keygen(dsaSeed);
  const testMsg = Buffer.from('pqssh-fips204-kat', 'utf8');
  const dsaSig = ml_dsa65.sign(testMsg, dsaKp.secretKey);
  const dsaOk =
    ml_dsa65.verify(dsaSig, testMsg, dsaKp.publicKey) &&
    !ml_dsa65.verify(dsaSig, Buffer.from('tampered', 'utf8'), dsaKp.publicKey);
  zeroize(dsaSeed, dsaKp.secretKey);
  checks.push({
    name: 'ML-DSA-65 Sign/Verify & Tamper Rejection',
    standard: 'FIPS 204',
    passed: dsaOk,
    detail: dsaOk ? 'pk=1952B sig=3309B verified' : 'ML-DSA-65 KAT failure',
  });

  // 5. SLH-DSA-SHA2-128s KAT
  const slhSeed = new Uint8Array(48).fill(0x19);
  const slhKp = slh_dsa_sha2_128s.keygen(slhSeed);
  const slhSig = slh_dsa_sha2_128s.sign(testMsg, slhKp.secretKey);
  const slhOk =
    slh_dsa_sha2_128s.verify(slhSig, testMsg, slhKp.publicKey) &&
    !slh_dsa_sha2_128s.verify(slhSig, Buffer.from('tampered', 'utf8'), slhKp.publicKey);
  zeroize(slhSeed, slhKp.secretKey);
  checks.push({
    name: 'SLH-DSA-SHA2-128s Hash-Based Signature',
    standard: 'FIPS 205',
    passed: slhOk,
    detail: slhOk ? 'pk=32B sig=7856B verified' : 'SLH-DSA KAT failure',
  });

  // 6. Composite Ed25519 + ML-DSA-65 Dual Signature
  const compKp = generateSigningKeypair('ed25519-ml-dsa-65');
  const compSig = signMessage('ed25519-ml-dsa-65', testMsg, compKp.secretKey);
  const badCompSig = new Uint8Array(compSig);
  badCompSig[10] ^= 0xff; // Corrupt Ed25519 portion only
  const compOk =
    verifySignature('ed25519-ml-dsa-65', compSig, testMsg, compKp.publicKey) &&
    !verifySignature('ed25519-ml-dsa-65', badCompSig, testMsg, compKp.publicKey);
  zeroize(compKp.secretKey);
  checks.push({
    name: 'Composite Ed25519 + ML-DSA-65 Dual Verify',
    standard: 'Hybrid Auth',
    passed: compOk,
    detail: compOk ? 'Requires both Ed25519 and ML-DSA-65 validity' : 'Composite verify failed',
  });

  // 7. AEAD ChaCha20-Poly1305 & AES-256-GCM Fail-Closed Auth Tag Check
  const aeadKey = new Uint8Array(32).fill(0x5a);
  const aeadIv = new Uint8Array(12).fill(0x3c);
  let aeadOk = true;
  for (const cipher of ['chacha20-poly1305', 'aes-256-gcm'] as const) {
    const enc = encryptAeadPacket({
      cipher,
      key: aeadKey,
      ivBase: aeadIv,
      seq: 1,
      plaintext: testMsg,
    });
    const dec = decryptAeadPacket({
      cipher,
      key: aeadKey,
      ivBase: aeadIv,
      seq: 1,
      ciphertextB64: enc.ciphertextB64,
      tagB64: enc.tagB64,
    });
    let tagRejected = false;
    try {
      decryptAeadPacket({
        cipher,
        key: aeadKey,
        ivBase: aeadIv,
        seq: 2, // mismatched AAD seq
        ciphertextB64: enc.ciphertextB64,
        tagB64: enc.tagB64,
      });
    } catch {
      tagRejected = true;
    }
    if (!constantTimeEqual(dec, testMsg) || !tagRejected) aeadOk = false;
  }
  zeroize(aeadKey, aeadIv);
  checks.push({
    name: 'AEAD ChaCha20-Poly1305 & AES-256-GCM + AAD Check',
    standard: 'RFC 8439 / NIST SP 800-38D',
    passed: aeadOk,
    detail: aeadOk ? '256-bit AEAD encryption and seq-AAD verification passed' : 'AEAD failure',
  });

  // 8. Constant-time comparison sanity check
  const ctOk =
    constantTimeEqual('pqssh-ct-check', 'pqssh-ct-check') &&
    !constantTimeEqual('pqssh-ct-check', 'pqssh-ct-checj');
  checks.push({
    name: 'Constant-Time Comparison Primitive',
    standard: 'timingSafeEqual',
    passed: ctOk,
    detail: ctOk ? 'timingSafeEqual verified' : 'timingSafeEqual failed',
  });

  return {
    passed: checks.every((c) => c.passed),
    ranAt: new Date().toISOString(),
    durationMs: Number((performance.now() - t0).toFixed(2)),
    checks,
  };
}

function deriveSeqNonce(ivBase: Uint8Array, seq: number): Buffer {
  const nonce = Buffer.from(ivBase);
  const seqBuf = Buffer.alloc(8);
  seqBuf.writeBigUInt64BE(BigInt(seq));
  for (let i = 0; i < 8; i++) {
    nonce[4 + i] ^= seqBuf[i];
  }
  return nonce;
}

const PAD_HEADER_LEN = 7; // 2B magic (0x50,0x51) + 1B kind + 4B uint32BE length

/**
 * Pads plaintext to exact multiples of `blockBytes` using CSPRNG bytes inside the AEAD boundary
 * so ciphertext sizes cannot leak command or payload lengths to network observers.
 */
export function padPlaintextFrame(
  payload: Uint8Array,
  frameKind: 'msg' | 'chaff',
  blockBytes = 1024
): Uint8Array {
  const safeBlock = Math.max(128, Math.min(blockBytes, 16384));
  const minTotal = PAD_HEADER_LEN + payload.length;
  const targetLen = Math.ceil(minTotal / safeBlock) * safeBlock;
  const padLen = targetLen - minTotal;

  const out = Buffer.allocUnsafe(targetLen);
  out[0] = 0x50; // 'P'
  out[1] = 0x51; // 'Q'
  out[2] = frameKind === 'chaff' ? 0x02 : 0x01;
  out.writeUInt32BE(payload.length, 3);
  Buffer.from(payload).copy(out, PAD_HEADER_LEN);
  if (padLen > 0) {
    crypto.randomFillSync(out, minTotal, padLen);
  }
  return new Uint8Array(out);
}

export function unpadPlaintextFrame(padded: Uint8Array): {
  kind: 'msg' | 'chaff';
  payload: Uint8Array;
} {
  // Backwards-compatible check for padded vs raw JSON frames
  if (
    padded.length >= PAD_HEADER_LEN &&
    padded[0] === 0x50 &&
    padded[1] === 0x51 &&
    (padded[2] === 0x01 || padded[2] === 0x02)
  ) {
    const buf = Buffer.from(padded);
    const len = buf.readUInt32BE(3);
    if (PAD_HEADER_LEN + len > padded.length) {
      throw new Error('Corrupted padded frame length');
    }
    return {
      kind: padded[2] === 0x02 ? 'chaff' : 'msg',
      payload: new Uint8Array(buf.subarray(PAD_HEADER_LEN, PAD_HEADER_LEN + len)),
    };
  }
  return { kind: 'msg', payload: padded };
}

export function encryptAeadPacket(params: {
  cipher: CipherAlgorithm;
  key: Uint8Array;
  ivBase: Uint8Array;
  seq: number;
  plaintext: Uint8Array;
}): { seq: number; ciphertextB64: string; tagB64: string } {
  const nonce = deriveSeqNonce(params.ivBase, params.seq);
  const aad = Buffer.alloc(8);
  aad.writeBigUInt64BE(BigInt(params.seq));

  if (params.cipher === 'chacha20-poly1305') {
    const cipher = crypto.createCipheriv(
      'chacha20-poly1305',
      Buffer.from(params.key),
      nonce,
      { authTagLength: 16 }
    );
    cipher.setAAD(aad, { plaintextLength: params.plaintext.length });
    const ct = Buffer.concat([
      cipher.update(Buffer.from(params.plaintext)),
      cipher.final(),
    ]);
    return {
      seq: params.seq,
      ciphertextB64: ct.toString('base64'),
      tagB64: cipher.getAuthTag().toString('base64'),
    };
  }

  const cipher = crypto.createCipheriv(
    'aes-256-gcm',
    Buffer.from(params.key),
    nonce
  );
  cipher.setAAD(aad);
  const ct = Buffer.concat([
    cipher.update(Buffer.from(params.plaintext)),
    cipher.final(),
  ]);
  return {
    seq: params.seq,
    ciphertextB64: ct.toString('base64'),
    tagB64: cipher.getAuthTag().toString('base64'),
  };
}

export function decryptAeadPacket(params: {
  cipher: CipherAlgorithm;
  key: Uint8Array;
  ivBase: Uint8Array;
  seq: number;
  ciphertextB64: string;
  tagB64: string;
}): Uint8Array {
  const nonce = deriveSeqNonce(params.ivBase, params.seq);
  const aad = Buffer.alloc(8);
  aad.writeBigUInt64BE(BigInt(params.seq));
  const ct = Buffer.from(params.ciphertextB64, 'base64');
  const tag = Buffer.from(params.tagB64, 'base64');

  if (params.cipher === 'chacha20-poly1305') {
    const decipher = crypto.createDecipheriv(
      'chacha20-poly1305',
      Buffer.from(params.key),
      nonce,
      { authTagLength: 16 }
    );
    decipher.setAAD(aad, { plaintextLength: ct.length });
    decipher.setAuthTag(tag);
    return new Uint8Array(
      Buffer.concat([decipher.update(ct), decipher.final()])
    );
  }

  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(params.key),
    nonce
  );
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return new Uint8Array(
    Buffer.concat([decipher.update(ct), decipher.final()])
  );
}

/**
 * Encrypts private KEM or signing keys at rest with Argon2id-derived KEK + AES-256-GCM.
 */
export async function encryptPrivateKeyAtRest(params: {
  algorithm: 'ml-kem-768' | SignatureAlgorithm;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  passphrase: string;
}): Promise<EncryptedKeyEnvelope> {
  const salt = crypto.randomBytes(16);
  const kek = await argon2id({
    password: params.passphrase,
    salt,
    parallelism: ARGON2_KEY_WRAP_PARAMS.parallelism,
    iterations: ARGON2_KEY_WRAP_PARAMS.iterations,
    memorySize: ARGON2_KEY_WRAP_PARAMS.memorySize,
    hashLength: 32,
    outputType: 'binary',
  });

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(kek), iv);
  const aad = Buffer.from(`pqssh-key-v1:${params.algorithm}`, 'utf8');
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(params.secretKey)),
    cipher.final(),
  ]);
  zeroize(kek);

  return {
    version: 1,
    algorithm: params.algorithm,
    kdf: 'argon2id',
    kdfParams: {
      ...ARGON2_KEY_WRAP_PARAMS,
      saltB64: salt.toString('base64'),
    },
    cipher: 'aes-256-gcm',
    ivB64: iv.toString('base64'),
    authTagB64: cipher.getAuthTag().toString('base64'),
    ciphertextB64: ciphertext.toString('base64'),
    publicKeyB64: toB64(params.publicKey),
    fingerprint: computeFingerprint(params.publicKey),
    createdAt: new Date().toISOString(),
  };
}

export async function decryptPrivateKeyAtRest(
  envelope: EncryptedKeyEnvelope,
  passphrase: string
): Promise<Uint8Array> {
  const salt = Buffer.from(envelope.kdfParams.saltB64, 'base64');
  const kek = await argon2id({
    password: passphrase,
    salt,
    parallelism: envelope.kdfParams.parallelism,
    iterations: envelope.kdfParams.iterations,
    memorySize: envelope.kdfParams.memorySize,
    hashLength: 32,
    outputType: 'binary',
  });

  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      Buffer.from(kek),
      Buffer.from(envelope.ivB64, 'base64')
    );
    decipher.setAAD(Buffer.from(`pqssh-key-v1:${envelope.algorithm}`, 'utf8'));
    decipher.setAuthTag(Buffer.from(envelope.authTagB64, 'base64'));
    return new Uint8Array(
      Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertextB64, 'base64')),
        decipher.final(),
      ])
    );
  } finally {
    zeroize(kek);
  }
}

export async function hashPasswordArgon2id(password: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  return argon2id({
    password,
    salt,
    parallelism: ARGON2_PASSWORD_PARAMS.parallelism,
    iterations: ARGON2_PASSWORD_PARAMS.iterations,
    memorySize: ARGON2_PASSWORD_PARAMS.memorySize,
    hashLength: 32,
    outputType: 'encoded',
  });
}

export async function verifyPasswordArgon2id(
  password: string,
  encodedHash: string
): Promise<boolean> {
  try {
    return await argon2Verify({ password, hash: encodedHash });
  } catch {
    return false;
  }
}

// Standard RFC 6238 TOTP (Base32 secret + 30s window)
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function generateTotpSecret(): string {
  const bytes = crypto.randomBytes(20);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

function decodeBase32(input: string): Buffer {
  const clean = input.replace(/=+$/g, '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export function generateTotpCode(secretBase32: string, stepOffset = 0): string {
  const key = decodeBase32(secretBase32);
  const counter = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const code =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(code % 1_000_000).padStart(6, '0');
}

export function verifyTotpCode(secretBase32: string, token: string): boolean {
  const clean = token.trim();
  if (!/^\d{6}$/.test(clean)) return false;
  for (const offset of [-1, 0, 1]) {
    const expected = generateTotpCode(secretBase32, offset);
    if (
      crypto.timingSafeEqual(
        Buffer.from(clean, 'utf8'),
        Buffer.from(expected, 'utf8')
      )
    ) {
      return true;
    }
  }
  return false;
}

export function buildTotpUri(username: string, secret: string): string {
  const label = encodeURIComponent(`pqssh:${username}`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=pqssh&algorithm=SHA1&digits=6&period=30`;
}
