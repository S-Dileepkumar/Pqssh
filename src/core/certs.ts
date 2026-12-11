import crypto from 'node:crypto';
import {
  computeFingerprint,
  fromB64,
  signMessage,
  toB64,
  verifySignature,
} from './crypto.ts';
import type { PqsshCertificate, SignatureAlgorithm } from './types.ts';

function canonicalCertBody(cert: Omit<PqsshCertificate, 'caSignatureB64'>): Uint8Array {
  return Buffer.from(
    JSON.stringify({
      version: cert.version,
      serial: cert.serial,
      principals: cert.principals,
      subjectPublicKeyB64: cert.subjectPublicKeyB64,
      subjectFingerprint: cert.subjectFingerprint,
      subjectAlgorithm: cert.subjectAlgorithm,
      issuerFingerprint: cert.issuerFingerprint,
      issuerPubKeyB64: cert.issuerPubKeyB64,
      issuerAlgorithm: cert.issuerAlgorithm,
      validAfter: cert.validAfter,
      validBefore: cert.validBefore,
      extensions: cert.extensions,
    }),
    'utf8'
  );
}

/**
 * Issues a short-lived post-quantum certificate signed by the daemon/CA ML-DSA-65 identity.
 * Default lifetime is 8 hours to limit static credential blast radius.
 */
export function issuePqcCertificate(params: {
  principals: string[];
  subjectPublicKey: Uint8Array;
  subjectAlgorithm: SignatureAlgorithm;
  caPublicKey: Uint8Array;
  caSecretKey: Uint8Array;
  ttlHours?: number;
  extensions?: Partial<PqsshCertificate['extensions']>;
}): PqsshCertificate {
  const ttlHours = Math.max(0.05, Math.min(params.ttlHours ?? 8, 720));
  const now = Date.now();
  const validAfter = new Date(now - 5000).toISOString();
  const validBefore = new Date(now + ttlHours * 3600 * 1000).toISOString();
  const serial = `pqcrt_${crypto.randomBytes(10).toString('hex')}`;

  const cleanPrincipals = params.principals
    .map((p) => p.trim())
    .filter((p) => /^[a-zA-Z0-9._*-]{1,32}$/.test(p));
  if (cleanPrincipals.length === 0) {
    throw new Error('At least one valid principal is required');
  }

  const unsigned: Omit<PqsshCertificate, 'caSignatureB64'> = {
    version: 1,
    serial,
    principals: cleanPrincipals,
    subjectPublicKeyB64: toB64(params.subjectPublicKey),
    subjectFingerprint: computeFingerprint(params.subjectPublicKey),
    subjectAlgorithm: params.subjectAlgorithm,
    issuerFingerprint: computeFingerprint(params.caPublicKey),
    issuerPubKeyB64: toB64(params.caPublicKey),
    issuerAlgorithm: 'ml-dsa-65',
    validAfter,
    validBefore,
    extensions: {
      permitPty: params.extensions?.permitPty ?? true,
      permitPortForwarding: params.extensions?.permitPortForwarding ?? true,
      permitFileTransfer: params.extensions?.permitFileTransfer ?? true,
    },
  };

  const caSig = signMessage('ml-dsa-65', canonicalCertBody(unsigned), params.caSecretKey);
  return {
    ...unsigned,
    caSignatureB64: toB64(caSig),
  };
}

export function verifyPqcCertificate(params: {
  cert: PqsshCertificate;
  expectedIssuerFingerprint?: string;
  requiredPrincipal?: string;
  isRevoked?: (serial: string, subjectFingerprint: string) => boolean;
  nowMs?: number;
}): { valid: boolean; reason?: string } {
  const { cert } = params;
  if (!cert || cert.version !== 1 || cert.issuerAlgorithm !== 'ml-dsa-65') {
    return { valid: false, reason: 'Unsupported PQC certificate version or issuer algorithm' };
  }

  const issuerPub = fromB64(cert.issuerPubKeyB64);
  const computedIssuerFp = computeFingerprint(issuerPub);
  if (computedIssuerFp !== cert.issuerFingerprint) {
    return { valid: false, reason: 'Certificate issuer fingerprint mismatch' };
  }
  if (
    params.expectedIssuerFingerprint &&
    computedIssuerFp !== params.expectedIssuerFingerprint
  ) {
    return { valid: false, reason: 'Certificate not signed by trusted CA identity' };
  }

  const subjectPub = fromB64(cert.subjectPublicKeyB64);
  if (computeFingerprint(subjectPub) !== cert.subjectFingerprint) {
    return { valid: false, reason: 'Certificate subject fingerprint mismatch' };
  }

  const now = params.nowMs ?? Date.now();
  const afterMs = Date.parse(cert.validAfter);
  const beforeMs = Date.parse(cert.validBefore);
  if (Number.isNaN(afterMs) || Number.isNaN(beforeMs)) {
    return { valid: false, reason: 'Invalid certificate validity timestamps' };
  }
  if (now < afterMs) {
    return { valid: false, reason: 'Certificate is not yet valid' };
  }
  if (now > beforeMs) {
    return { valid: false, reason: 'Certificate has expired' };
  }

  if (params.isRevoked?.(cert.serial, cert.subjectFingerprint)) {
    return { valid: false, reason: 'Certificate or subject key is revoked' };
  }

  if (
    params.requiredPrincipal &&
    !cert.principals.includes('*') &&
    !cert.principals.includes(params.requiredPrincipal)
  ) {
    return {
      valid: false,
      reason: `Certificate does not authorize principal '${params.requiredPrincipal}'`,
    };
  }

  const { caSignatureB64, ...unsigned } = cert;
  const sigBytes = fromB64(caSignatureB64);
  const sigValid = verifySignature('ml-dsa-65', sigBytes, canonicalCertBody(unsigned), issuerPub);
  if (!sigValid) {
    return { valid: false, reason: 'Invalid CA ML-DSA-65 signature on certificate' };
  }

  return { valid: true };
}
