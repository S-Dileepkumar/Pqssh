# PQSSH/1.0 Cryptographic Handshake & Record Layer Specification

## 1. Security Goals & Fail-Closed Rules

`PQSSH/1.0` establishes an authenticated, confidential, forward-secure, post-quantum encrypted pipe across untrusted networks (TCP, TLS 1.3 WebSockets, UDP P2P, blind relays, and authenticated mobile IPC sockets).

- **Fail Closed:** Classical-only algorithm offers (`kems` or `sigs` lacking NIST PQC support) are rejected with `POLICY_REJECTED` unless both sides explicitly opt into an audited exception.
- **Identity Before Encapsulation:** The client pins or verifies the host's SHA-384 fingerprint and PQC signature *before* encapsulating ML-KEM-768 shared secrets or disclosing client identity signatures.
- **Zeroization & Constant-Time Checks:** Secret ephemeral keys, derived IKM buffers, and auth keys are overwritten with `zeroize()` immediately after use; comparisons use `crypto.timingSafeEqual`.

## 2. Cryptographic Primitives

| Role | Standard / Primitive | Security Level |
| :--- | :--- | :--- |
| Key Encapsulation (Primary) | **ML-KEM-768** (FIPS 203) | NIST Level 3 (~192-bit) |
| Hybrid KEM Combiner | **X25519 + ML-KEM-768** | Hybrid PQ + ECDH |
| Signatures | **ML-DSA-65** (FIPS 204), **SLH-DSA-SHA2-128s** (FIPS 205), Composite **Ed25519 + ML-DSA-65** | Both signatures required in composite mode |
| KDF & Transcript Hash | **HKDF-SHA-384** (RFC 5869), **SHA-384** (FIPS 180-4) | 192-bit collision / 384-bit preimage |
| Record Layer AEAD | **ChaCha20-Poly1305** / **AES-256-GCM** | 256-bit key, 96-bit sequence-XOR nonce |
| At-Rest Key Vault | **Argon2id** (64 MiB, t=3, p=1) + **AES-256-GCM** | Memory-hard key wrapping |

## 3. Handshake State Machine

```text
Client (Initiator)                                          Daemon (Responder)
  |                                                                |
  |--- CLIENT_HELLO ---------------------------------------------->|
  |    { protocol, username, kems, sigs, ciphers, noHybrid,        |
  |      allowClassical, clientNonceB64 }                          |
  |                                      1. evaluatePolicyNegotiation()
  |                                      2. Reject if classical-only
  |                                      3. Generate fresh ephemeral ML-KEM-768
  |                                         (+ ephemeral X25519 if hybrid)
  |                                      4. transcript = SHA384(CLIENT_HELLO || serverEphemeral)
  |                                      5. Sign transcript with host key
  |<-- SERVER_HELLO -----------------------------------------------|
  |    { suite, selectedKem, selectedSig, selectedCipher,          |
  |      serverMlKemPubB64, serverX25519PubB64, serverNonceB64,    |
  |      hostPubKeyB64, hostFingerprint, hostSigB64 }              |
  |                                                                |
  | 6. Verify SHA384(hostPubKey) == expectedHostFingerprint (pin)  |
  | 7. Verify hostSig over SHA384(CLIENT_HELLO || serverEphemeral) |
  |    (In composite ed25519-ml-dsa-65 mode: BOTH must verify)     |
  | 8. ML-KEM-768.Encapsulate(serverMlKemPub) -> (ct, ss_mlkem)    |
  | 9. X25519(clientEphPriv, serverX25519Pub) -> ss_x25519         |
  |10. kexTranscript = SHA384(CLIENT_HELLO || SERVER_HELLO_CORE    |
  |                           || ct || clientX25519Pub)            |
  |11. Derive keys = HKDF-SHA-384(ss_mlkem [|| ss_x25519],         |
  |                               salt=kexTranscript,              |
  |                               info=suite_label, len=120)       |
  |12. Sign kexTranscript with client signing key (+ optional cert)|
  |--- CLIENT_KEX_AUTH ------------------------------------------->|
  |    { mlKemCipherTextB64, clientX25519PubB64, userPubKeyB64,   |
  |      userSigB64, userCert? }                                   |
  |                                                                |
  |                                     13. Check revocation & allowlist / CA cert
  |                                     14. Verify userSig over kexTranscript
  |                                     15. ML-KEM-768.Decapsulate(ct, ephSec)
  |                                     16. Derive identical HKDF-SHA-384 keys
  |                                     17. zeroize(ephSec, ss_mlkem, ss_x25519)
  |<== AEAD_PACKET(seq=0, AUTH_OK) ================================|
```

## 4. Downgrade Resistance (C-6)

`CLIENT_HELLO` (including the exact ordered `kems`, `sigs`, `ciphers`, `noHybrid`, `allowClassical`, and `clientNonceB64`) and the negotiated `SERVER_HELLO` fields are hashed directly into the signed `transcriptHash` and `kexTranscript`. Any MitM stripping PQC suites or mutating algorithm preferences invalidates both the host and client PQC signatures and causes immediate handshake termination.

## 5. Record Layer & Traffic Padding (C-5 / N-7)

- Derived 120-byte OKM splits into `c2sKey` (32B), `s2cKey` (32B), `c2sIvBase` (12B), `s2cIvBase` (12B), and `sessionIdBinding` (32B).
- Nonce for sequence `seq` (strictly monotonic `uint64`) = `ivBase XOR BigEndian64(seq)` in the last 8 bytes.
- AAD = 8-byte BigEndian `seq`. Out-of-order or replayed sequences fail AEAD tag verification (`seq !== recvSeq`).
- Plaintext frames are padded to multiples of `constant_packet_bytes` (default `1024` B) with a 7-byte header + CSPRNG random padding before AEAD sealing. Periodic `kind = 0x02` chaff frames mask idle patterns.

## 6. In-Session Rekeying / Ratcheting (C-8)

Every `rekey_after_packets` or `rekey_after_minutes` (or via explicit `REKEY_REQ`):
1. Server generates fresh ephemeral `ML-KEM-768` (+ `X25519` if hybrid) keys and replies `REKEY_CHALLENGE`.
2. Client encapsulates fresh shared secret(s) in `REKEY_FINISH`.
3. Both sides derive epoch `E+1` keys via `HKDF-SHA-384(ss_new, salt=prevSessionBinding, info="pqssh-v1-rekey-epoch-<E+1>-hkdf-sha384")`, zeroize previous keys, and reset directional `sendSeq`/`recvSeq` to `0` atomically after `REKEY_ACK`.
