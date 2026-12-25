# Key exchange

**Goal:** Alice and Bob get the same secret key through a server they don't trust, even if Bob is offline.

## Keys

| Key | Type | Lifetime | Purpose |
|---|---|---|---|
| Identity signing key | Ed25519 | Long-term | Signs the user's other keys |
| Identity DH key `IK` | X25519 | Long-term | Authenticates the exchange |
| Signed prekey `SPK` | X25519 | Replaced after 7 days | Lets others start while the user is offline |
| ML-KEM prekey `PQPK` | ML-KEM-768 | Replaced after 7 days | Post-quantum protection |
| One-time prekey `OPK` | X25519 | Used once | Prevents replay |
| Ephemeral key `EK` | X25519 | One exchange | Makes every exchange different |

## Steps

1. **Bob publishes** his public keys. He signs his DH identity key, `SPK` and `PQPK`.
2. **Alice downloads** Bob's keys and checks the signatures. She stops if one is invalid.
3. **Alice computes** these secrets:

   ```
   DH1 = X25519(IK_A, SPK_B)
   DH2 = X25519(EK_A, IK_B)
   DH3 = X25519(EK_A, SPK_B)
   DH4 = X25519(EK_A, OPK_B)          only if a one-time prekey is available
   (CT, SS) = ML-KEM.Encapsulate(PQPK_B)
   ```

4. **Alice derives** the shared key:

   ```
   transcript = SHA-256(label, identities, prekeys and their ids, EK_A, CT)
   SK = HKDF-SHA-256(DH1 || DH2 || DH3 || DH4 || SS, info = label || transcript)
   ```

5. **Alice sends** her public identity, `EK_A`, `CT` and the ids of the prekeys she used.
6. **Bob computes** the same DH values with his secret keys, recovers `SS` from `CT`, and derives the same `SK`.

## Design choices

**Why combine X25519 and ML-KEM?** X25519 is well tested, but a large quantum computer would break it. ML-KEM is designed to resist quantum computers, but is much newer. An attacker has to break both.

**Why four Diffie-Hellman values?** `DH1` involves Alice's identity and `DH2` involves Bob's, so each side is authenticated. `DH3` and `DH4` involve only shorter-lived keys, which protects past exchanges if the identity keys leak later.

**Why hash the transcript into the key?** If any public value is changed on the way, Alice and Bob get unrelated keys and the first message won't decrypt. It also ties the key to the exact ML-KEM key used. Formal analysis of PQXDH showed that this link deserves care.

**Why rotate the prekeys?** A deleted key can't be stolen. The previous prekeys are kept for 7 more days, so that messages already on their way still arrive.

**Why label every operation?** A signature or hash made for one purpose can't be reused for another. For example, a signature on an X25519 prekey is not valid for an ML-KEM prekey.

## Attacks tested

| Attack | Result |
|---|---|
| Break X25519 only, or ML-KEM only | The key stays secret |
| Replace a signed key | Rejected: invalid signature |
| Change Alice's message | Rejected, or the two keys differ |
| Replay an exchange that used a one-time prekey | Rejected: prekey already used |
| Server replaces **all** of Bob's keys with its own | **Works**, but the safety numbers differ |

The last attack can't be prevented by signatures, since the server signs its fake keys itself. Users detect it by comparing safety numbers in person or on a call.

## Limits

- **Authentication is not post-quantum.** Ed25519 and X25519 identify the users. A quantum computer could impersonate someone in a new exchange, but could not decrypt an exchange recorded earlier.
- **Replay is possible when one-time prekeys run out**, because every other prekey is reusable.
- **The ML-KEM prekey is reused until rotated.** Signal also offers one-time ML-KEM prekeys.
- **Rotation happens when the user connects.** Someone who stays offline for months keeps their old prekeys during that time.
- **A one-time prekey is not signed.** Replacing it makes the exchange fail and doesn't reveal the key by itself, but it helps an attacker who later steals the reusable prekeys. [ProVerif found this](formal-analysis.md#what-proverif-taught-us), and it is why they are rotated.
- **JavaScript can't guarantee that secrets are erased from memory.** The code overwrites the copies it controls.

## References

- [The PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/), Signal
- [FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), NIST
- [Formal verification of the PQXDH protocol](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan), Bhargavan et al., USENIX Security 2024
