# Messages: the Double Ratchet

The [key exchange](key-exchange.md) gives Alice and Bob one shared key. If they used it for the whole conversation, stealing it once would expose everything. The Double Ratchet replaces the keys constantly instead.

## Two ratchets

**The chain ratchet** gives each message its own key:

```
message key    = HMAC(chain key, 1)
next chain key = HMAC(chain key, 2)
```

The old chain key is then dropped. HMAC can't be reversed, so a stolen chain key doesn't reveal earlier messages. This is **forward secrecy**.

It does reveal later messages in the same chain, which is why there is a second ratchet.

**The DH ratchet** mixes in a new random secret each time the conversation changes direction. Every message carries its sender's current X25519 public key. When Bob sees a new key from Alice, he:

1. computes a DH secret with it, and gets the chain that decrypts her messages;
2. creates a new key pair of his own;
3. computes a second DH secret, and gets the chain for his replies.

An attacker who stole the old keys doesn't know the new private key, so they are locked out. This is **post-compromise security**, or "self-healing".

## How long does healing take?

If Alice's keys are stolen, the attacker can read:

- what Alice sends until she receives a reply and uses a new key;
- the replies that Bob encrypts for her stolen key.

They are locked out from the first message Alice sends with her new key. The attack lab shows this message by message. It assumes that the attacker only listens afterwards: one who uses the stolen keys to take part in the conversation can stay in it.

## Late and lost messages

Each message contains its position in its chain and the length of the previous chain. If message 5 arrives before message 4, the key of message 4 is stored until it arrives. At most 1,000 messages can be skipped at once and 2,000 keys stored, so a fake message can't exhaust the device's memory.

Every message is decrypted on a copy of the state. If authentication fails, the copy is thrown away and the conversation is unaffected.

## Encryption

- **Cipher:** ChaCha20-Poly1305, with a key and nonce derived from the message key. A message key is used once, so a nonce never repeats.
- **Authenticated data:** the handshake transcript and the message's position. A message can't be moved to another position or conversation.
- **Padding:** messages are filled up to multiples of 160 bytes, so the server learns only their approximate length.

## Code

`src/protocol/ratchet.ts` implements both ratchets. `src/client/account.ts` connects them to the key exchange and handles two people writing first at the same time.

## Reference

- [The Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/), Signal
