# blood-noise

A pure-Blood, zero-`unsafe`, capability-free (`caps: []`) implementation of the [Noise Protocol Framework (Revision 34)](https://noiseprotocol.org/noise.html): all 15 fundamental handshake patterns, `fallback` and `psk0`–`psk3` pattern modifiers, `CipherState`, `SymmetricState`, `HandshakeState`, `TransportState`, and standard cryptographic primitives built on `std.crypto`.

> [!WARNING]
> **Early pre-alpha and unaudited software (Blood 0.0.22).** Both `blood-noise` and Blood's underlying `std.crypto` primitives are early pre-alpha and **unaudited** — do not use this library in production. APIs may change before 1.0.

## Install

Requires Blood `0.0.22` (`blood --version`).

Add `blood-noise` to your Blood project:

```sh
blood pkg add github:travisjeffery/blood-noise@v0.1.0
blood pkg lock
```

Because `noise` declares `caps: []` (zero host capabilities, zero runtime dependencies, zero FFI), no host capability grants are required in your manifest. Applications pass 32-byte key material (from `std.sys.Random` in production, or deterministic seeds in tests) into `noise.KeyPair` and `noise.Psk`.

> Note: If Blood's package manager requires an underscore/word alias matching `package.blood` (`name: "noise"`), pass `--name noise`.

## Usage

All examples below are compiled, tested, and runnable via `blood run noise_examples.main` (see [examples/src/main.blood](examples/src/main.blood)).

### Mutual Authentication (`Noise_XX_25519_ChaChaPoly_SHA256`)

```blood
let proto = "Noise_XX_25519_ChaChaPoly_SHA256"

// In production, fill 32-byte key seeds from `std.sys.Random.fill`.
let alice_s = noise.KeyPair.from_private_bytes(alice_static_seed)
let bob_s = noise.KeyPair.from_private_bytes(bob_static_seed)
defer alice_s.wipe()
defer bob_s.wipe()

let alice = noise.Builder.from_name(proto)?
    .with_prologue(b"my-app-v1")
    .with_local_static(alice_s)
    .with_local_ephemeral(noise.KeyPair.from_private_bytes(alice_ephemeral_seed))
    .build_initiator()?

let bob = noise.Builder.from_name(proto)?
    .with_prologue(b"my-app-v1")
    .with_local_static(bob_s)
    .with_local_ephemeral(noise.KeyPair.from_private_bytes(bob_ephemeral_seed))
    .build_responder()?

// Handshake: -> e | <- e, ee, s, es | -> s, se
let m1 = alice.write_message(b"client-hello")?
let p1 = bob.read_message(m1.view_of())?

let m2 = bob.write_message(b"server-hello")?
let p2 = alice.read_message(m2.view_of())?

let m3 = alice.write_message(b"client-finish")?
let p3 = bob.read_message(m3.view_of())?

assert alice.remote_static() == .Some(bob_s.public_key()?)
assert bob.remote_static() == .Some(alice_s.public_key()?)

// Transition to transport mode (handshake secrets are volatile-wiped automatically)
let alice_tx = alice.into_transport()?
let bob_tx = bob.into_transport()?
defer alice_tx.wipe()
defer bob_tx.wipe()

// Channel binding (§11.2)
assert alice_tx.handshake_hash()? == bob_tx.handshake_hash()?

// Bidirectional encrypted transport messages + coordinated rekey (§11.3)
let ct = alice_tx.write_message(b"hello over Noise")?
let pt = bob_tx.read_message(ct.view_of())?

alice_tx.rekey_outgoing()?
bob_tx.rekey_incoming()?
```

### Dynamic Pre-Shared Keys (`Noise_IKpsk2`) & Out-of-Order Nonces

For patterns such as `IKpsk2` or `XXpsk3`, the responder can inspect `remote_static()` after reading the initiator's static key and inject the peer's pairwise PSK mid-handshake with `push_psk`:

```blood
let bob = noise.Builder.from_name("Noise_IKpsk2_25519_AESGCM_BLAKE2b")?
    .with_local_static(bob_s)
    .with_local_ephemeral(move bob_e)
    .build_responder()?

let p1 = bob.read_message(m1.view_of())?
let peer_pk = bob.remote_static()
bob.push_psk(peer_psk)?
let m2 = bob.write_message(b"authenticated response")?

let bob_tx = bob.into_transport()?
defer bob_tx.wipe()

// Out-of-order datagram decryption (§11.4)
bob_tx.set_receiving_nonce(42u64)?
let pt = bob_tx.read_message(datagram_42.view_of())?
```

### Noise Pipes Fallback (`IK` -> `XXfallback`)

When a 0-RTT `IK` attempt fails decryption (for example because the server rotated its static key), both sides can transition directly via `into_fallback`:

```blood
// Bob failed `bob_ik.read_message(m1)` with `Error.DecryptionFailed`:
let bob_fb = bob_ik.into_fallback(
    noise.ProtocolParams.parse("Noise_XXfallback_25519_ChaChaPoly_SHA256")?
)?
let m2 = bob_fb.write_message(b"fallback-with-new-key")?

// Alice switches from `IK` (either directly or after trial decryption) to `XXfallback`:
let alice_fb = alice_ik.into_fallback(
    noise.ProtocolParams.parse("Noise_XXfallback_25519_ChaChaPoly_SHA256")?
)?
let p2 = alice_fb.read_message(m2.view_of())?
let m3 = alice_fb.write_message(b"alice-confirmed")?
let p3 = bob_fb.read_message(m3.view_of())?
```

## API Overview

### Protocol Parameters & Patterns (`src/params.blood`)

- **Algorithms:** `DhChoice` (`Curve25519` / `25519`), `CipherChoice` (`ChaChaPoly`, `AesGcm`), `HashChoice` (`Sha256`, `Sha512`, `Blake2s`, `Blake2b`).
- **Patterns:** `BasePattern` covering all 15 Revision 34 fundamental patterns — 3 one-way (`N`, `K`, `X`) and 12 interactive (`NN`, `NK`, `NX`, `XN`, `XK`, `XX`, `KN`, `KK`, `KX`, `IN`, `IK`, `IX`).
- **Modifiers:** `PatternModifier` (`Fallback`, `Psk0`, `Psk1`, `Psk2`, `Psk3`), with canonical §8.1 ordering, §10.2 fallback transformation (`es <-> se` role flip and pre-message conversion), and §9.3 PSK validity rule enforcement.
- **Parsing & construction:** `HandshakePattern.parse`, `HandshakePattern.from_parts`, `ProtocolParams.parse`, `ProtocolParams.new`.

### Cryptographic Primitives & Key Material (`src/crypto.blood`)

- **Keys:** `PublicKey` (`from_bytes`, `from_slice`, `to_bytes`), `KeyPair` (`from_private_bytes`, `from_private_slice`, `public_key`, `dh`, `dh_into`, `wipe`), `Psk` (`from_bytes`, `from_slice`, `wipe`).
- **Hash / HMAC / HKDF:** `hash`, `hmac_hash` (RFC 2104 over SHA-256, SHA-512, BLAKE2s-256, BLAKE2b-512), `hkdf2`, `hkdf3` (Revision 34 §4.3).
- **Low-order point rejection:** `KeyPair.dh` / `dh_into` rejects X25519 low-order points yielding the all-zero shared secret with `Error.LowOrderPoint` (RFC 7748 §6.1, Revision 34 §12.1).

### State Machines (`src/cipher_state.blood`, `src/symmetric_state.blood`, `src/handshake_state.blood`, `src/transport_state.blood`)

- **`CipherState` (§5.1):** `new`, `with_key`, `initialize_key`, `clear_key`, `has_key`, `nonce`, `set_nonce`, `encrypt_with_ad`, `encrypt_with_ad_into`, `decrypt_with_ad`, `decrypt_with_ad_into`, `rekey`, `wipe`. Enforces the 65535-byte Noise message cap (§3), reserves `MAX_NONCE = 2^64 - 1` exclusively for `REKEY(k)`, and preserves `n` on authentication failure.
- **`SymmetricState` (§5.2):** `initialize`, `from_params`, `mix_hash`, `mix_key`, `mix_key_and_hash`, `get_handshake_hash`, `handshake_hash_slice`, `encrypt_and_hash`, `encrypt_and_hash_into`, `decrypt_and_hash`, `decrypt_and_hash_into`, `split`, `wipe`.
- **`Builder` & `HandshakeState` (§5.3, §6, §9, §10):** `Builder.new`, `Builder.from_name`, `with_prologue`, `with_local_static`, `with_local_ephemeral`, `with_remote_static`, `with_remote_ephemeral`, `with_psk`, `build_initiator`, `build_responder`, `build`; `HandshakeState.set_local_ephemeral`, `push_psk`, `write_message`, `write_message_into`, `read_message`, `read_message_into`, `into_fallback`, `into_fallback_with_prologue`, `into_transport`, `remote_static`, `remote_ephemeral`, `handshake_hash`, `is_my_turn`, `is_handshake_finished`, `is_failed`, `wipe`.
- **`TransportState` (§5, §11.2–§11.4):** `write_message`, `write_message_into`, `read_message`, `read_message_into`, `rekey_outgoing`, `rekey_incoming`, `sending_nonce`, `receiving_nonce`, `set_sending_nonce`, `set_receiving_nonce`, `handshake_hash`, `handshake_hash_slice`, `can_write`, `can_read`, `is_one_way`, `wipe`.
- **Errors (`src/error.blood`):** typed `noise.Error` covering protocol parsing, key/PSK validation, low-order points, nonce exhaustion, message bounds, AEAD authentication failure, turn discipline, failed/wiped state, fallback validation, and one-way transport enforcement.

## Architecture & Security Hygiene

- **Zero host capabilities (`caps: []`):** Pure computation with no ambient RNG, network, clock, or filesystem access. Callers supply fresh ephemeral keys via `Builder.with_local_ephemeral` or `HandshakeState.set_local_ephemeral` (single-use `move KeyPair` prevents accidental ephemeral reuse).
- **Zero `unsafe` and explicit zeroization:** Every secret-bearing type (`KeyPair`, `Psk`, `CipherState`, `SymmetricState`, `Builder`, `HandshakeState`, `TransportState`) is non-`Copy`, renders as `"<REDACTED>"` in `std.Show`, implements `std.crypto.Wipe` and `std.crypto.SecretStruct` (compatible with linear `std.crypto.Secret<T>`), volatile-zeroes intermediate stack DH/HKDF/AD buffers on exit, and fails closed with `Error.WipedState` after `wipe()`.
- **Fail-closed handshakes:** Cryptographic failures (`DecryptionFailed`, `LowOrderPoint`) immediately wipe the `SymmetricState`, truncate and zeroize any partial output bytes written into caller `Bytes` buffers, and permanently mark the `HandshakeState` failed (`Error.HandshakeFailed`), while retaining only the peer's message-0 `re` needed for eligible Noise Pipes `into_fallback` transitions.

## Testing

Run the full verification suite:

```sh
blood pkg lock
blood check
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test
blood run noise_examples.main
```

Coverage across `src/*_tests.blood` and `examples/src/main_tests.blood`:

- **Official Revision 34 interoperability vectors (`src/vectors_tests.blood`):** 59 official vectors sourced verbatim from Cacophony (`cacophony.txt`), Snow (`snow.txt`), and Noise-C (`noise-c-fallback.txt`), verifying every handshake ciphertext, transport ciphertext, and `handshake_hash` byte-for-byte across all 15 fundamental patterns, all 8 cipher × hash suites, all 21 §9.4 single-PSK patterns, 8 multi-PSK patterns (`XXpsk0+psk1+psk2+psk3`, etc.), and all 8 `IK -> XXfallback` Noise Pipes suites.
- **Primitive & RFC vectors (`src/crypto_tests.blood`):** RFC 7748 §6.1 X25519 key agreement and low-order point rejection, RFC 4231 HMAC-SHA256/SHA512, RFC 7693 BLAKE2s/BLAKE2b, HMAC-BLAKE2 with `> BLOCKLEN` keys, Noise §4.3 HKDF-2/HKDF-3, and `Secret<T>`/`Wipe` hygiene.
- **State machine & boundary unit tests (`src/params_tests.blood`, `src/cipher_state_tests.blood`, `src/symmetric_state_tests.blood`, `src/handshake_tests.blood`):** every `Error` variant, `MAX_NONCE` exhaustion, `MAX_MESSAGE_LEN` (65535-byte) boundaries, nonce preservation on AEAD failure, `Rekey()`, zero-allocation `@budget(max_heap_allocs: 0)` cipher hot path, lazy ephemeral/PSK injection, trial-decryption fallback, `XXfallback+psk0+psk2`, `INfallback`, one-way transport enforcement, and out-of-order nonces.
- **Property tests & model checking (`src/verify_tests.blood`):** `pkg/verify` property tests covering protocol-name roundtrips, parser fuzzing, `CipherState` tamper/rekey invariants, randomized handshakes across all 15 patterns, adversarial wire-byte fuzzing, and exhaustive state-space exploration + live SUT conformance (`verify.Spec.conform`) of the `Noise_XX` handshake-to-transport lifecycle.
- **Examples (`examples/src/main_tests.blood`):** end-to-end tests exercising all four showcase demos.

## License

MIT — see [LICENSE](LICENSE).
