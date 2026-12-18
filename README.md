# Blind Revocation Registry (BRR)

A service that lets a verifier check whether a credential has been revoked without
the registry learning which credential is being checked, or whose it is.

An Identity Agent that issues credentials pushes its revocations here; an Identity
Agent that verifies credentials fetches proofs from here and decides locally. The
registry only ever sees opaque hashes.

This is one operator's implementation of an open protocol. Grape ID runs this code;
anybody may run the same code, or write their own implementation of the protocol.

## The protocol

The client side, and the protocol it speaks, are specified in the Identity Agent
project's
[ADR-025: Blind Revocation Registry Client](https://github.com/LF-Decentralized-Trust-labs/identity-bot/blob/main/docs/adr/025-blind-revocation-registry-client.md).
In short:

- **Blinded entries only.** The issuer pushes `BLAKE3(credential_SAID || registry_salt)`.
  The salt is a private attribute of the credential and is never sent to the registry.
- **Herd-private queries.** A verifier fetches a bulk proof for a whole bucket of
  blinded ids (at least 100 leaves) and checks revocation locally, so the registry
  cannot tell which credential it cares about.
- **The operator cannot lie, only be unreachable.** Every proof is a sparse Merkle
  subtree whose root the registry signs with its own key. A forged "valid" fails
  verification.
- **Blockchain anchoring is optional** and off by default.

**Bulk proofs (protocol version 2.0).** The tree is a sparse Merkle tree of depth
32 hashed with BLAKE3; the root is depth 0 and the leaves depth 32. An identifier
is hashed as the bytes of its text (the 64 hex characters, not the 32 bytes they
encode). Its leaf index is the low 32 bits of the first eight bytes, big-endian,
of `BLAKE3("brr:leaf:" || id)`, and its bucket is the top 7 bits of that index.

- **Leaves.** A leaf keeps every revoked identifier whose index it is. One
  identifier hashes as `BLAKE3("brr:leaf:" || id)`. Two or more hash as
  `BLAKE3("brr:leafset:" || len(id) || id || …)`, the identifiers in bytewise
  ascending order and each length eight bytes big-endian.
- **Inner and empty nodes.** An inner node is `BLAKE3(left || right)` over its two
  32-byte child hashes. An empty leaf is `BLAKE3("brr:empty:0")`, and an empty
  node is the inner-node hash of two empty nodes one level below it.
- **The proof.** `bucket_index` is the bucket, `bucket_start` its first leaf index
  (`bucket_index << 25`) and `bucket_end` one past its last
  (`bucket_start + 2^25`). `revoked_ids` is every revoked identifier in the
  bucket, in bytewise ascending order with no repeats. `subtree_root` is the
  bucket's node at depth 7. `siblings` are the 7 hashes that carry it to
  `merkle_root`, nearest the bucket first: at step i (from 0), bit i of
  `bucket_index` is 0 when the running hash is the left child. Hashes are 64
  lower-case hex characters.
- **The answer.** `GET /registry/{prefix}/bulk-proof` answers with `proof` (the
  object above), `brr_signature` and `signed_by`. `brr_signature` is the Ed25519
  signature, unpadded base64url, over the bytes of `proof` exactly as received
  with whitespace removed (its fields in the order listed in `merkle.BulkProof`;
  do not re-serialise it). `signed_by` is the service's identifier.
- **Checking one.** A verifier first checks that `signed_by` is the service
  identifier it already holds for this service (`brr_aid`), that `brr_signature`
  verifies under that key, and that `registry_prefix` is the registry it asked
  about. It then rebuilds `subtree_root` from `revoked_ids` (so an identifier
  left out or added fails), checks every listed identifier and its own fall in the bucket, and
  composes `subtree_root` through `siblings` to `merkle_root`. In this
  repository, `merkle.RevokedByProof` does every step after the signature.

Proofs from version 1.0 do not verify under 2.0; a verifier learns the version
from `/.well-known/brr-service.json`.

## API

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/registry/enroll` | An issuer enrolls a registry, proving the registry and the key are its own (signed) |
| POST | `/registry/{prefix}/event` | Push a blinded `iss` or `rev` event (signed) |
| GET | `/registry/{prefix}/bulk-proof?bucket_hint=…` | Herd-private signed subtree — what verifiers use |
| GET | `/registry/{prefix}/proof/{blinded_id}` | Single-entry lookup. Reveals what is being checked, so verifiers must not use it |
| GET | `/anchor/latest`, `/anchor/history` | Latest anchoring record |
| GET | `/.well-known/brr-service.json` | Service descriptor: signing identity, protocol version, limits |
| GET | `/health` | Liveness |

**Signed requests.** An issuer signs enrolments and events with Ed25519 in the one
form every service-provider request uses, set by the Identity Agent's ADR-049:
string fields of printable ASCII, keys sorted, no whitespace, no HTML escaping, the
`signature` field left out. So `sequence_number` is a decimal string
(`"sequence_number": "3"`). An event's signature also covers the registry prefix
from its path, so it cannot be replayed into another registry. The form is tested
against the published vectors in the Identity Agent's `relayproto` module.
Keys and signatures are read by sp-common's strict decoder: qb64, or raw base64 in
any alphabet, each with one string per value.

**Enrolment is proven, not trusted.** Whoever holds a registry's enrolled key can
revoke every credential in it, so an enrolment carries, besides its signature:

- `kel`: the issuer's signed key event log (a CESR stream, base64url). The registry
  checks it in process with keri-go, through sp-common's `verify`: it must derive
  `issuer_aid` and name `issuer_public_key_b64` as the current signing key.
- `registry_inception`: the registry's inception event (`vcp`, base64url). It must
  digest to `registry_prefix` and name `issuer_aid` as its issuer, so nobody else
  can enroll the registry first.

Both are signed with the rest of the request. An enrolled registry keeps its
issuer. Its key and log change only on a newer log that names the presented key
and either extends the one held or recovers from it. A recovery is KERI's:
interaction events change no key, so whoever has taken the current key can
append them, and the issuer answers by rotating to its pre-committed next key
from before them. A log whose first event that differs from the held log is
such a rotation, and which replaces only interaction events, never a rotation,
supersedes the held one; keri-go checks the rotation against the key
the log committed to. A log that forks from the held one any other way is refused
with 409, and an older copy of the held log with the same key changes nothing. A
registry enrolled before enrolments were proven takes no events until its issuer
enrolls it again, and then gives way to the issuer its inception names.

The registry's own identifier (`brr_aid`, `signed_by`) is non-transferable (code
`B`): it is the key its proofs are signed with, so a verifier needs nothing else
to check one.

**`brr_aid` changes once, on upgrading past this change.** It used to be `E`
followed by the first 43 characters of the key's base64url, which claims to be a
Blake3 digest and is not one, so no KERI implementation could read it. It is now
`B` and the key itself in qb64. The key does not change, so every proof signed
before and after verifies against the same key, but the identifier written in
`brr_aid` and `signed_by` does. A verifier that stored the old `brr_aid` must
replace it with the new one from `/.well-known/brr-service.json`.

## Running it

The service is Go, storing its data in SQLite under `BRR_DATA_DIR`.

```bash
go run ./cmd/brr          # listens on http://0.0.0.0:8093
go test ./...

docker build -t brr .
docker run -p 8093:8093 -v brr-data:/data brr
```

## Configuration

| Variable | Meaning |
|---|---|
| `PORT`, `HOST` | Listen address. `PORT` defaults to `8093`, `HOST` to `0.0.0.0` |
| `BRR_DATA_DIR` | Where data and the service signing identity are kept (default `./data`) |
| `BRR_ANCHORING_ENABLED` | `true` turns on anchoring records. Off by default |

Nothing turns the issuer checks off.

**Keep the service signing identity stable.** Verifiers check proofs against it. If
it changes, every previously signed proof stops verifying. It lives in
`BRR_DATA_DIR`, so put that on a disk that survives a restart. A
`brr_identity.json` that exists but holds no readable key stops the service at
start-up; it is never replaced with a new one.

## Checking a deployment

```bash
go run ./cmd/live-verify https://your-brr.example
```

This runs the whole flow against a live registry: a new KERI issuer founds and
enrolls a registry, issues and revokes a credential, then fetches a bulk proof and
checks the revocation is in it and signed by the registry's identifier. It leaves
one throwaway registry behind on each run.

## Known gaps

- Anchoring records are kept locally; nothing is broadcast to a chain.
- A key event log is checked on its own, with no witness receipts and no sense of
  how recent it is. So a key the issuer has rotated away from, presented with the
  log from before the rotation, still proves itself. Whoever holds such a key can
  enroll an issuer's registry that is not yet enrolled, until the issuer enrolls
  again with its newer log, which then wins.
- Recovery reaches only as far as the log the registry was last sent. If the
  issuer rotates and does not enroll the newer log, whoever holds the key it
  rotated to can sign a different rotation from the log the registry holds,
  which extends it and is accepted, and then rotate again to a key only they
  hold. The issuer's real log then forks at a held rotation and is refused for
  good. Until witness receipts are checked, an issuer must enroll every registry
  again after every rotation.
- Revocations pushed with a current key that was taken stay in the registry after
  the issuer recovers. Nobody can tell them apart from the issuer's own.
- Revocations pushed under a registry enrolled before enrolments were proven stay
  in it. Nobody can tell them apart from the issuer's own.

## Licence, security, contributing

Apache 2.0 — see [LICENSE](LICENSE). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md). Contributions need a DCO sign-off — see
[CONTRIBUTING.md](CONTRIBUTING.md).
