# PQ-Vault Threat Model

## Assets

- Plaintext file contents.
- Long-term private keys (X25519, ML-KEM-768, Ed25519, ML-DSA-65 seeds) in
  `.sec` files.
- The passphrase that protects a `.sec` file.
- The integrity and authenticity of signed `.pqv` files.

## Attackers

- A passive observer who records `.pqv` files or `.pub` files in transit or at
  rest.
- An active attacker who can modify, truncate, reorder, duplicate or append to
  `.pqv` files, or strip parts of them.
- An attacker who has stolen an encrypted `.sec` file and tries to guess the
  passphrase offline.
- An attacker who sends a signed file under another sender's name (impersonation
  through a wrong or missing `--sender-pub`).
- A malicious key file that tries to make PQ-Vault use unsafe Argon2id
  parameters.

## Guarantees

- Confidentiality: a `.pqv` file is encrypted with AES-256-GCM under a fresh
  32-byte file key. The file key comes from HKDF-SHA256 over an X25519 shared
  secret and an ML-KEM-768 shared secret. An attacker who breaks only one of the
  two key exchanges does not get the file key.
- Freshness: every file gets a new ephemeral X25519 key and a new ML-KEM
  encapsulation.
- Integrity: every chunk is authenticated with AES-256-GCM and a nonce that
  binds the chunk counter and the final-chunk flag. Reordering, duplicating,
  truncating, or appending chunks makes decryption fail, as does an empty final
  chunk when the body is not a single empty chunk.
- Authenticity (optional): signed files carry Ed25519 and ML-DSA-65 signatures
  over `SHA512(header || all encrypted chunks)`. Both signatures must verify.
  The header binds the signer ID to the sender `.pub` file.
- Downgrade resistance: a signed file with the signed flag cleared but a
  non-zero signer ID is rejected as malformed. A signed file cannot decrypt
  without `--sender-pub` or `--no-verify`.
- Key protection: `.sec` files use Argon2id (65,536 KiB, 3 iterations, 4 lanes)
  and AES-256-GCM with the full 47-byte parameter header as AAD. When loading,
  parameters above 1,048,576 KiB, iterations outside 1..10, or lanes outside
  1..16 are rejected before Argon2id runs.
- Safe output: plaintext is written to a temporary owner-only file in the
  destination directory. It is moved to the output path only after every tag,
  and both signatures when present, verify. Any failure, including Ctrl+C,
  deletes the temporary file. A killed process or power loss can leave a
  `.pqvault-*.tmp` file in the destination directory. That file can contain
  plaintext, possibly unverified. Owner-only permissions rely on POSIX mode
  bits and are not enforced on Windows.
- Constant memory: encryption, decryption and verification stream the file in
  chunks. The whole input file is never loaded into memory.
- Error handling: malformed, empty, truncated or random input gives a single
  `error:` line and exit code 1, with no traceback.

## Non-goals

- **Compromised machine.** PQ-Vault does not protect against malware, a
  keylogger, a debugger, a user with the same OS account, or an attacker who
  can read process memory or the terminal.
- **Hiding file size or sender/recipient identity.** The `.pqv` file size shows
  the plaintext size (within padding of chunk tags only). The header contains
  the recipient ID, signer ID, flags, and ephemeral public values. Both key
  fingerprints are visible.
- **Forward secrecy if the recipient's long-term key is stolen.** The file key
  comes from the recipient's long-term X25519 and ML-KEM private keys. An
  attacker who later obtains the `.sec` file and passphrase can decrypt old
  `.pqv` files, because the header keeps the ephemeral public key and ML-KEM
  ciphertext. Ephemeral keys are fresh per file, but they do not give forward
  secrecy against long-term key compromise.
- **Wiping memory in Python.** Seed bytes, shared secrets, derived keys and
  plaintext chunks live in Python objects. PQ-Vault cannot reliably erase them
  from RAM, swap or crash dumps.
- **Audit.** PQ-Vault has not been audited. The hybrid combiner is custom: it
  is X25519 + ML-KEM-768 with `ikm = ss_pq || ss_x` and an HKDF-SHA256 info
  string bound to the header and recipient keys. It differs from the IETF X-Wing
  KEM, which uses X25519 + ML-KEM-768 with a different combiner, labels and key
  format. Do not assume X-Wing test vectors or proofs apply to this construction.
- **Protecting passphrases in the environment.** If `PQVAULT_PASSPHRASE` is set,
  other processes of the same user may read it, and shells or CI logs may keep
  it. The variable exists for tests and automation only.
- **Metadata confidentiality and anonymity.** Do not use PQ-Vault when hiding
  who sent a file, who received it, or how large it is matters.
- **Protecting against a malicious recipient or sender.** A recipient can share
  decrypted files. A sender can sign a file with any key they hold.
