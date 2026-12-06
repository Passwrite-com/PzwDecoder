# PzwDecoder

A simple, standalone, open-source console decoder for **Passwrite (`.pzw`, envelope v3)** vault files.

## Purpose

This project exists for **transparency and independent recovery**:

* **No backdoors or hidden logic** — the entire decryption implementation lives in a single file, [`Program.cs`](Program.cs), without a GUI, licensing layer, or unnecessary abstractions.
* **No vendor lock-in** — even without the main Passwrite application, you can recover your vault data using this tool or write your own decoder from the specification below.
* **Easy to audit** — the project relies only on standard .NET cryptographic APIs (`AesGcm`, `CryptographicOperations`, `GZipStream`) and one well-known Argon2id library (`Konscious.Security.Cryptography.Argon2`).

---

## How `.pzw` (Version 3) Decryption Works

A `.pzw` file is a plain-text JSON cryptographic envelope. All sensitive vault data is stored exclusively inside `ciphertext`. The remaining fields are non-secret metadata required for key derivation and integrity verification:

```json
{
  "version": 3,
  "kdf": "Argon2id",
  "kdfParams": {
    "memorySizeKb": 65536,
    "iterations": 3,
    "degreeOfParallelism": 4
  },
  "salt": "<Base64, 16 bytes>",
  "nonce": "<Base64, 12 bytes>",
  "tag": "<Base64, 16 bytes>",
  "ciphertext": "<Base64>",
  "secondarySlot": null
}
```

### Step-by-Step Decryption Process

1. **Key Derivation (KDF — Argon2id):**
   From the user's master password (UTF-8 encoded) and the 16-byte `salt`, a **32-byte (256-bit) key** is derived using **Argon2id** with the parameters from `kdfParams` (`memorySizeKb`, `iterations`, `degreeOfParallelism`).

2. **AAD (*Additional Authenticated Data*) Construction:**
   Version `3` binds the KDF metadata and slot role directly to the ciphertext, preventing parameter tampering without invalidating the GCM authentication tag. The AAD is a UTF-8 string formatted as:
   ```text
   passwrite-v3:{role}:{kdf}:{memorySizeKb}:{iterations}:{degreeOfParallelism}:{saltBase64}
   ```
   where `{role}` is `primary` for the main slot or `secondary` for `secondarySlot`.

3. **Authenticated Decryption (AES-256-GCM):**
   * **AES-256-GCM** decrypts `ciphertext` using the derived key, the 12-byte `nonce`, the 16-byte authentication `tag`, and the constructed `AAD`.
   * If the password is incorrect or any byte of the ciphertext or metadata has been altered, GCM tag verification fails (`CryptographicException`) and no plaintext is returned.

4. **Handling `secondarySlot` (Optional Second Slot):**
   * If the primary slot rejects the password and `secondarySlot` is present, the decoder attempts to decrypt `secondarySlot` using its own `salt`, `kdfParams`, `nonce`, `tag`, `ciphertext`, and the `secondary` role.
   * In v3 files, `secondarySlot` may also be a random dummy block so that the file structure does not reveal whether a duress password is configured.

5. **Optional GZip Decompression & JSON Output:**
   * If the decrypted buffer starts with the GZip magic bytes (`0x1F 0x8B`), it is decompressed (enforcing a 64 MiB safety limit).
   * The resulting payload is **UTF-8 JSON** containing the vault's groups and entries.

6. **Memory Cleanup:**
   Sensitive buffers (password bytes, derived key, decrypted plaintext) are wiped in `finally` blocks using `CryptographicOperations.ZeroMemory`.

---

## Requirements & Running from Source

Requires [.NET 10 SDK](https://dotnet.microsoft.com/download).

```bash
git clone https://github.com/<your-username>/PzwDecoder.git
cd PzwDecoder
dotnet run
```

The program prompts for:
1. the path to the `.pzw` file (or you can pass it as a CLI argument: `dotnet run -- "C:\path\to\vault.pzw"`),
2. the Master Password (masked input in interactive terminals).

Once decrypted, the vault JSON is printed to standard output (`stdout`).

> **Security note:** This tool prints **plaintext passwords** to `stdout`. Run it only in a trusted environment and clear your terminal buffer/history afterward if needed.
