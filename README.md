# Java Cryptography Assignment (Java 17)

## Problem 1: RSA key pair generation

Generates a 2048-bit RSA key pair as PEM files:

- `private_key.pem` — PKCS#8 private key
- `public_key.pem` — X.509 public key

```sh
javac RsaKeyPairGenerator.java
java RsaKeyPairGenerator [output-directory]
```

Existing key files are not overwritten. Keep private keys confidential outside
of a test or assignment submission.

## Problem 2: SHA-256 file hash

Prints the lowercase hexadecimal SHA-256 digest of a file:

```sh
javac Sha256FileHash.java
java Sha256FileHash /path/to/file
```

## Problems 3 and 4: RSA file encryption and decryption

RSA is used to encrypt a randomly generated AES-256 key, and AES-256-GCM
encrypts the file contents. This hybrid design supports files larger than the
RSA key can encrypt directly and detects corrupted or modified ciphertext.
The encrypted file contains the wrapped AES key, nonce, and ciphertext.

```sh
javac RsaFileCrypto.java
java RsaFileCrypto encrypt original-file public_key.pem encrypted-file
java RsaFileCrypto decrypt encrypted-file private_key.pem decrypted-file
```

Generate the key pair first with Problem 1. Encryption and decryption do not
overwrite existing output files. After decryption, compare `decrypted-file`
with `original-file` to verify they are identical. A private key submitted for
an assignment should be a test key, never a production key.
