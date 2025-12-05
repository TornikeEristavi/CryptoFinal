# Hybrid Encryption Demo – Alice to Bob

This project demonstrates the classic hybrid encryption protocol we covered in Week 2 (RSA) and Week 4 (AES + hybrid design).  
Alice has a secret message she wants to send to Bob over an insecure channel. Doing pure RSA on the whole file would be painfully slow, and pure AES wouldn’t solve the key-distribution problem — so we combine both.

### What actually happens (step by step)

1. **Bob** creates a 2048-bit RSA key pair and sends the public key (`public.pem`) to Alice (in practice over a secure channel or a PKI).
2. **Alice** writes her secret message into `alice_message.txt`.
3. Alice generates a completely random 256-bit AES key and a random 16-byte IV — this key will be used only for this one message.
4. She encrypts the message with **AES-256-CBC** (with proper PKCS7 padding) and saves the result as `encrypted_file.bin`. The IV is stored at the beginning of the file so Bob will know it later.
5. Alice then takes that fresh AES key and encrypts it with **Bob’s RSA public key** using OAEP padding and SHA-256. The encrypted key is saved as `aes_key_encrypted.bin`.
6. Alice sends Bob two files: `encrypted_file.bin` and `aes_key_encrypted.bin`.
7. **Bob** uses his private key (`private.pem`) to decrypt `aes_key_encrypted.bin` and recover the original AES key.
8. With the AES key and the IV (read from the first 16 bytes of the encrypted file), Bob decrypts the message and writes the plaintext to `decrypted_message.txt`.
9. Finally, we compute the **SHA-256 hash** of both the original and the decrypted file. They match perfectly → integrity verified.

### Why we use hybrid encryption (AES vs RSA)

RSA is fantastic for securely exchanging small pieces of data (like a symmetric key) and for digital signatures, but it’s extremely slow and can only encrypt tiny amounts of data (a few hundred bytes max with a 2048-bit key).  
AES-256, on the other hand, is blazing fast (especially with hardware acceleration), can encrypt gigabytes without breaking a sweat, and is considered extremely secure when the key is truly random and the IV is never reused.

By combining them we get the best of both worlds:  
- RSA gives us secure key exchange without needing a prior shared secret.  
- AES gives us fast, strong encryption of the actual message.

That’s exactly why every modern secure messaging app (Signal, WhatsApp, TLS, etc.) uses this hybrid pattern.

### Files you will see in this folder

- `alice_message.txt` – Alice’s original secret  
- `encrypted_file.bin` – AES-256-CBC encrypted data (IV prepended)  
- `aes_key_encrypted.bin` – The AES key encrypted with Bob’s RSA public key  
- `decrypted_message.txt` – What Bob gets back (identical to the original)  
- `public.pem` & `private.pem` – Bob’s RSA key pair  
- `hybrid_encryption_demo.py` – Single script that does everything

Run the Python script once and all files are generated automatically, including the integrity check that prints “INTEGRITY VERIFIED – Hashes match!”.

That’s it — a clean, textbook implementation of the hybrid encryption protocol with integrity verification. Enjoy!
