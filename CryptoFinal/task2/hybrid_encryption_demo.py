#!/usr/bin/env python3
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
import os
import hashlib

print("=== Hybrid Encryption Demo: Alice → Bob ===\n")

# Step 1: Bob generates RSA-2048 key pair
print("1. Bob generates RSA-2048 key pair...")
bob_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
bob_public_key = bob_private_key.public_key()

# Save keys
with open("public.pem", "wb") as f:
    f.write(bob_public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))

with open("private.pem", "wb") as f:
    f.write(bob_private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))
print("   → public.pem and private.pem created")

# Step 2: Alice reads her message
with open("alice_message.txt", "rb") as f:
    plaintext = f.read()

# Compute original SHA-256 hash
original_hash = hashlib.sha256(plaintext).hexdigest()
print(f"Original SHA-256: {original_hash}")

# Step 3: Alice generates AES-256 key + IV
aes_key = os.urandom(32)   # 256-bit key
iv = os.urandom(16)        # 128-bit IV
print("2. Alice generates random AES-256 key and IV")

# Step 4: Alice encrypts message with AES-256-CBC
padder = sym_padding.PKCS7(128).padder()
padded_data = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()

# Save encrypted file: IV (16) + ciphertext
with open("encrypted_file.bin", "wb") as f:
    f.write(iv + ciphertext)
print("   → encrypted_file.bin created")

# Step 5: Alice encrypts AES key with Bob's public key
encrypted_aes_key = bob_public_key.encrypt(
    aes_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
with open("aes_key_encrypted.bin", "wb") as f:
    f.write(encrypted_aes_key)
print("   → aes_key_encrypted.bin created")

# Step 6: Bob decrypts the AES key
print("\n3. Bob decrypts the AES key using his private key...")
with open("private.pem", "rb") as f:
    bob_private_key = serialization.load_pem_private_key(f.read(), password=None)

with open("aes_key_encrypted.bin", "rb") as f:
    enc_key = f.read()

recovered_aes_key = bob_private_key.decrypt(
    enc_key,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

# Step 7: Bob decrypts the message
with open("encrypted_file.bin", "rb") as f:
    data = f.read()
    iv = data[:16]
    ciphertext = data[16:]

cipher = Cipher(algorithms.AES(recovered_aes_key), modes.CBC(iv))
decryptor = cipher.decryptor()
padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

unpadder = sym_padding.PKCS7(128).unpadder()
recovered_plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

with open("decrypted_message.txt", "wb") as f:
    f.write(recovered_plaintext)

# Step 8: Integrity check with SHA-256
recovered_hash = hashlib.sha256(recovered_plaintext).hexdigest()
print(f"Recovered SHA-256: {recovered_hash}")

if original_hash == recovered_hash:
    print("INTEGRITY VERIFIED - Hashes match!")
else:
    print("INTEGRITY CHECK FAILED!")

print("\nAll files generated successfully!")
print("Deliverables: alice_message.txt, encrypted_file.bin, aes_key_encrypted.bin,")
print("              decrypted_message.txt, public.pem, private.pem, README.md")
