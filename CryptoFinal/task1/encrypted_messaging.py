from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding
import os

# User A: Generate RSA key pair
print("User A: Generating RSA key pair...")
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

# Serialize public key
pem_public = public_key.public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)
with open("public_key.pem", "wb") as f:
    f.write(pem_public)
print("Public key saved as public_key.pem")

# Serialize private key (keep secure!)
pem_private = private_key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.NoEncryption())
with open("private_key.pem", "wb") as f:
    f.write(pem_private)

# User B: Encrypt message
print("\nUser B: Reading secret message...")
with open("message.txt", "rb") as f:
    plaintext = f.read()

# Generate AES-256 key and IV
aes_key = os.urandom(32)
iv = os.urandom(16)

# AES-256-CBC encryption with padding
padder = sym_padding.PKCS7(algorithms.AES.block_size).padder()
padded_data = padder.update(plaintext) + padder.finalize()

cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
encryptor = cipher.encryptor()
ciphertext = encryptor.update(padded_data) + encryptor.finalize()

# Save encrypted message (IV + ciphertext)
with open("encrypted_message.bin", "wb") as f:
    f.write(iv + ciphertext)
print("Encrypted message saved as encrypted_message.bin")

# Encrypt AES key with RSA
with open("public_key.pem", "rb") as f:
    recipient_public_key = serialization.load_pem_public_key(f.read())

encrypted_aes_key = recipient_public_key.encrypt(aes_key, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

with open("aes_key_encrypted.bin", "wb") as f:
    f.write(encrypted_aes_key)
print("Encrypted AES key saved as aes_key_encrypted.bin")

# User A: Decrypt
print("\nUser A: Decrypting...")

# Load private key
with open("private_key.pem", "rb") as f:
    private_key_a = serialization.load_pem_private_key(f.read(), password=None)

# Decrypt AES key
with open("aes_key_encrypted.bin", "rb") as f:
    encrypted_key_data = f.read()

decrypted_aes_key = private_key_a.decrypt(encrypted_key_data, padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))

# Decrypt message
with open("encrypted_message.bin", "rb") as f:
    file_data = f.read()
    iv = file_data[:16]
    ciphertext = file_data[16:]

cipher = Cipher(algorithms.AES(decrypted_aes_key), modes.CBC(iv))
decryptor = cipher.decryptor()
padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

unpadder = sym_padding.PKCS7(algorithms.AES.block_size).unpadder()
recovered_plaintext = unpadder.update(padded_plaintext) + unpadder.finalize()

# Save decrypted message
with open("decrypted_message.txt", "wb") as f:
    f.write(recovered_plaintext)
print("Decryption successful! Original message recovered in decrypted_message.txt")

# Verify match
with open("message.txt", "rb") as f:
    original = f.read()
print("Match with original:", original == recovered_plaintext)
