from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

# AES=Advanced Encryption Standards
# Symmetric Key Cryptography
# Here we are only doing Encryption-Decryption using Symmentric Key


def aes_encrypt_file(input_file, key):
    cipher = AES.new(key, AES.MODE_EAX)
    with open(input_file, "rb") as f:
        plaintext = f.read()

    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, tag, ciphertext


def aes_decrypt_file(nonce, tag, ciphertext, key):
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext
