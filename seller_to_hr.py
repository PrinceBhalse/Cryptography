import sys
sys.stdout.reconfigure(encoding='utf-8')

from encrypt_aes import aes_encrypt_file
from signer import sign_file
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
import os


# Paths
contract_path = "docs/contract.txt"
seller_private_key = "keys/seller_private.pem"
hr_public_key = "keys/hr_public.pem"

# Output paths
enc_contract_path = "docs/encrypted_contract.bin"
enc_aes_key_path = "docs/encrypted_aes_key.bin"
signature_path = "docs/signature_seller.bin"


def encrypt_aes_key(aes_key, receiver_public_key_path):
    with open(receiver_public_key_path, "rb") as key_file:
        public_key = RSA.import_key(key_file.read())

    cipher_rsa = PKCS1_OAEP.new(public_key)
    encrypted_key = cipher_rsa.encrypt(aes_key)
    return encrypted_key


if __name__ == "__main__":
    os.makedirs("docs", exist_ok=True)

    # 1. Sign the contract
    signature = sign_file(contract_path, seller_private_key)
    with open(signature_path, "wb") as sig_file:
        sig_file.write(signature)
    print("✅ Contract signed by Seller.")

    # 2. Encrypt the contract using AES
    aes_key = get_random_bytes(16)  # AES-128
    nonce, tag, ciphertext = aes_encrypt_file(contract_path, aes_key)

    with open(enc_contract_path, "wb") as out_file:
        out_file.write(nonce + tag + ciphertext)
    print("✅ Contract encrypted using AES.")

    # 3. Encrypt AES key using H&R’s public key
    encrypted_aes_key = encrypt_aes_key(aes_key, hr_public_key)
    with open(enc_aes_key_path, "wb") as key_file:
        key_file.write(encrypted_aes_key)
    print("✅ AES key encrypted with H&R’s RSA public key.")

    print("\n📦 Files ready to be sent to H&R:")
    print(f"   - {enc_contract_path}")
    print(f"   - {enc_aes_key_path}")
    print(f"   - {signature_path}")