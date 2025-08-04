# src/hr_to_seller.py
import sys
sys.stdout.reconfigure(encoding='utf-8')

from signer import verify_signature
from encrypt_aes import aes_encrypt_file
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes

# Paths
signed_contract_path = "docs/contract_signed_by_buyer.txt"
buyer_signature_path = "docs/signature_buyer.bin"
buyer_public_key_path = "keys/buyer_public.pem"

seller_public_key_path = "keys/seller_public.pem"

enc_contract_path = "docs/final_encrypted_contract_for_seller.bin"
enc_aes_key_path = "docs/final_encrypted_aes_key_for_seller.bin"


def encrypt_aes_key_rsa(aes_key, receiver_public_key_path):
    with open(receiver_public_key_path, 'rb') as key_file:
        public_key = RSA.import_key(key_file.read())
    cipher_rsa = PKCS1_OAEP.new(public_key)
    encrypted_key = cipher_rsa.encrypt(aes_key)
    return encrypted_key


if __name__ == "__main__":
    # 1. Verify Buyer’s Signature
    with open(buyer_signature_path, "rb") as sig_file:
        buyer_signature = sig_file.read()

    is_valid = verify_signature(signed_contract_path, buyer_signature, buyer_public_key_path)
    print("✅ Buyer’s signature verification:", "Valid" if is_valid else "Invalid")

    if not is_valid:
        print("❌ Stopping: Buyer's signature is invalid.")
        exit()

    # 2. AES-encrypt the contract
    aes_key = get_random_bytes(16)
    nonce, tag, ciphertext = aes_encrypt_file(signed_contract_path, aes_key)

    with open(enc_contract_path, "wb") as f:
        f.write(nonce + tag + ciphertext)
    print("✅ Signed contract encrypted using AES.")

    # 3. Encrypt the AES key with Seller’s Public RSA Key
    encrypted_aes_key = encrypt_aes_key_rsa(aes_key, seller_public_key_path)
    with open(enc_aes_key_path, "wb") as f:
        f.write(encrypted_aes_key)
    print("✅ AES key encrypted with Seller’s RSA public key.")

    print("\n📦 Final files ready to be sent to Seller:")
    print(f"   - {enc_contract_path}")
    print(f"   - {enc_aes_key_path}")
    print(f"   - {buyer_signature_path}")
    print(f"   - {buyer_public_key_path} (optional)")
