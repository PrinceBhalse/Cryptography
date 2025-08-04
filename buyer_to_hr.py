# src/buyer_to_hr.py
import sys
sys.stdout.reconfigure(encoding='utf-8')

from encrypt_aes import aes_decrypt_file, aes_encrypt_file
from signer import sign_file, verify_signature
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
import os

# Input from H&R
enc_contract_path = "docs/encrypted_contract_for_buyer.bin"
enc_aes_key_path = "docs/encrypted_aes_key_for_buyer.bin"
seller_signature_path = "docs/signature_seller.bin"
seller_public_key_path = "keys/seller_public.pem"

# Buyer's keys
buyer_private_key_path = "keys/buyer_private.pem"
hr_public_key_path = "keys/hr_public.pem"

# Output paths
decrypted_contract_path = "docs/contract_decrypted_by_buyer.txt"
signed_contract_path = "docs/contract_signed_by_buyer.txt"
buyer_signature_path = "docs/signature_buyer.bin"
enc_signed_contract_path = "docs/encrypted_contract_from_buyer.bin"
enc_aes_key_to_hr_path = "docs/encrypted_aes_key_for_hr_from_buyer.bin"

def decrypt_aes_key(enc_key_path, private_key_path):
    with open(enc_key_path, "rb") as f:
        encrypted_key = f.read()
    with open(private_key_path, "rb") as f:
        private_key = RSA.import_key(f.read())
    cipher_rsa = PKCS1_OAEP.new(private_key)
    return cipher_rsa.decrypt(encrypted_key)

def encrypt_aes_key(aes_key, public_key_path):
    with open(public_key_path, "rb") as f:
        public_key = RSA.import_key(f.read())
    cipher_rsa = PKCS1_OAEP.new(public_key)
    return cipher_rsa.encrypt(aes_key)

if __name__ == "__main__":
    os.makedirs("docs", exist_ok=True)

    # 1. Decrypt AES key from H&R
    aes_key = decrypt_aes_key(enc_aes_key_path, buyer_private_key_path)

    # 2. Decrypt the contract using AES
    with open(enc_contract_path, "rb") as f:
        blob = f.read()
    nonce, tag, ciphertext = blob[:16], blob[16:32], blob[32:]
    contract_plaintext = aes_decrypt_file(nonce, tag, ciphertext, aes_key)

    with open(decrypted_contract_path, "wb") as f:
        f.write(contract_plaintext)
    print("✅ Buyer decrypted the contract.")

    # 3. Verify Seller's Signature
    with open(seller_signature_path, "rb") as f:
        signature = f.read()
    is_valid = verify_signature(decrypted_contract_path, signature, seller_public_key_path)
    print("✅ Seller's signature is", "Valid" if is_valid else "Invalid")

    if not is_valid:
        print("❌ Buyer rejected contract due to invalid seller signature.")
        exit()

    # 4. Sign the contract
    with open(signed_contract_path, "wb") as f:
        f.write(contract_plaintext)  # Save to new file
    buyer_signature = sign_file(signed_contract_path, buyer_private_key_path)
    with open(buyer_signature_path, "wb") as f:
        f.write(buyer_signature)
    print("✅ Buyer signed the contract.")

    # 5. Encrypt the signed contract with AES
    aes_key2 = get_random_bytes(16)
    nonce2, tag2, ciphertext2 = aes_encrypt_file(signed_contract_path, aes_key2)
    with open(enc_signed_contract_path, "wb") as f:
        f.write(nonce2 + tag2 + ciphertext2)
    print("✅ Buyer AES-encrypted the signed contract.")

    # 6. Encrypt AES key with H&R’s public key
    encrypted_aes_key2 = encrypt_aes_key(aes_key2, hr_public_key_path)
    with open(enc_aes_key_to_hr_path, "wb") as f:
        f.write(encrypted_aes_key2)
    print("✅ Buyer RSA-encrypted AES key for H&R.")

    print("\n📦 Files ready to send to H&R:")
    print(f"   - {enc_signed_contract_path} → Encrypted Signed Contract")
    print(f"   - {enc_aes_key_to_hr_path} → Encrypted AES Key for H&R")
    print(f"   - {buyer_signature_path} → Digital Signature")
