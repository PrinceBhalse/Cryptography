import sys
sys.stdout.reconfigure(encoding='utf-8')

from encrypt_aes import aes_encrypt_file, aes_decrypt_file
from signer import verify_signature
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Random import get_random_bytes
import os

# Paths
hr_private_key = "keys/hr_private.pem"
buyer_public_key = "keys/buyer_public.pem"
seller_public_key = "keys/seller_public.pem"

enc_contract_from_seller = "docs/encrypted_contract.bin"
enc_aes_key_from_seller = "docs/encrypted_aes_key.bin"
seller_signature_path = "docs/signature_seller.bin"
original_contract_temp = "docs/decrypted_contract.txt"

enc_contract_for_buyer = "docs/encrypted_contract_for_buyer.bin"
enc_aes_key_for_buyer = "docs/encrypted_aes_key_for_buyer.bin"


def decrypt_aes_key(enc_key_path, private_key_path):
    with open(enc_key_path, "rb") as f:
        encrypted_key = f.read()
    with open(private_key_path, "rb") as key_file:
        private_key = RSA.import_key(key_file.read())
    cipher_rsa = PKCS1_OAEP.new(private_key)
    return cipher_rsa.decrypt(encrypted_key)


if __name__ == "__main__":
    # 1. Decrypt AES key received from Seller
    aes_key = decrypt_aes_key(enc_aes_key_from_seller, hr_private_key)

    # 2. Read encrypted contract and split nonce, tag, ciphertext
    with open(enc_contract_from_seller, "rb") as f:
        data = f.read()
    nonce, tag, ciphertext = data[:16], data[16:32], data[32:]

    # 3. Decrypt the contract
    contract_plaintext = aes_decrypt_file(nonce, tag, ciphertext, aes_key)
    with open(original_contract_temp, "wb") as f:
        f.write(contract_plaintext)
    print("✅ H&R decrypted the contract from Seller.")

    # 4. Verify Seller's Signature
    with open(seller_signature_path, "rb") as f:
        signature = f.read()
    is_valid = verify_signature(original_contract_temp, signature, seller_public_key)
    print("✅ Seller’s signature verification:", "Valid" if is_valid else "Invalid")

    if not is_valid:
        print("❌ Stopping: Seller’s signature is invalid.")
        exit()

    # 5. Encrypt the contract for Buyer (AES + RSA)
    buyer_aes_key = get_random_bytes(16)
    nonce2, tag2, enc_buyer_data = aes_encrypt_file(original_contract_temp, buyer_aes_key)
    with open(enc_contract_for_buyer, "wb") as f:
        f.write(nonce2 + tag2 + enc_buyer_data)
    print("✅ Contract encrypted for Buyer using AES.")

    with open(buyer_public_key, "rb") as f:
        buyer_key = RSA.import_key(f.read())
    cipher_rsa = PKCS1_OAEP.new(buyer_key)
    encrypted_buyer_aes_key = cipher_rsa.encrypt(buyer_aes_key)
    with open(enc_aes_key_for_buyer, "wb") as f:
        f.write(encrypted_buyer_aes_key)
    print("✅ AES key encrypted with Buyer’s RSA public key.")

    print("\n📦 Files ready to be sent to Buyer:")
    print(f"   - {enc_contract_for_buyer}")
    print(f"   - {enc_aes_key_for_buyer}")
    print(f"   - {seller_signature_path} (unchanged)")
    print(f"   - {seller_public_key} (if Buyer needs it)")
