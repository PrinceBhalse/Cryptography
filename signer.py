from Crypto.PublicKey import RSA
from Crypto.Hash import SHA256
from Crypto.Signature import pkcs1_15


def sign_file(file_path, private_key_path):
    with open(file_path, "rb") as f:
        data = f.read()

    h = SHA256.new(data)

    with open(private_key_path, "rb") as key_file:
        private_key = RSA.import_key(key_file.read())

    signature = pkcs1_15.new(private_key).sign(h)
    return signature


def verify_signature(file_path, signature, public_key_path):
    with open(file_path, "rb") as f:
        data = f.read()

    h = SHA256.new(data)

    with open(public_key_path, "rb") as key_file:
        public_key = RSA.import_key(key_file.read())

    try:
        pkcs1_15.new(public_key).verify(h, signature)
        return True
    except(ValueError, TypeError):
        return False
