from Crypto.PublicKey import RSA


def generate_and_save_keys(name):
    keys = RSA.generate(2048)

    private_key = keys.exportKey()
    public_key = keys.public_key().exportKey()

    with open(f"keys/{name}_private.pem", "wb") as prv_file:
        prv_file.write(private_key)

    with open(f"keys/{name}_public.pem", "wb") as pub_file:
        pub_file.write(public_key)

    print(f"Keys generated for {name}")


if __name__ == "__main__":
    generate_and_save_keys("seller")
    generate_and_save_keys("buyer")
    generate_and_save_keys("hr")
