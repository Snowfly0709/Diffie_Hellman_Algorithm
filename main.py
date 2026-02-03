import secrets
import time


class DiffieHellman:
    def __init__(self, p, g=2):
        self.p = p
        self.g = g
        self.private_key = None
        self.public_key = None
        self.shared_secret = None

    def generate_private_key(self):
        self.private_key = secrets.randbelow(self.p - 2) + 2
        return self.private_key

    def generate_public_key(self):
        if self.private_key is None:
            raise ValueError("Private key not generated. Generate private key first.")
        self.public_key = mod_exp(self.g, self.private_key, self.p)
        return self.public_key

    def compute_shared_secret(self, other_public_key):
        if self.private_key is None:
            raise ValueError("Private key not generated. Generate private key first.")
        self.shared_secret = mod_exp(other_public_key, self.private_key, self.p)
        return self.shared_secret

    def hash_shared_secret(self):
        if self.shared_secret is None:
            raise ValueError("Shared secret not computed. Compute shared secret first.")
        # Example: simple hash using built-in hash function (not cryptographically secure)
        return hash(self.shared_secret)


def mod_exp(base, exponent, modulus):
    if modulus == 1:
        return 0
    result = 1
    base = base % modulus
    while exponent > 0:
        if exponent % 2 == 1:
            result = (result * base) % modulus
        exponent = exponent // 2
        base = (base * base) % modulus
    return result


def miller_rabin_test(n, k=40):
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)

        if x == 1 or x == n - 1:
            continue

        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False

    return True


def generate_large_prime(length_bit, k=40):
    def generate_secure_randomnumber(length_bit):
        num_bytes = (length_bit + 7) // 8
        random_bytes = secrets.token_bytes(num_bytes)
        candidate = int.from_bytes(random_bytes, byteorder='big')

        mask = (1 << (length_bit - 1)) - 1
        candidate &= mask
        candidate |= (1 << (length_bit - 1)) | 1

        return candidate

    while True:
        candidate = generate_secure_randomnumber(length_bit)
        if miller_rabin_test(candidate, k):
            return candidate


def main():
    # timer start
    start_time = time.time()
    print("Generating shared prime p...")
    shared_prime = generate_large_prime(2048)
    shared_generator = 2

    print(f"{shared_prime.bit_length()}-bits shared Prime p: {shared_prime}")
    print(f"Shared Generator g: {shared_generator}\n")

    # Alice
    alice = DiffieHellman(p=shared_prime, g=shared_generator)
    alice_private_key = alice.generate_private_key()
    alice_public_key = alice.generate_public_key()
    print(f"Alice's Private Key: {alice_private_key}")
    print(f"Alice's Public Key: {alice_public_key}\n")

    # Bob
    bob = DiffieHellman(p=shared_prime, g=shared_generator)
    bob_private_key = bob.generate_private_key()
    bob_public_key = bob.generate_public_key()
    print(f"Bob's Private Key: {bob_private_key}")
    print(f"Bob's Public Key: {bob_public_key}\n")

    # Shared Secret Computation
    alice_shared_secret = alice.compute_shared_secret(bob_public_key)
    alice_shared_secret_hashed = alice.hash_shared_secret()
    bob_shared_secret = bob.compute_shared_secret(alice_public_key)
    bob_shared_secret_hashed = bob.hash_shared_secret()

    print(f"Alice's Shared Secret(hashed): {alice_shared_secret_hashed}")
    print(f"Bob's Shared Secret(hashed): {bob_shared_secret_hashed}")

    # Verify that both shared secrets are the same
    assert alice_shared_secret_hashed == bob_shared_secret_hashed, "Shared secrets do not match!"
    print(f"✓ {alice_shared_secret.bit_length()}-bits shared secrets match! Diffie-Hellman key exchange successful!")
    # timer end
    end_time = time.time()
    print(f"\nExecution Time: {end_time - start_time:.2f} seconds")


if __name__ == "__main__":
    main()
