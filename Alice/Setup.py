import hashlib
import os
import random

DH_BITS = 256  # size of q; p = 2q+1 ends up DH_BITS bits long
SETUP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "setup.txt")


def is_probable_prime(n, k=20):
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47):
        if n % small == 0:
            return n == small

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_dh_params(bits=DH_BITS):
    # Find a safe prime p = 2q + 1 (both p and q prime) so that g=2 generates
    # a large subgroup of order q. p % 8 == 7 guarantees 2 is in that subgroup.
    while True:
        q = random.getrandbits(bits - 1) | (1 << (bits - 2)) | 1
        if not is_probable_prime(q):
            continue
        p = 2 * q + 1
        if p % 8 == 7 and is_probable_prime(p):
            return p, 2


def main():
    try:
        while True:
            password = input("Enter password: ")
            if len(password) < 6 or not password.isalnum():
                print("Password must contain at least 6 alphanumeric characters")
                continue

            confirm = input("Confirm password: ")
            if confirm != password:
                print("Passwords do not match")
                continue

            break

        print("\nGenerating Diffie-Hellman parameters...")
        p, g = generate_dh_params()

        h_pw = hashlib.sha1(password.encode()).hexdigest()

        with open(SETUP_FILE, "w") as f:
            f.write(f"{p}\n{g}\n{h_pw}\n")

        print("\nHost Setup Completed")
    except Exception as e:
        print(e)


if __name__ == "__main__":
    main()
