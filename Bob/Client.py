import hashlib
import random
import socket

HOST_IP = "127.0.0.1"
HOST_PORT = 5005


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)


def sha1_int(n):
    return hashlib.sha1(str(n).encode()).digest()


def integrity_hash(K, M_bytes):
    return hashlib.sha1(K + M_bytes + K).digest()


def send_message(sock, addr, K, msg):
    M_bytes = msg.encode()
    h = integrity_hash(K, M_bytes)
    payload = M_bytes + b"||" + h.hex().encode()
    sock.sendto(rc4(K, payload), addr)


def receive_message(sock, K):
    data, _ = sock.recvfrom(4096)
    plain = rc4(K, data)
    M_bytes, h_hex = plain.rsplit(b"||", 1)
    if integrity_hash(K, M_bytes).hex().encode() != h_hex:
        raise ValueError("Message integrity check failed")
    return M_bytes.decode()


def chat_loop(sock, host_addr, K):
    # Alice speaks first, then turns alternate; "exit" ends the chat
    # immediately, without waiting on a reply from the other side.
    while True:
        try:
            msg_in = receive_message(sock, K)
        except Exception as e:
            print(f"Message rejected: {e}")
            continue

        print(f"Alice: {msg_in}")
        if msg_in.strip() == "exit":
            break

        msg = input("Bob: ")
        send_message(sock, host_addr, K, msg)
        if msg.strip() == "exit":
            break


def main():
    try:
        password = input("Enter password: ")
        h_pw = hashlib.sha1(password.encode()).digest()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(15)
        host_addr = (HOST_IP, HOST_PORT)

        try:
            # Step 1: Bob -> Alice: "Bob"  (plaintext, just announces the session)
            sock.sendto(b"Bob", host_addr)
            print("B -> A: 'Bob'")

            # Step 2: Alice -> Bob: E(H(PW), p, g, g^a mod p)
            # If our password is wrong, our H(PW) differs from Alice's, so
            # this decrypts to garbage and the parse below raises.
            data, _ = sock.recvfrom(4096)
            p_str, g_str, A_str = rc4(h_pw, data).decode().split("|")
            p, g, A = int(p_str), int(g_str), int(A_str)
            print("A -> B: E(H(PW), p, g, g^a mod p)")

            # Step 3: Bob -> Alice: E(H(PW), g^b mod p)
            b = random.randrange(2, p - 1)
            B = pow(g, b, p)
            sock.sendto(rc4(h_pw, str(B).encode()), host_addr)
            print("B -> A: E(H(PW), g^b mod p)")

            # Shared session key: K = H(g^ab mod p)
            K = sha1_int(pow(A, b, p))

            # Step 4: Alice -> Bob: E(K, NA)
            data, _ = sock.recvfrom(4096)
            NA = int(rc4(K, data).decode())
            print("A -> B: E(K, NA)")

            # Step 5: Bob -> Alice: E(K, NA+1, NB)
            NB = random.getrandbits(64)
            sock.sendto(rc4(K, f"{NA + 1}|{NB}".encode()), host_addr)
            print("B -> A: E(K, NA+1, NB)")

            # Step 6: Alice -> Bob: E(K, NB+1)  OR plaintext "Login Failed"
            data, _ = sock.recvfrom(4096)
            if data == b"Login Failed":
                raise ValueError("Login Failed")
            if int(rc4(K, data).decode()) != NB + 1:
                raise ValueError("Nonce mismatch")
            print("A -> B: E(K, NB+1)")

            print("\nSecure Connection Established\n")
        except Exception:
            print("Login Failed - Incorrect Username or Password")
            return

        sock.settimeout(None)  # chat waits on human input, no deadline
        chat_loop(sock, host_addr, K)

    except Exception as e:
        print(e)


if __name__ == "__main__":
    main()
