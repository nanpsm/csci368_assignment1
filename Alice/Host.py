import hashlib
import os
import queue
import random
import socket
import threading

HOST_IP = "127.0.0.1"
HOST_PORT = 5005
SETUP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "setup.txt")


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


def receiver_thread(sock, K, msg_queue, stop_event, awaiting_input):
    # Only this background thread touches the socket for incoming chat
    # messages; it never touches stdin, so there's no risk of two threads
    # both trying to read the user's next line (input() can't be cancelled
    # once a thread is blocked inside it, so a second input()-reading
    # thread would randomly steal a future line - this design avoids that
    # entirely by keeping input() solely on the main thread).
    #
    # A received message is printed the instant it arrives - not deferred
    # until our own input() call happens to return - so if Bob sends while
    # Alice is still mid-typing, Alice sees it appear immediately instead
    # of only after she finishes and hits Enter.
    sock.settimeout(0.3)
    while not stop_event.is_set():
        try:
            msg = receive_message(sock, K)
        except socket.timeout:
            continue
        except Exception as e:
            print(f"\nMessage rejected: {e}")
            continue
        # "\r\033[K" erases our own still-open "Alice: " prompt line
        # (input() never ends it, since it's waiting on us to type) instead
        # of leaving it behind as an orphaned empty line. If we're
        # mid-input(), also re-print the prompt so whatever we go on to
        # type still visually lands after a fresh "Alice: " label instead
        # of floating unlabeled below the received message.
        print(f"\r\033[KBob: {msg}")
        if awaiting_input.is_set():
            print("Alice: ", end="", flush=True)
        msg_queue.put(msg)
        if msg.strip() == "exit":
            stop_event.set()
            return


def prompt(awaiting_input):
    awaiting_input.set()
    try:
        return input("Alice: ")
    finally:
        awaiting_input.clear()


def chat_loop(sock, bob_addr, K):
    msg_queue = queue.Queue()
    stop_event = threading.Event()
    awaiting_input = threading.Event()
    threading.Thread(
        target=receiver_thread,
        args=(sock, K, msg_queue, stop_event, awaiting_input),
        daemon=True,
    ).start()

    # Either side may send the opening message: type now, and if Bob's
    # message arrives (and gets printed by the receiver thread) before we
    # finish typing ours, we notice that below once our own input() returns.
    msg = prompt(awaiting_input)
    if not msg_queue.empty():
        # Bob's message was already waiting when we finished typing - both
        # sides sent an opening message. We just sent ours (this reply), so
        # it's Bob's turn next, same as the clean case below.
        peer_msg = msg_queue.get()
        send_message(sock, bob_addr, K, msg)
        if msg.strip() == "exit" or peer_msg.strip() == "exit":
            stop_event.set()
            return
    else:
        send_message(sock, bob_addr, K, msg)
        if msg.strip() == "exit":
            stop_event.set()
            return
    my_turn = False

    while True:
        if my_turn:
            msg = prompt(awaiting_input)
            send_message(sock, bob_addr, K, msg)
            if msg.strip() == "exit":
                break
            my_turn = False
        else:
            msg = msg_queue.get()  # already printed by receiver_thread
            if msg.strip() == "exit":
                break
            my_turn = True

    stop_event.set()


def load_setup():
    with open(SETUP_FILE) as f:
        p = int(f.readline())
        g = int(f.readline())
        h_pw_hex = f.readline().strip()
    return p, g, bytes.fromhex(h_pw_hex)


def main():
    try:
        p, g, h_pw = load_setup()

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((HOST_IP, HOST_PORT))
        print(f"Listening on {HOST_IP}:{HOST_PORT}...\n")

        # Step 1: Bob -> Alice: "Bob"  (plaintext, just announces the session)
        data, bob_addr = sock.recvfrom(4096)

        if data != b"Bob":
            sock.sendto(b"Login Failed", bob_addr)
            print("Invalid connection request")
            return

        print("B -> A: 'Bob'")

        # If Bob's password is wrong he may bail out on his own decode error
        # (see Step 3 below) without ever replying, so bound how long we wait.
        sock.settimeout(15)

        try:
            # Step 2: Alice -> Bob: E(H(PW), p, g, g^a mod p)
            a = random.randrange(2, p - 1)
            A = pow(g, a, p)
            payload = f"{p}|{g}|{A}".encode()
            sock.sendto(rc4(h_pw, payload), bob_addr)
            print("A -> B: E(H(PW), p, g, g^a mod p)")

            # Step 3: Bob -> Alice: E(H(PW), g^b mod p)
            # If Bob's password is wrong, his H(PW) differs from ours, so
            # decrypting with our H(PW) yields garbage here (and downstream).
            data, _ = sock.recvfrom(4096)
            B = int(rc4(h_pw, data).decode())
            print("B -> A: E(H(PW), g^b mod p)")

            # Shared session key: K = H(g^ab mod p)
            K = sha1_int(pow(B, a, p))

            # Step 4: Alice -> Bob: E(K, NA)
            NA = random.getrandbits(64)
            sock.sendto(rc4(K, str(NA).encode()), bob_addr)
            print("A -> B: E(K, NA)")

            # Step 5: Bob -> Alice: E(K, NA+1, NB)
            # A wrong-password-derived K will make this decrypt to garbage,
            # so the nonce check below is what actually catches a bad login.
            data, _ = sock.recvfrom(4096)
            na_plus1, NB = rc4(K, data).decode().split("|")
            if int(na_plus1) != NA + 1:
                raise ValueError("Nonce mismatch")
            NB = int(NB)
            print("B -> A: E(K, NA+1, NB)")

            # Step 6: Alice -> Bob: E(K, NB+1)  (success case)
            sock.sendto(rc4(K, str(NB + 1).encode()), bob_addr)
            print("A -> B: E(K, NB+1)")

            print("\nSecure Connection Established\n")
        except Exception:
            # Step 6 (failure case): Alice -> Bob: "Login Failed"
            sock.sendto(b"Login Failed", bob_addr)
            print("Login Failed - Incorrect Username or Password")
            return

        chat_loop(sock, bob_addr, K)

    except Exception as e:
        print(e)


if __name__ == "__main__":
    main()
