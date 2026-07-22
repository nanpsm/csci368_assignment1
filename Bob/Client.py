import hashlib
import queue
import random
import socket
import threading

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


def receiver_thread(sock, K, msg_queue, stop_event, awaiting_input):
    # Only this background thread touches the socket for incoming chat
    # messages; it never touches stdin, so there's no risk of two threads
    # both trying to read the user's next line (input() can't be cancelled
    # once a thread is blocked inside it, so a second input()-reading
    # thread would randomly steal a future line - this design avoids that
    # entirely by keeping input() solely on the main thread).
    #
    # A received message is printed the instant it arrives - not deferred
    # until our own input() call happens to return - so if Alice sends
    # while Bob is still mid-typing, Bob sees it appear immediately instead
    # of only after he finishes and hits Enter.
    sock.settimeout(0.3)
    while not stop_event.is_set():
        try:
            msg = receive_message(sock, K)
        except socket.timeout:
            continue
        except Exception as e:
            print(f"\nMessage rejected: {e}")
            continue
        # "\r\033[K" erases our own still-open "Bob: " prompt line (input()
        # never ends it, since it's waiting on us to type) instead of
        # leaving it behind as an orphaned empty line. If we're
        # mid-input(), also re-print the prompt so whatever we go on to
        # type still visually lands after a fresh "Bob: " label instead of
        # floating unlabeled below the received message.
        print(f"\r\033[KAlice: {msg}")
        if awaiting_input.is_set():
            print("Bob: ", end="", flush=True)
        msg_queue.put(msg)
        if msg.strip() == "exit":
            stop_event.set()
            return


def prompt(awaiting_input):
    awaiting_input.set()
    try:
        return input("Bob: ")
    finally:
        awaiting_input.clear()


def chat_loop(sock, host_addr, K):
    msg_queue = queue.Queue()
    stop_event = threading.Event()
    awaiting_input = threading.Event()
    threading.Thread(
        target=receiver_thread,
        args=(sock, K, msg_queue, stop_event, awaiting_input),
        daemon=True,
    ).start()

    # Either side may send the opening message: type now, and if Alice's
    # message arrives (and gets printed by the receiver thread) before we
    # finish typing ours, we notice that below once our own input() returns.
    msg = prompt(awaiting_input)
    if not msg_queue.empty():
        # Alice's message was already waiting when we finished typing -
        # both sides sent an opening message. We just sent ours (this
        # reply), so it's Alice's turn next, same as the clean case below.
        peer_msg = msg_queue.get()
        send_message(sock, host_addr, K, msg)
        if msg.strip() == "exit" or peer_msg.strip() == "exit":
            stop_event.set()
            return
    else:
        send_message(sock, host_addr, K, msg)
        if msg.strip() == "exit":
            stop_event.set()
            return
    my_turn = False

    while True:
        if my_turn:
            msg = prompt(awaiting_input)
            send_message(sock, host_addr, K, msg)
            if msg.strip() == "exit":
                break
            my_turn = False
        else:
            msg = msg_queue.get()  # already printed by receiver_thread
            if msg.strip() == "exit":
                break
            my_turn = True

    stop_event.set()


def main():
    try:
        while True:
            password = input("Enter password: ")
            if len(password) < 6 or not password.isalnum():
                print("Password must contain at least 6 alphanumeric characters")
                continue
            break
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

        chat_loop(sock, host_addr, K)

    except Exception as e:
        print(e)


if __name__ == "__main__":
    main()
