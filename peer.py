# peer.py
import socket
import threading
import time
import os
import datetime
from rsa_utils import generate_keys, encrypt, decrypt, text_to_number, number_to_text, generate_symmetric_key, aes_encrypt, aes_decrypt, get_sha256_hash, sign_hash, verify_signature
from config import THIRD_PARTY_HOST, THIRD_PARTY_PORT, DELIMITER, END_MARKER, RSA_KEY_SIZE, SYMMETRIC_KEY_SIZE
from logger_utils import log_sender_output, log_receiver_output

class Peer:
    def __init__(self):
        self.identity = None
        self.my_port = None
        self.private_key = None
        self.public_key = None
        self.keyring = {}
        # Use a dictionary to store symmetric keys per peer
        self.symmetric_keys = {}
        self.last_key_exchange_time = {}
        self.session_timeout_seconds = 600 # Increased timeout
        self.running = True

    def run(self):
        self.identity = input("Enter your identity (e.g., alice): ").strip()
        temp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        temp_socket.bind(('', 0))
        self.my_port = temp_socket.getsockname()[1]
        temp_socket.close()
        print(f"Starting peer '{self.identity}' on port {self.my_port}")
        threading.Thread(target=self.start_listening, daemon=True).start()
        print("[Peer] Generating RSA keys (this may take a moment for 2048-bit keys)...")
        self.public_key, self.private_key = generate_keys(RSA_KEY_SIZE)
        print(f"[Peer] Generated keys.")
        
        while True:
            print("\n--- Peer Menu ---")
            print("1. Register with Third Party")
            print("2. Send Message to Another Peer")
            print("3. Exit")
            choice = input("Enter your choice (1-3): ").strip()
            if choice == '1':
                self.register_with_third_party()
            elif choice == '2':
                self.send_message()
            elif choice == '3':
                print("[Peer] Exiting.")
                self.running = False
                break
            else:
                print("[Peer] Invalid choice.")

    def register_with_third_party(self):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((THIRD_PARTY_HOST, THIRD_PARTY_PORT))
                e, n = self.public_key
                message = f"REGISTER{DELIMITER}{self.identity}{DELIMITER}{e}{DELIMITER}{n}{DELIMITER}{self.my_port}{END_MARKER}"
                s.sendall(message.encode())
                response = s.recv(4096).decode().rstrip(END_MARKER)
                if response.startswith("ACK"):
                    print("[Peer] Successfully registered with Third Party.")
                else:
                    print(f"[Peer] Registration failed: {response}")
        except Exception as e:
            print(f"[Peer] Error during registration: {e}")

    def get_key_from_tpe(self, target_identity):
        if target_identity in self.keyring:
            return self.keyring[target_identity]
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((THIRD_PARTY_HOST, THIRD_PARTY_PORT))
                message = f"LOOKUP{DELIMITER}{target_identity}{END_MARKER}"
                s.sendall(message.encode())
                response = s.recv(4096).decode().rstrip(END_MARKER)
                if not response.startswith("LOOKUP_RESPONSE"):
                    print(f"[Peer] Failed to get key for {target_identity}: {response}")
                    return None, None
                parts = response.split(DELIMITER)
                pub_key = (int(parts[1]), int(parts[2]))
                port = int(parts[3])
                self.keyring[target_identity] = (pub_key, port)
                return pub_key, port
        except Exception as e:
            print(f"[Peer] Error during key lookup for {target_identity}: {e}")
            return None, None

    def send_message(self):
        receiver_identity = input("[Peer] Enter receiver's identity: ").strip()
        receiver_pub_key, receiver_port = self.get_key_from_tpe(receiver_identity)
        if not receiver_pub_key: return

        message_content = input("[Peer] Enter the message to send: ")

        try:
            # Establish connection
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.connect((THIRD_PARTY_HOST, receiver_port))
                
                # Handshake: Exchange symmetric key if one doesn't exist for this receiver
                symmetric_key = self.symmetric_keys.get(receiver_identity)
                if symmetric_key is None:
                    print(f"[Peer] No session key for {receiver_identity}. Performing handshake...")
                    symmetric_key = generate_symmetric_key(SYMMETRIC_KEY_SIZE)
                    self.symmetric_keys[receiver_identity] = symmetric_key
                    
                    sym_key_num = text_to_number(symmetric_key, 95)
                    encrypted_sym_key_num = encrypt(sym_key_num, receiver_pub_key[0], receiver_pub_key[1])
                    
                    # Send KEY message with sender's identity
                    key_message = f"KEY{DELIMITER}{self.identity}{DELIMITER}{encrypted_sym_key_num}{END_MARKER}"
                    s.sendall(key_message.encode())
                    print(f"[Peer] Sent new symmetric key to {receiver_identity}.")
                    # Wait for a moment for the receiver to process the key
                    time.sleep(0.5)

                # 1. Compute SHA-256 hash (MAC) of the message
                msg_hash = get_sha256_hash(message_content)

                # 2. Sign the MAC with the sender's private key
                signed_mac = sign_hash(msg_hash, self.private_key)

                # 3. Create the payload
                payload = f"{message_content}{DELIMITER}{signed_mac}"

                # 4. Encrypt the payload with AES
                encrypted_payload = aes_encrypt(payload, symmetric_key)
                
                # 5. Send the encrypted payload
                # Include sender identity so receiver knows who it is
                msg_message = f"MSG{DELIMITER}{self.identity}{DELIMITER}{encrypted_payload}{END_MARKER}"
                s.sendall(msg_message.encode())
                print(f"[Peer] Sent encrypted message to {receiver_identity}.")

                # Log the sender's output
                log_sender_output(self.identity, receiver_identity, message_content, msg_hash, signed_mac, symmetric_key, encrypted_payload)

        except Exception as e:
            print(f"[Peer] Error sending message: {e}")

    def start_listening(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((THIRD_PARTY_HOST, self.my_port))
        server_socket.listen()
        print(f"[Peer] Listening for messages on port {self.my_port}")
        while self.running:
            try:
                conn, addr = server_socket.accept()
                threading.Thread(target=self.handle_connection, args=(conn,), daemon=True).start()
            except Exception:
                if self.running: print("[Peer] Listening socket error.")
        server_socket.close()

    def handle_connection(self, conn):
        try:
            with conn:
                data = conn.recv(8192).decode()
                command, *parts = data.rstrip(END_MARKER).split(DELIMITER)

                if command == "KEY":
                    sender_identity, encrypted_sym_key_str = parts
                    print(f"\n[Peer] Received symmetric key from {sender_identity}.")
                    encrypted_sym_key_num = int(encrypted_sym_key_str)
                    decrypted_sym_key_num = decrypt(encrypted_sym_key_num, self.private_key[0], self.private_key[1])
                    symmetric_key = number_to_text(decrypted_sym_key_num, 95)
                    self.symmetric_keys[sender_identity] = symmetric_key # Store key per sender
                    
                elif command == "MSG":
                    sender_identity, encrypted_payload = parts
                    
                    symmetric_key = self.symmetric_keys.get(sender_identity)
                    if not symmetric_key:
                        print(f"[Peer] Received message from {sender_identity}, but no symmetric key found. Discarding.")
                        return

                    # 1. Decrypt payload with AES
                    decrypted_payload = aes_decrypt(encrypted_payload, symmetric_key)

                    # 2. Separate message and signed MAC
                    message, signed_mac = decrypted_payload.split(DELIMITER)

                    sender_pub_key, _ = self.get_key_from_tpe(sender_identity)
                    if not sender_pub_key:
                        print(f"[Peer] Could not get public key for {sender_identity} to verify MAC. Discarding.")
                        return

                    # 3. Compute hash of received message (MAC_receiver)
                    receiver_mac = get_sha256_hash(message)

                    # 4. Verify signature to get MAC_sender
                    is_valid = verify_signature(receiver_mac, signed_mac, sender_pub_key)
                    
                    print("\n--- INCOMING MESSAGE ---")
                    print(f"From: {sender_identity}")
                    print(f"Plaintext: {message}")
                    print(f"Signature Verification: {'SUCCESS' if is_valid else 'FAILURE'}")
                    if is_valid:
                        print("Message accepted.")
                    else:
                        print("Message discarded due to failed integrity check.")
                    print("------------------------\n")
                    
                    # Log the receiver's output
                    log_receiver_output(self.identity, sender_identity, symmetric_key, encrypted_payload, message, receiver_mac, is_valid)

        except Exception as e:
            print(f"[Peer] Error handling connection: {e}")

if __name__ == "__main__":
    peer = Peer()
    peer.run()
