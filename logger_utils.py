# logger_utils.py
import datetime

STUDENT_NAME = "AdityaKhabiya"
STUDENT_UID = "2023300110"
OUTPUT_FILE = f"Exp06-{STUDENT_NAME}-{STUDENT_UID}-Input-Output.txt"

def log_to_file(content):
    with open(OUTPUT_FILE, 'a') as f:
        f.write(content + '\n')

def log_sender_output(sender, receiver, msg, mac, signed_mac, key, encrypted_payload):
    log_content = (
        f"\n--- SENDER OUTPUT ({sender} -> {receiver}) ---\n"
        f"Timestamp: {datetime.datetime.now()}\n"
        f"AES Key: {key}\n"
        f"Plaintext: {msg}\n"
        f"SHA-256 MAC: {mac}\n"
        f"Signed MAC: {signed_mac}\n"
        f"Encrypted Payload: {encrypted_payload}\n"
        "--------------------------------------------------\n"
    )
    log_to_file(log_content)

def log_receiver_output(receiver, sender, key, encrypted_payload, msg, mac, verification):
    log_content = (
        f"\n--- RECEIVER OUTPUT ({receiver} from {sender}) ---\n"
        f"Timestamp: {datetime.datetime.now()}\n"
        f"AES Key: {key}\n"
        f"Encrypted Payload: {encrypted_payload}\n"
        f"Decrypted Plaintext: {msg}\n"
        f"Received MAC (Hashed): {mac}\n"
        f"Signature Verification: {'SUCCESS' if verification else 'FAILURE'}\n"
        f"Message Status: {'Accepted' if verification else 'Discarded'}\n"
        "------------------------------------------\n"
    )
    log_to_file(log_content)
