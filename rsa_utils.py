# rsa_utils.py
import random
import math
import secrets
import os
from base64 import b64encode, b64decode

# ==============================================================================
# From-Scratch SHA-256 Implementation
# ==============================================================================

# --- SHA-256 Constants ---
K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]

H = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
]

# --- SHA-256 Helper Functions ---
def rotr(x, n):
    return (x >> n) | (x << (32 - n)) & 0xFFFFFFFF

def ch(x, y, z):
    return (x & y) ^ (~x & z)

def maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)

def bsig0(x):
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22)

def bsig1(x):
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25)

def ssig0(x):
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3)

def ssig1(x):
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10)

def process_chunk(chunk, h):
    w = [0] * 64
    w[0:16] = [int.from_bytes(chunk[i:i+4], 'big') for i in range(0, len(chunk), 4)]

    for i in range(16, 64):
        s0 = ssig0(w[i-15])
        s1 = ssig1(w[i-2])
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xFFFFFFFF

    a, b, c, d, e, f, g, hh = h

    for i in range(64):
        t1 = (hh + bsig1(e) + ch(e, f, g) + K[i] + w[i]) & 0xFFFFFFFF
        t2 = (bsig0(a) + maj(a, b, c)) & 0xFFFFFFFF
        hh = g
        g = f
        f = e
        e = (d + t1) & 0xFFFFFFFF
        d = c
        c = b
        b = a
        a = (t1 + t2) & 0xFFFFFFFF

    return [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

def get_sha256_hash(message):
    """Computes the SHA-256 hash of a message and returns it as a hex string."""
    message_bytes = message.encode('utf-8')
    message_len_bits = len(message_bytes) * 8

    # --- Padding ---
    message_bytes += b'\x80'
    while (len(message_bytes) * 8) % 512 != 448:
        message_bytes += b'\x00'
    message_bytes += message_len_bits.to_bytes(8, 'big')

    # --- Process Chunks ---
    h = H[:]
    for i in range(0, len(message_bytes), 64):
        chunk = message_bytes[i:i+64]
        h = process_chunk(chunk, h)

    # --- Produce Digest ---
    return ''.join(f'{val:08x}' for val in h)

# ==============================================================================
# From-Scratch AES-128 Implementation
# ==============================================================================

# --- AES Constants ---
S_BOX = (
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
)

INV_S_BOX = (
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
)

R_CON = (
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a,
    0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a,
    0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91, 0x39,
)

def sub_bytes(state):
    return [S_BOX[b] for b in state]

def inv_sub_bytes(state):
    return [INV_S_BOX[b] for b in state]

def shift_rows(state):
    state[4:8] = state[5:8] + state[4:5]
    state[8:12] = state[10:12] + state[8:10]
    state[12:16] = state[15:16] + state[12:15]
    return state

def inv_shift_rows(state):
    state[4:8] = state[7:8] + state[4:7]
    state[8:12] = state[10:12] + state[8:10]
    state[12:16] = state[13:16] + state[12:13]
    return state

def xtime(a):
    return (((a << 1) ^ 0x1B) & 0xFF) if (a & 0x80) else (a << 1)

def mix_columns(state):
    for i in range(4):
        c = state[i*4 : i*4+4]
        c0 = c[0]
        all_xor = c[0] ^ c[1] ^ c[2] ^ c[3]
        c[0] ^= all_xor ^ xtime(c[0] ^ c[1])
        c[1] ^= all_xor ^ xtime(c[1] ^ c[2])
        c[2] ^= all_xor ^ xtime(c[2] ^ c[3])
        c[3] ^= all_xor ^ xtime(c[3] ^ c0)
    return state
    
def inv_mix_columns(state):
    for i in range(4):
        c = state[i*4 : i*4+4]
        t = c[0] ^ c[1] ^ c[2] ^ c[3]
        u = c[0]
        c[0] ^= t ^ xtime(xtime(u ^ c[2]))
        u ^= c[1]
        c[1] ^= t ^ xtime(xtime(u ^ c[3]))
        u ^= c[2]
        c[2] ^= t ^ xtime(xtime(u ^ c[0]))
        u ^= c[3]
        c[3] ^= t ^ xtime(xtime(u ^ c[1]))
    return state

def add_round_key(state, round_key):
    return [s ^ k for s, k in zip(state, round_key)]

def key_expansion(key):
    key_symbols = [b for b in key]
    key_schedule = key_symbols[:]
    
    for i in range(16, 176):
        if i % 16 == 0:
            temp = key_schedule[i-4:i]
            temp = temp[1:] + temp[:1]
            temp = [S_BOX[b] for b in temp]
            rcon_byte = R_CON[i // 16]
            temp[0] ^= rcon_byte
            new_word = [temp[j] ^ key_schedule[i-16+j] for j in range(4)]
            key_schedule.extend(new_word)
        else:
            new_bytes = [key_schedule[i-16+j] ^ key_schedule[i-4+j] for j in range(4)]
            key_schedule.extend(new_bytes)
            
    return [key_schedule[i:i+16] for i in range(0, 176, 16)]

class AESCipher:
    def __init__(self, key):
        self.key = key
        self.key_schedule = key_expansion(key)

    def encrypt_block(self, plaintext):
        state = add_round_key(plaintext, self.key_schedule[0])
        for i in range(1, 10):
            state = sub_bytes(state)
            state = shift_rows(state)
            state = mix_columns(state)
            state = add_round_key(state, self.key_schedule[i])
        state = sub_bytes(state)
        state = shift_rows(state)
        state = add_round_key(state, self.key_schedule[10])
        return state

    def decrypt_block(self, ciphertext):
        state = add_round_key(ciphertext, self.key_schedule[10])
        for i in range(9, 0, -1):
            state = inv_shift_rows(state)
            state = inv_sub_bytes(state)
            state = add_round_key(state, self.key_schedule[i])
            state = inv_mix_columns(state)
        state = inv_shift_rows(state)
        state = inv_sub_bytes(state)
        state = add_round_key(state, self.key_schedule[0])
        return state

def pkcs7_pad(data):
    block_size = 16
    padding_len = block_size - len(data) % block_size
    padding = bytes([padding_len] * padding_len)
    return data + padding

def pkcs7_unpad(data):
    padding_len = data[-1]
    return data[:-padding_len]

def aes_encrypt(plaintext, key):
    key_bytes = key.encode('utf-8')
    cipher = AESCipher(key_bytes)
    
    plaintext_bytes = plaintext.encode('utf-8')
    padded_plaintext = pkcs7_pad(plaintext_bytes)
    
    iv = os.urandom(16)
    previous_block = iv
    encrypted_data = bytearray()
    
    for i in range(0, len(padded_plaintext), 16):
        block = padded_plaintext[i:i+16]
        block_to_encrypt = bytes([p ^ b for p, b in zip(block, previous_block)])
        encrypted_block = cipher.encrypt_block(list(block_to_encrypt))
        encrypted_data.extend(encrypted_block)
        previous_block = encrypted_block
        
    return b64encode(iv + encrypted_data).decode('utf-8')

def aes_decrypt(ciphertext, key):
    key_bytes = key.encode('utf-8')
    cipher = AESCipher(key_bytes)
    
    decoded_data = b64decode(ciphertext)
    iv = decoded_data[:16]
    encrypted_data = decoded_data[16:]
    
    previous_block = iv
    decrypted_padded_data = bytearray()
    
    for i in range(0, len(encrypted_data), 16):
        block = encrypted_data[i:i+16]
        decrypted_block = cipher.decrypt_block(list(block))
        decrypted_block_xored = bytes([d ^ p for d, p in zip(decrypted_block, previous_block)])
        decrypted_padded_data.extend(decrypted_block_xored)
        previous_block = block
        
    return pkcs7_unpad(bytes(decrypted_padded_data)).decode('utf-8')

# ==============================================================================
# RSA Implementation
# ==============================================================================
def is_prime(n, k=5):
    if n <= 1: return False
    if n <= 3: return True
    if n % 2 == 0: return False
    r, d = 0, n - 1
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

def generate_prime_candidate(length):
    p = random.getrandbits(length)
    p |= (1 << length - 1) | 1
    return p

def generate_prime_number(length):
    p = 4
    while not is_prime(p, 128):
        p = generate_prime_candidate(length)
    return p

def gcd(a, b):
    while b:
        a, b = b, a % b
    return a

def extended_gcd(a, b):
    if a == 0: return b, 0, 1
    gcd_val, x1, y1 = extended_gcd(b % a, a)
    x = y1 - (b // a) * x1
    y = y1
    return gcd_val, x, y

def modinv(a, m):
    gcd_val, x, _ = extended_gcd(a, m)
    if gcd_val != 1: raise ValueError("Modular inverse does not exist")
    return x % m

def generate_keys(keysize):
    p = generate_prime_number(keysize // 2)
    q = generate_prime_number(keysize // 2)
    while p == q: q = generate_prime_number(keysize // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    if gcd(e, phi) != 1:
        e = random.randrange(1, phi)
        g = gcd(e, phi)
        while g != 1:
            e = random.randrange(1, phi)
            g = gcd(e, phi)
    d = modinv(e, phi)
    return (e, n), (d, n)

def text_to_number(text, base):
    number = 0
    for char in text:
        char_code = ord(char) - 32
        if char_code < 0 or char_code >= base:
             raise ValueError(f"Character '{char}' outside encoding range.")
        number = number * base + char_code
    return number

def number_to_text(number, base):
    if number == 0: return chr(32)
    text = ""
    while number > 0:
        char_code = number % base
        text = chr(char_code + 32) + text
        number //= base
    return text

def encrypt(plaintext_number, public_key_e, public_key_n):
    return pow(plaintext_number, public_key_e, public_key_n)

def decrypt(ciphertext_number, private_key_d, private_key_n):
    return pow(ciphertext_number, private_key_d, private_key_n)

def sign_hash(hex_hash, private_key):
    """Signs a hexadecimal hash string."""
    d, n = private_key
    hash_as_int = int(hex_hash, 16)
    signature = pow(hash_as_int, d, n)
    return str(signature)

def verify_signature(hex_hash, signature, public_key):
    """Verifies a signature against a hexadecimal hash string."""
    e, n = public_key
    try:
        signature_number = int(signature)
        decrypted_hash_as_int = pow(signature_number, e, n)
        original_hash_as_int = int(hex_hash, 16)
        return decrypted_hash_as_int == original_hash_as_int
    except (ValueError, TypeError):
        return False

def generate_symmetric_key(length):
    chars = [chr(i) for i in range(32, 127)]
    return ''.join(secrets.choice(chars) for _ in range(length))
