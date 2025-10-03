# config.py

# Network Configuration
THIRD_PARTY_HOST = 'localhost'
THIRD_PARTY_PORT = 4444
SENDER_PORT = 2222
RECEIVER_PORT = 3333

# RSA Key Sizes (in bits)
RSA_KEY_SIZE = 2048 # Recommended length for protecting AES-128
RSA_PRIME_SIZE = RSA_KEY_SIZE // 2

# Symmetric Key Size (in characters/bytes)
SYMMETRIC_KEY_SIZE = 16 # Required length for AES-128

# Character Encoding
CHAR_ENCODING_START = 32 # Space
CHAR_ENCODING_END = 126 # Tilde (~)
ENCODING_BASE = CHAR_ENCODING_END - CHAR_ENCODING_START + 1

# Delimiters for network messages
DELIMITER = "|"
END_MARKER = "||END||"
