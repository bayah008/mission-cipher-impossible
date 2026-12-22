"""
des_algo.py  --  BAHAGIAN MEMBER 2 (DES)
Sekarang cuma stub supaya game.py boleh jalan. Member 2 ganti dengan DES sendiri.

KONTRAK (jangan tukar nama/parameter tanpa bagitau group):
    play_stage2(state)  -> jalankan Stage 2 (UI + DES). Lepas siap MESTI isi:
        state["des_key"]    = bytes (8 byte)      <- Member 1 guna untuk Stage 3
        state["plaintext"]  = str                 <- Member 3 guna untuk MD5
        state["ciphertext"] = bytes               <- masuk packet
        state["mode"]       = "ECB" atau "CBC"
        state["iv"]         = bytes(8) atau None
        state["score"]     += markah mini-challenge
    des_decrypt(ciphertext, key, mode, iv) -> str   <- Member 3 guna untuk Stage 5
"""


"""
DES Algorithm - Cipher Quest
"""

import secrets


# ==========================================
# PART 1: DES KEY GENERATION
# ==========================================

def generate_des_key():
    # Generate random 8 bytes (64 bits)
    key = secrets.token_bytes(8)

    return key


# ==========================================
# PART 2: PC-1 (PERMUTED CHOICE 1)
# ==========================================

PC1 = [
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4
]


def apply_pc1(key):

    # Convert 64-bit key into binary
    key_bits = ''.join(format(byte, '08b') for byte in key)

    # Rearrange bits using PC-1 table
    permuted_key = ''

    for position in PC1:
        permuted_key += key_bits[position - 1]

    return permuted_key



# ==========================================
# PART 3: LEFT CIRCULAR SHIFT
# ==========================================

# Number of shifts for each DES round
SHIFTS = [
    1, 1, 2, 2,
    2, 2, 2, 2,
    1, 2, 2, 2,
    2, 2, 2, 1
]


def left_shift(bits, shifts):

    # Move bits to the left circularly
    shifted_bits = bits[shifts:] + bits[:shifts]

    return shifted_bits


# ==========================================
# PART 4: PC-2 (PERMUTED CHOICE 2)
# ==========================================

PC2 = [
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
]


def apply_pc2(combined_key):

    subkey = ''

    for position in PC2:
        subkey += combined_key[position - 1]

    return subkey


# ==========================================
# PART 5: GENERATE 16 ROUND SUBKEYS
# ==========================================

def generate_subkeys(key):

    # Apply PC-1
    pc1_key = apply_pc1(key)

    # Split into C0 and D0
    C = pc1_key[:28]
    D = pc1_key[28:]

    subkeys = []

    # Generate 16 subkeys
    for i in range(16):

        # Left circular shift
        C = left_shift(C, SHIFTS[i])
        D = left_shift(D, SHIFTS[i])

        # Combine C and D
        combined_key = C + D

        # Apply PC-2
        subkey = apply_pc2(combined_key)

        subkeys.append(subkey)

    return subkeys


# ==========================================
# PART 6: INITIAL PERMUTATION (IP)
# ==========================================

IP = [
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
]


def initial_permutation(block_bits):

    permuted_block = ""

    for position in IP:
        permuted_block += block_bits[position - 1]

    return permuted_block


# ==========================================
# PART 7: EXPANSION PERMUTATION (E)
# ==========================================

E = [
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1
]


def expansion_permutation(right_half):

    expanded = ""

    for position in E:
        expanded += right_half[position - 1]

    return expanded


# ==========================================
# PART 8: XOR OPERATION
# ==========================================

def xor_bits(bits1, bits2):

    result = ""

    for i in range(len(bits1)):
        if bits1[i] == bits2[i]:
            result += "0"
        else:
            result += "1"

    return result


# ==========================================
# PART 9: S-BOX
# ==========================================

S_BOXES = [
    [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
        [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
        [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
        [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
    ],
    [
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
        [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
        [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
        [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
    ],
    [
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
        [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
        [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
        [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
    ],
    [
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
        [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
        [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
        [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
    ],
    [
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
        [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
        [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
        [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
    ],
    [
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
        [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
        [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
        [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
    ],
    [
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
        [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
        [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
        [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
    ],
    [
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
        [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
        [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
        [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ]
]


def s_box_substitution(bits):

    result = ""

    # Split 48 bits into 8 groups of 6 bits
    groups = [
        bits[i:i+6]
        for i in range(0, 48, 6)
    ]

    for i in range(8):

        group = groups[i]

        # First and last bits determine the row
        row = int(group[0] + group[5], 2)

        # Middle four bits determine the column
        column = int(group[1:5], 2)

        # Get value from S-Box
        value = S_BOXES[i][row][column]

        # Convert value into 4-bit binary
        result += format(value, '04b')

    return result


# ==========================================
# PART 10: P-PERMUTATION
# ==========================================

P = [
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25
]


def p_permutation(bits):

    result = ""

    for position in P:
        result += bits[position - 1]

    return result


# ==========================================
# PART 11: FEISTEL ROUND
# ==========================================

def feistel_function(right_half, subkey):

    # Step 1: Expansion (32 bits to 48 bits)
    expanded = expansion_permutation(right_half)

    # Step 2: XOR with round subkey
    xor_result = xor_bits(expanded, subkey)

    # Step 3: S-Box (48 bits to 32 bits)
    sbox_result = s_box_substitution(xor_result)

    # Step 4: P-Permutation
    p_result = p_permutation(sbox_result)

    return p_result


def des_round(left, right, subkey):

    # New left half = old right half
    new_left = right

    # New right half = old left XOR f(right, subkey)
    new_right = xor_bits(
        left,
        feistel_function(right, subkey)
    )

    return new_left, new_right


# ==========================================
# PART 12: DES 16 ROUNDS
# ==========================================

def des_16_rounds(block_bits, subkeys, step_view=False):

    # Split 64-bit block into two halves
    left = block_bits[:32]
    right = block_bits[32:]

    # Perform 16 Feistel rounds
    for i in range(16):

        left, right = des_round(
            left,
            right,
            subkeys[i]
        )

        if step_view:
            print(f"Round {i + 1}:")
            print("L:", left)
            print("R:", right)

    # Swap the final halves
    combined = right + left

    return combined


# ==========================================
# PART 13: FINAL PERMUTATION (FP)
# ==========================================

FP = [
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
]


def final_permutation(block_bits):

    result = ""

    for position in FP:
        result += block_bits[position - 1]

    return result


# ==========================================
# PART 14: BINARY CONVERSION
# ==========================================

def bytes_to_bits(data):

    return ''.join(format(byte, '08b') for byte in data)


def bits_to_bytes(bits):

    result = bytearray()

    for i in range(0, len(bits), 8):
        result.append(int(bits[i:i+8], 2))

    return bytes(result)


# ==========================================
# PART 15: XOR BYTES
# ==========================================

def xor_bytes(data1, data2):

    return bytes(a ^ b for a, b in zip(data1, data2))


# ==========================================
# PART 16: DES ENCRYPTION
# ==========================================

def des_encrypt(plaintext, key, mode="ECB", iv=None, step_view=False):

    # Convert plaintext into bytes
    plaintext_bytes = plaintext.encode("utf-8")

    # Apply PKCS#7 padding
    padding_length = 8 - (len(plaintext_bytes) % 8)

    plaintext_bytes += bytes([padding_length]) * padding_length

    # Generate 16 round subkeys
    subkeys = generate_subkeys(key)

    ciphertext = b""

    # Prepare CBC or ECB mode
    if mode == "CBC":

        if iv is None or len(iv) != 8:
            raise ValueError("CBC requires an 8-byte IV")

        previous_block = iv

    elif mode == "ECB":

        previous_block = None

    else:
        raise ValueError("Invalid DES mode")

    # Process plaintext in 8-byte blocks
    for i in range(0, len(plaintext_bytes), 8):

        block = plaintext_bytes[i:i+8]

        # CBC mode XOR
        if mode == "CBC":
            block = xor_bytes(block, previous_block)

        # Convert block to binary
        block_bits = bytes_to_bits(block)

        # Initial Permutation
        ip_result = initial_permutation(block_bits)

       # 16 Feistel Rounds
        round_result = des_16_rounds(ip_result, subkeys, step_view)

        # Final Permutation
        encrypted_bits = final_permutation(round_result)

        # Convert binary to bytes
        encrypted_block = bits_to_bytes(encrypted_bits)

        ciphertext += encrypted_block

        # Update CBC previous block
        if mode == "CBC":
            previous_block = encrypted_block

    return ciphertext


# ==========================================
# STAGE 2: DES ENCRYPTION
# ==========================================

def play_stage2(state):

    print("\n================================")
    print("       STAGE 2: DES ENCRYPTION")
    print("================================")

    print("\nWelcome to DES Encryption!")

    # Generate DES key first
    des_key = generate_des_key()
    print("\nGenerated DES Key:", des_key.hex().upper())

    # Generate 16 round subkeys
    subkeys = generate_subkeys(des_key)

    # Ask player whether to view subkeys
    view_choice = input(
        "\nDo you want to view the 16 DES subkeys? (Y/N): "
    ).strip().upper()

    if view_choice == "Y":
        print("\n========== 16 DES ROUND SUBKEYS ==========")

        for i, subkey in enumerate(subkeys):
            subkey_hex = format(int(subkey, 2), "012X")
            print(f"Round {i + 1}: {subkey_hex}")

    # Get plaintext from player
    plaintext = input("\nEnter your secret message: ")

    while plaintext.strip() == "":
        print("Message cannot be empty!")
        plaintext = input("Enter your secret message: ")

    # Choose DES mode based on difficulty
    if state["level"] == "Easy":
        mode = "ECB"
        iv = None

        while len(plaintext.encode("utf-8")) > 7:
            print("Easy level only allows a one-block message (maximum 7 bytes).")
            plaintext = input("Enter a shorter secret message: ")

            while plaintext.strip() == "":
                print("Message cannot be empty!")
                plaintext = input("Enter your secret message: ")

    elif state["level"] == "Medium":
        mode = "ECB"
        iv = None

        while len(plaintext.encode("utf-8")) < 8:
            print("Medium level requires a multi-block message (at least 8 bytes).")
            plaintext = input("Enter a longer secret message: ")

            while plaintext.strip() == "":
                print("Message cannot be empty!")
                plaintext = input("Enter your secret message: ")

    else:
        mode = "CBC"
        iv = secrets.token_bytes(8)

    # Encrypt plaintext
    ciphertext = des_encrypt(
        plaintext,
        des_key,
        mode,
        iv,
        state.get("step_view", False)
    )

    # Save information for other stages
    state["des_key"] = des_key
    state["plaintext"] = plaintext
    state["ciphertext"] = ciphertext
    state["mode"] = mode
    state["iv"] = iv

    print("\n========== ENCRYPTION RESULT ==========")
    print("Selected Mode:", mode)
    print("DES Key:", des_key.hex().upper())

    if mode == "CBC":
        print("IV:", iv.hex().upper())

    print("Original Message:", plaintext)
    print("Encrypted Message:", ciphertext.hex().upper())

    print("\nDES Encryption Completed!")

    
   # ==========================================
    # DES MINI CHALLENGE 1: XOR
    # ==========================================
    print("\n========== DES MINI CHALLENGE 1: XOR ==========")

    print("\nWhat is the result of 1010 XOR 1100?")
    print("A. 0110")
    print("B. 1110")
    print("C. 1000")
    print("D. 0010")

    while True:
        hint_choice = input("\nDo you want a hint? (Y/N): ").strip().upper()

        if hint_choice == "Y":
            print("\nHINT:")
            print("Each S-Box takes 6 input bits and produces fewer output bits.")

            state["score"] -= 5
            print("-5 points for using a hint!")

            break

        elif hint_choice == "N":
            break

        else:
            print("Invalid choice! Please enter Y or N.")

    answer = input("\nYour answer [A, B, C, D]: ").strip().upper()

    if answer == "A":
        print("\nCorrect! 1010 XOR 1100 = 0110")
        state["score"] += 10
    else:
        print("\nIncorrect! The correct answer is A. 0110")

   
    
    # ==========================================
    # DES MINI CHALLENGE 2: S-BOX
    # ==========================================
    print("\n========== DES MINI CHALLENGE 2: S-BOX ==========")

    print("\nHow many bits does an S-Box reduce, and how many bits does it produce?")

    print("\nA. 8 bits to 4 bits")
    print("B. 6 bits to 4 bits")
    print("C. 4 bits to 6 bits")
    print("D. 6 bits to 8 bits")

    while True:
        hint_choice = input("\nDo you want a hint? (Y/N): ").strip().upper()

        if hint_choice == "Y":
            print("\nHINT:")
            print("Each S-Box takes 6 input bits and produces fewer output bits.")

            state["score"] -= 5
            print("-5 points for using a hint!")

            break

        elif hint_choice == "N":
            break

        else:
            print("Invalid choice! Please enter Y or N.")

    answer = input("\nYour answer [A, B, C, D]: ").strip().upper()

    if answer == "B":
        print("Correct! S-Box reduces 6 bits to 4 bits.")
        state["score"] += 10
        print("+10 points!")
    else:
        print("Incorrect! The correct answer is B. 6 bits to 4 bits.")



# ==========================================
# STAGE 5: DES DECRYPTION
# ==========================================


def des_decrypt(ciphertext, key, mode="ECB", iv=None, step_view=False):

    # Check ciphertext length
    if len(ciphertext) == 0 or len(ciphertext) % 8 != 0:
        raise ValueError("Invalid ciphertext length")

    # Generate 16 round subkeys
    subkeys = generate_subkeys(key)

    # Reverse the subkeys for decryption
    subkeys.reverse()

    plaintext_bytes = b""

    # Prepare CBC or ECB mode
    if mode == "CBC":
        if iv is None or len(iv) != 8:
            raise ValueError("CBC requires an 8-byte IV")
        previous_block = iv

    elif mode == "ECB":
        previous_block = None

    else:
        raise ValueError("Invalid DES mode")

    # Process ciphertext in 8-byte blocks
    for i in range(0, len(ciphertext), 8):

        block = ciphertext[i:i+8]

        # Save original ciphertext block for CBC
        original_block = block

        block_bits = bytes_to_bits(block)

        # Apply Initial Permutation
        ip_result = initial_permutation(block_bits)

        # Perform 16 DES rounds using reversed subkeys
        round_result = des_16_rounds(ip_result, subkeys, step_view)

        # Apply Final Permutation
        decrypted_bits = final_permutation(round_result)

        decrypted_block = bits_to_bytes(decrypted_bits)

        # CBC mode XOR
        if mode == "CBC":
            decrypted_block = xor_bytes(decrypted_block, previous_block)
            previous_block = original_block

        plaintext_bytes += decrypted_block

    # Remove PKCS#7 padding
    padding_length = plaintext_bytes[-1]

    if padding_length < 1 or padding_length > 8:
        raise ValueError("Invalid padding")

    if plaintext_bytes[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("Invalid padding")

    plaintext_bytes = plaintext_bytes[:-padding_length]

    return plaintext_bytes.decode("utf-8")



# ==========================================
# TEST STAGE 2 (DES)
# ==========================================

if __name__ == "__main__":

    test_state = {
        "level": "Easy",
        "score": 0,
        "step_view": True
    }

    play_stage2(test_state)

    print("\n========== STAGE 2 TEST RESULT ==========")
    print("DES Key:", test_state["des_key"].hex().upper())
    print("Plaintext:", test_state["plaintext"])
    print("Ciphertext:", test_state["ciphertext"].hex().upper())
    print("Mode:", test_state["mode"])
    print("IV:", test_state["iv"])
    print("Score:", test_state["score"])
