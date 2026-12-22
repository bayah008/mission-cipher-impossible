"""
md5_algo.py -- BAHAGIAN MEMBER 3 (MD5 + Stage 5)

KONTRAK dengan game.py:
    md5_hex(message: str) -> str
    play_stage4(state)  -> guna state["plaintext"], isi state["md5"]
    play_stage5(state)  -> guna RSA + DES untuk decrypt dan verify mesej

MD5 diimplement sendiri. hashlib hanya digunakan dalam bahagian ujian
untuk verify jawapan, bukan untuk menghasilkan digest dalam game.
"""

import math
import random

import rsa_algo as rsa
import des_algo


# Bilangan bit untuk setiap left rotation dalam 64 operasi MD5.
_SHIFT = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)

# Nilai K dalam MD5: floor(abs(sin(i + 1)) * 2^32).
_K = [int(abs(math.sin(i + 1)) * (2 ** 32)) & 0xFFFFFFFF
      for i in range(64)]

_MASK = 0xFFFFFFFF


def _left_rotate(value, amount):
    """Rotate 32-bit value ke kiri."""
    value &= _MASK
    return ((value << amount) | (value >> (32 - amount))) & _MASK


def _md5_details(message):
    """
    Kira MD5 secara manual.
    Return:
        digest_hex: 32 hexadecimal characters
        padding_info: maklumat padding
        block_rounds: hasil selepas setiap satu daripada 4 rounds
    """
    if not isinstance(message, str):
        message = str(message)

    # MD5 memproses bytes, jadi text ditukar kepada UTF-8.
    original = message.encode("utf-8")
    original_length = len(original)
    bit_length = original_length * 8

    # Padding MD5:
    # 1. Tambah 1 bit (ditulis sebagai byte 0x80).
    # 2. Tambah zero sehingga panjang message bersamaan 56 mod 64.
    # 3. Tambah panjang asal message dalam 64-bit little-endian.
    padded = bytearray(original)
    padded.append(0x80)

    while len(padded) % 64 != 56:
        padded.append(0)

    padded += bit_length.to_bytes(8, byteorder="little")

    padding_info = {
        "original_bytes": original_length,
        "original_bits": bit_length,
        "padding_bytes": len(padded) - original_length,
        "total_bytes": len(padded),
        "first_block": bytes(padded[:64]),
    }

    # Initial MD5 buffer values.
    A = 0x67452301
    B = 0xEFCDAB89
    C = 0x98BADCFE
    D = 0x10325476

    block_rounds = []

    # Setiap block mempunyai 512 bits = 64 bytes.
    for block_start in range(0, len(padded), 64):
        block = padded[block_start:block_start + 64]

        # Pecahkan block kepada 16 nombor 32-bit (little-endian).
        words = [
            int.from_bytes(block[i:i + 4], byteorder="little")
            for i in range(0, 64, 4)
        ]

        a, b, c, d = A, B, C, D
        round_results = []

        # MD5 mempunyai 64 operations, dibahagikan kepada 4 rounds.
        for i in range(64):
            if i < 16:
                f = (b & c) | ((~b) & d)
                g = i
            elif i < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * i) % 16

            f &= _MASK
            value = (a + f + _K[i] + words[g]) & _MASK
            value = _left_rotate(value, _SHIFT[i])
            value = (value + b) & _MASK

            # Susunan register untuk operation seterusnya.
            a, b, c, d = d, value, b, c

            # Simpan hasil selepas operation ke-16, 32, 48 dan 64.
            if i in (15, 31, 47, 63):
                round_results.append((a, b, c, d))

        # Tambah hasil block kepada initial/current buffer.
        A = (A + a) & _MASK
        B = (B + b) & _MASK
        C = (C + c) & _MASK
        D = (D + d) & _MASK

        block_rounds.append(round_results)

    # MD5 output menggunakan little-endian untuk setiap buffer.
    digest_bytes = (
        A.to_bytes(4, "little")
        + B.to_bytes(4, "little")
        + C.to_bytes(4, "little")
        + D.to_bytes(4, "little")
    )
    digest_hex = digest_bytes.hex()

    return digest_hex, padding_info, block_rounds


def md5_hex(message):
    """Hasilkan MD5 digest 128-bit dalam 32 hexadecimal characters."""
    digest, _, _ = _md5_details(message)
    return digest


def _ask(prompt, hint=None, hint_cost=5, state=None):
    """Input ringkas; h untuk hint dan q untuk keluar."""
    while True:
        answer = input(prompt).strip()

        if answer.lower() in ("q", "quit", "exit"):
            print("\n  Mission aborted. See you next time, Agent!")
            raise SystemExit

        if answer.lower() == "h" and hint:
            print(f"  [HINT] {hint} (-{hint_cost} points)")
            if state is not None:
                state["score"] -= hint_cost
            continue

        return answer


def _show_round_results(rounds):
    """Papar nilai A, B, C dan D selepas setiap empat MD5 rounds."""
    round_names = ("Round 1", "Round 2", "Round 3", "Round 4")

    for block_no, results in enumerate(rounds, 1):
        if len(rounds) > 1:
            print(f"\n  Block {block_no}:")
        for name, values in zip(round_names, results):
            a, b, c, d = values
            print(
                f"  {name} result: "
                f"A={a:08X} B={b:08X} C={c:08X} D={d:08X}"
            )


def _count_changed_bits(digest1, digest2):
    """Kira berapa bit berbeza antara dua digest MD5."""
    first = bytes.fromhex(digest1)
    second = bytes.fromhex(digest2)

    changed = 0
    for x, y in zip(first, second):
        changed += (x ^ y).bit_count()

    return changed


def _change_one_character(message, replacement_index=0):
    """Ubah tepat satu karakter untuk avalanche challenge."""
    if not message:
        return "A"

    chars = list(message)
    index = replacement_index % len(chars)
    original = chars[index]
    chars[index] = "A" if original != "A" else "B"
    return "".join(chars)


def play_stage4(state):
    """Stage 4: generate MD5 and run the one-character avalanche challenge."""
    print("\n" + "=" * 60)
    print("  STAGE 4: MESSAGE HASHING USING MD5")
    print("=" * 60)

    level = state.get("level", "Easy")
    if level not in ("Easy", "Medium", "Hard"):
        level = "Easy"

    message = state.get("plaintext")
    if message is None:
        print("  [!] Plaintext from Stage 2 is missing. Complete DES first.")
        return

    print(f"  Difficulty: {level}")
    print("  The agent needs to generate an MD5 digest before sending the secure packet to HQ.")
    print("  MD5 creates a 128-bit digest. It does NOT encrypt the message.")

    digest, padding, rounds = _md5_details(message)
    state["md5"] = digest

    print("\n  --- Original Message ---")
    print(f"  Message: {message}")
    print(f"  Message length: {padding['original_bytes']} bytes ({padding['original_bits']} bits)")

    print("\n  --- MD5 Padding ---")
    print("  Step 1: Add 1 bit (10000000 in binary / 80 in hex).")
    print("  Step 2: Add zero bits until the message length is 448 mod 512.")
    print("  Step 3: Append the original message length as 64-bit little-endian.")
    print(f"  Padding bytes added: {padding['padding_bytes']}")
    print(f"  Total padded message: {padding['total_bytes']} bytes")
    if state.get("step_view"):
        print(f"  First 512-bit block (hex): {padding['first_block'].hex().upper()}")

    print("\n  --- MD5 Four Rounds ---")
    _show_round_results(rounds)
    print("\n  Original MD5 digest:")
    print(f"  {digest.upper()}")
    print("  Digest length: 128 bits (32 hexadecimal characters)")

    # Requirement: player changes one character.
    print("\n  --- Avalanche Challenge ---")
    print("  Complete 1 attempt.")
    print("  Change exactly ONE character from the original message.")

    while True:
        modified = _ask(
            "  Enter modified message (h = hint, q = quit): ",
            hint="Keep the message the same length and change exactly one character.",
            state=state,
        )
        changed_positions = sum(
            1 for old, new_char in zip(message, modified) if old != new_char
        )
        if len(modified) != len(message) or changed_positions != 1:
            print("  Invalid. Change exactly ONE character; do not add or remove characters.")
            continue
        break

    new_digest = md5_hex(modified)
    changed_bits = _count_changed_bits(digest, new_digest)
    print(f"\n  Modified message: {modified}")
    print(f"  New MD5 digest : {new_digest.upper()}")
    print(f"  Number of changed bits: {changed_bits} out of 128")
    print("  Avalanche effect: a one-character change produces a different digest.")

    state["modified_md5"] = new_digest
    points = {"Easy": 5, "Medium": 10, "Hard": 15}[level]
    state["score"] += points
    print(f"\n  MD5 challenge completed! +{points}")

    # Assemble the packet.
    packet = {
        "ciphertext": bytes(state.get("ciphertext", b"")),
        "enc_key": state.get("enc_key"),
        "md5": digest,
    }
    state["packet"] = packet
    print("\n  --- SECURE PACKET READY ---")
    print(f"  DES ciphertext      : {packet['ciphertext'].hex().upper()}")
    print(f"  RSA-encrypted DES key: {packet['enc_key']}")
    print(f"  MD5 digest          : {packet['md5'].upper()}")


def _tamper_message(message):
    """Secretly change one character in the decrypted message."""
    if not message:
        return "Q"

    chars = list(message)
    index = random.randrange(len(chars))
    original = chars[index]
    chars[index] = "Q" if original != "Q" else "Y"
    return "".join(chars)


def play_stage5(state):
    """Stage 5: player decrypts the packet and verifies message integrity."""
    print("\n" + "=" * 60)
    print("  STAGE 5: DECRYPTION AND INTEGRITY VERIFICATION")
    print("=" * 60)

    level = state.get("level", "Easy")
    if level not in ("Easy", "Medium", "Hard"):
        level = "Easy"

    packet = state.get("packet", {})
    ciphertext = packet.get("ciphertext", state.get("ciphertext"))
    encrypted_key = packet.get("enc_key", state.get("enc_key"))
    original_digest = packet.get("md5", state.get("md5"))
    rsa_keys = state.get("rsa")

    if ciphertext is None or encrypted_key is None or rsa_keys is None or original_digest is None:
        print("  [!] Required packet data is missing. Please complete Stages 1 to 4.")
        return

    print(f"  Difficulty: {level}")
    print("  HQ has received the following packet:")
    print(f"  1. DES ciphertext       : {bytes(ciphertext).hex().upper()}")
    print(f"  2. RSA-encrypted DES key: {encrypted_key}")
    print(f"  3. MD5 digest           : {original_digest.upper()}")

    # Some rounds contain a secretly modified message.
    # Tampering happens during transmission and is not revealed to the player.
    was_tampered = random.choice([True, False])

    # STEP 1: Player uses the HQ private exponent to recover the DES key.
    print("\n  --- Step 1: Recover DES Key using RSA ---")
    n = rsa_keys["n"]
    correct_d = rsa_keys["d"]

    while True:
        d_text = _ask(
            "  Enter HQ private exponent (d): ",
            hint=f"The private exponent is {correct_d}.",
            state=state,
        )
        try:
            player_d = int(d_text)
            recovered_key = rsa.decrypt_bytes(encrypted_key, player_d, n)
            if recovered_key != state.get("des_key", recovered_key):
                print("  Incorrect private exponent. Try again.")
                continue
            break
        except (ValueError, TypeError):
            print("  Invalid private exponent. Enter a whole number.")

    print("  RSA decryption successful.")
    print(f"  Recovered DES key: {recovered_key.hex().upper()}")

    # STEP 2: Player supplies the recovered DES key to decrypt the ciphertext.
    print("\n  --- Step 2: Decrypt DES Message ---")
    mode = state.get("mode", "ECB")
    iv = state.get("iv")
    print(f"  DES mode received: {mode}")
    if mode == "CBC" and iv is not None:
        print(f"  IV: {bytes(iv).hex().upper()}")

    while True:
        key_text = _ask(
            "  Enter recovered DES key in hexadecimal (16 characters): ",
            hint=f"Recovered DES key: {recovered_key.hex().upper()}",
            state=state,
        ).replace(" ", "")
        try:
            player_des_key = bytes.fromhex(key_text)
        except ValueError:
            print("  Invalid hexadecimal key. Try again.")
            continue

        if len(player_des_key) != 8:
            print("  DES key must contain exactly 8 bytes (16 hexadecimal characters).")
            continue
        if player_des_key != recovered_key:
            print("  Incorrect DES key. Try again.")
            continue
        break

    try:
        decrypted_message = des_algo.des_decrypt(
            bytes(ciphertext), player_des_key, mode, iv
        )
        if not isinstance(decrypted_message, str):
            decrypted_message = str(decrypted_message)

        # Simulate message tampering during transmission, before MD5 verification.
        if was_tampered:
            decrypted_message = _tamper_message(decrypted_message)

        print(f"  Decrypted message: {decrypted_message}")

    except (NotImplementedError, ValueError, UnicodeError, TypeError) as error:
        print(f"  Could not decrypt the message correctly: {error}")
        return

    # STEP 3: System automatically generates the MD5 digest.
    print("\n  --- Step 3: Generate MD5 Again ---")
    print("  The system generates an MD5 digest from the decrypted message.")
    computed_digest = md5_hex(decrypted_message)

    print(f"  Received MD5 digest : {original_digest.upper()}")
    print(f"  Computed MD5 digest : {computed_digest.upper()}")

    # STEP 4: Player compares both digests and decides the message status.
    print("\n  --- Step 4: Verify the Message ---")
    print("  Compare the received digest with the computed digest.")
    print("  If both digests match, the message is AUTHENTIC.")
    print("  If they are different, the message is TAMPERED.")

    while True:
        answer = _ask(
            "  Is the message AUTHENTIC or TAMPERED? ",
            hint="Same digest = AUTHENTIC; different digest = TAMPERED.",
            state=state,
        ).upper()
        if answer in ("AUTHENTIC", "TAMPERED"):
            break
        print("  Please enter AUTHENTIC or TAMPERED.")

    actual_result = (
        "AUTHENTIC" if computed_digest == original_digest.lower() else "TAMPERED"
    )
    print(f"\n  Correct result: {actual_result}")
    if answer == actual_result:
        points = {"Easy": 10, "Medium": 15, "Hard": 20}[level]
        state["score"] += points
        print(f"  Correct decision! +{points}")
    else:
        penalty = {"Easy": 5, "Medium": 7, "Hard": 10}[level]
        state["score"] -= penalty
        print(f"  Wrong decision. -{penalty}")

    print("\n  >>> MESSAGE VERIFICATION COMPLETED <<<")
    print(f"  Final status: {actual_result}")

# Ujian ringkas: built-in hashlib hanya digunakan untuk VERIFY.
if __name__ == "__main__":
    import hashlib

    test_messages = [
        "",
        "a",
        "abc",
        "message digest",
        "MEET ME AT 10 PM",
        "The quick brown fox jumps over the lazy dog",
    ]

    for text in test_messages:
        own_result = md5_hex(text)
        verify_result = hashlib.md5(text.encode("utf-8")).hexdigest()
        assert own_result == verify_result, (
            f"MD5 test failed for: {text!r}"
        )

    print("md5_algo: all tests passed")
    