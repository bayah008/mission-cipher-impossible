"""
rsa_algo.py  --  RSA ditulis sendiri (Member 1)

Semua algoritma di sini ditulis sendiri, TIADA library crypto.
pow(a, b, n) hanya digunakan di bahagian ujian (paling bawah) untuk VERIFY jawapan.

API untuk Member 3 / game (input -> output):
    is_prime(n)                      -> bool
    prime_check_steps(n)             -> (bool, penerangan str)
    random_candidate(lo, hi)         -> int  (70% prime, 30% bukan prime, sentiasa ganjil)
    random_prime(lo, hi, exclude)    -> int  (pasti prime)
    gcd(a, b)                        -> int
    mod_inverse(e, phi)              -> (d, rows)   rows = jadual Extended Euclidean
    mod_exp(base, exp, mod)          -> int  (base^exp mod mod)
    mod_exp_steps(base, exp, mod)    -> senarai baris square-and-multiply
    valid_e_list(phi, how_many)      -> list[int]  semua e dengan gcd(e, phi) = 1
    make_keys(p, q, e)               -> dict (p, q, n, phi, e, d, rows)
    encrypt_bytes(data, e, n)        -> list[int]  (bytes -> senarai nombor)
    decrypt_bytes(cipher, d, n)      -> bytes
"""
import random

# Julat prime ikut level. n mesti > 255 sebab DES key di-encrypt BYTE demi byte
# (satu byte bernilai 0-255). Easy: 17 x 19 = 323 > 255 -> OK.
LEVELS = {
    "Easy":   (17, 60),
    "Medium": (100, 500),
    "Hard":   (1000, 5000),
}


# ================================================================ PRIME
def isqrt(n):
    """Punca kuasa dua dibundarkan ke bawah (ditulis sendiri)."""
    r = 0
    while (r + 1) * (r + 1) <= n:
        r += 1
    return r


def is_prime(n):
    """Trial division: cuba bahagi dengan 2, 3, 5, 7 ... sampai sqrt(n)."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2
    return True


def primes_up_to(limit):
    """Senarai semua prime dari 2 hingga limit."""
    return [x for x in range(2, limit + 1) if is_prime(x)]


def prime_check_steps(n):
    """Semak prime dan pulangkan penerangan yang player boleh ikut."""
    if n < 2:
        return False, f"{n} is less than 2, so it is NOT prime."
    limit = isqrt(n)
    tests = primes_up_to(limit)
    for t in tests:
        if n % t == 0:
            return False, f"{n} = {t} x {n // t}, so {n} is NOT prime (it divides evenly by {t})."
    shown = ", ".join(str(t) for t in tests) if tests else "nothing"
    return True, (f"No prime up to sqrt({n}) = about {limit} divides {n} "
                  f"(tested: {shown}), so {n} IS prime.")


def random_candidate(lo, hi):
    """Jana nombor ganjil random. 70% prime, 30% bukan prime (player kena semak)."""
    want_prime = random.random() < 0.7
    while True:
        c = random.randint(lo, hi)
        if c % 2 == 1 and is_prime(c) == want_prime:
            return c


def random_prime(lo, hi, exclude=None):
    """Jana prime random (pasti prime)."""
    while True:
        c = random.randint(lo, hi)
        if c != exclude and is_prime(c):
            return c


# ================================================================ GCD & MODULAR INVERSE
def gcd(a, b):
    """Euclidean algorithm: faktor sepunya terbesar."""
    while b:
        a, b = b, a % b
    return a


def mod_inverse(e, phi):
    """
    Extended Euclidean Algorithm.
    Cari d supaya (e * d) mod phi = 1.
    Return (d, rows). Setiap row = (step, q, r, s):
        r_baru = r_lama - q * r_semasa
        s_baru = s_lama - q * s_semasa
    Bila r sampai 1, nilai s pada row tu ialah inverse bagi e (ambil mod phi).
    """
    rows = [(0, None, phi, 0), (1, None, e, 1)]
    r_prev, r = phi, e
    s_prev, s = 0, 1
    i = 1
    while r != 0:
        q = r_prev // r
        r_prev, r = r, r_prev - q * r
        s_prev, s = s, s_prev - q * s
        i += 1
        rows.append((i, q, r, s))
    if r_prev != 1:
        raise ValueError("e and phi are not coprime, so no inverse exists")
    return s_prev % phi, rows


# ================================================================ MODULAR EXPONENTIATION
def mod_exp(base, exp, mod):
    """Square-and-multiply: kira (base ^ exp) mod mod tanpa nombor gergasi."""
    result = 1
    base %= mod
    for bit in bin(exp)[2:]:            # baca bit exponent dari kiri ke kanan
        result = (result * result) % mod        # square
        if bit == "1":
            result = (result * base) % mod      # multiply
    return result


def mod_exp_steps(base, exp, mod):
    """Sama seperti mod_exp tapi pulangkan baris (bit, lepas_square, lepas_multiply, result)."""
    rows = []
    result = 1
    base %= mod
    for bit in bin(exp)[2:]:
        result = (result * result) % mod
        sq = result
        mul = None
        if bit == "1":
            result = (result * base) % mod
            mul = result
        rows.append((bit, sq, mul, result))
    return rows


# ================================================================ KEY GENERATION
def valid_e_list(phi, how_many=5):
    """Senarai e yang sah: 1 < e < phi dan gcd(e, phi) = 1."""
    pool = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 65537]
    ok = [e for e in pool if 1 < e < phi and gcd(e, phi) == 1]
    random.shuffle(ok)
    return sorted(ok[:how_many])


def make_keys(p, q, e):
    """Bina semua nilai RSA dari p, q dan e."""
    n = p * q
    phi = (p - 1) * (q - 1)
    d, rows = mod_inverse(e, phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "e": e, "d": d, "rows": rows}


# ================================================================ ENCRYPT / DECRYPT
def encrypt_bytes(data, e, n):
    """Encrypt byte demi byte: c = m^e mod n. Return senarai integer."""
    if n <= 255:
        raise ValueError("n must be > 255 to encrypt byte by byte")
    return [mod_exp(b, e, n) for b in data]


def decrypt_bytes(cipher_list, d, n):
    """Decrypt: m = c^d mod n. Return bytes."""
    return bytes(mod_exp(c, d, n) for c in cipher_list)


# ================================================================ UJIAN (VERIFY dengan built-in)
if __name__ == "__main__":
    # Contoh klasik: p=61, q=53, e=17 -> n=3233, d=2753
    k = make_keys(61, 53, 17)
    assert (k["n"], k["phi"], k["d"]) == (3233, 3120, 2753)
    assert mod_exp(65, 17, 3233) == 2790

    # Bandingkan dengan built-in Python (dibenarkan untuk VERIFY sahaja)
    for _ in range(2000):
        b, ex, m = random.randint(0, 5000), random.randint(1, 5000), random.randint(2, 6000)
        assert mod_exp(b, ex, m) == pow(b, ex, m)
    for level, (lo, hi) in LEVELS.items():
        for _ in range(200):
            p = random_prime(lo, hi)
            q = random_prime(lo, hi, exclude=p)
            phi = (p - 1) * (q - 1)
            e = random.choice(valid_e_list(phi))
            keys = make_keys(p, q, e)
            assert keys["d"] == pow(e, -1, phi)
            assert keys["n"] > 255
            key = bytes(random.randint(0, 255) for _ in range(8))
            assert decrypt_bytes(encrypt_bytes(key, e, keys["n"]), keys["d"], keys["n"]) == key
    print("rsa_algo: all tests passed")
