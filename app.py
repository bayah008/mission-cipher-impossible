"""
app.py -- Cipher Quest (GUI di browser, localhost). Python sahaja, tiada pip install.
Jalankan:  python app.py  ->  http://localhost:8000
Algoritma RSA/DES/MD5 dipanggil terus dari rsa_algo.py, des_algo.py, md5_algo.py (tak diubah).
"""
import json, os, random, sqlite3, subprocess, threading, time, webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import rsa_algo as rsa, des_algo, md5_algo as md5

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "cipher_quest.db")
LIMIT = {"Easy": 180, "Medium": 120, "Hard": 90}          # saat setiap stage
MAXPTS = {"Easy": 165, "Medium": 175, "Hard": 185}
S4PTS = {"Easy": 5, "Medium": 10, "Hard": 15}
S5PTS = {"Easy": (10, 5), "Medium": (15, 7), "Hard": (20, 10)}
NAMES = {1: "RSA Key Generation", 2: "DES Encryption", 3: "Secure Key Exchange", 4: "MD5 Hashing", 5: "Decrypt & Verify"}
G = {}


# ---------------------------------------------------------------- state & skor
def add(p):
    G["score"] += p
    G["pts"][G["stage"]] += p


def begin(n):
    G["stage"], G["t0"], G["tries"] = n, time.time(), 0
    G["score"] -= max(G["pts"][n], 0)  # retry: markah lama dibuang, penalti kekal
    G["pts"][n] = min(G["pts"][n], 0)
    G.update(open=True, ok=True, slips=int(n in G["hinted"]))
    return {"limit": LIMIT[G["level"]], "score": G["score"]}


def wrong(p=5):
    add(-p)
    G["slips"] += 1


def end(n):
    """Lulus hanya kalau jawapan betul DAN sempat masa: +10. Lambat: -10 dan gagal."""
    took = time.time() - G["t0"]
    late = took > LIMIT[G["level"]]
    passed = G["ok"] and not late
    bonus = -10 if late else 10 if passed else 0
    add(bonus)
    G["open"] = False
    stars = max(1, 3 - G["slips"]) if passed else 0
    if passed:
        G["done"].add(n)
        G["time"][n] = round(took, 1)
        G["stars"][n] = stars
    return {"took": round(took, 1), "bonus": bonus, "score": G["score"], "stage": G["pts"][n],
            "pass": passed, "late": late, "stars": stars}


def a_hint(d):
    n = G["stage"]
    if n not in G["hinted"]:          # tolak sekali sahaja bagi setiap stage
        G["hinted"].add(n)
        wrong()
    return {"example": md5._change_one_character(G["plaintext"], 1) if n == 4 else ""}


def a_timeup(d):
    add(-10)
    G["open"] = False
    return {}


def hexs(b): return b.hex().upper()


# ---------------------------------------------------------------- actions
def a_new(d):
    lv = d.get("level", "Easy")
    G.clear()
    G.update(agent=(d.get("agent") or "Agent X")[:16], level=lv if lv in LIMIT else "Easy", step=bool(d.get("step")),
             score=0, hinted=set(), stars={}, open=False, pts={i: 0 for i in range(1, 6)}, time={}, done=set(), stage=0, picked={})
    return {}


def a_map(d):
    cur = min([i for i in range(1, 6) if i not in G["done"]] or [6])
    return {"agent": G["agent"], "level": G["level"], "score": G["score"], "cur": cur, "names": NAMES,
            "pts": G["pts"], "time": G["time"], "done": sorted(G["done"]), "stars": G["stars"], "limit": LIMIT[G["level"]]}


# ----- Stage 1
def a_s1_start(d):
    G["picked"] = {}
    return begin(1)


def a_s1_cand(d):
    lo, hi = rsa.LEVELS[G["level"]]
    other = G["picked"].get("p")
    while True:
        c = rsa.random_candidate(lo, hi)
        if c != other:
            break
    G["cand"], G["slot"] = c, d["slot"]
    return {"cand": c, "slot": d["slot"], "sqrt": rsa.isqrt(c), "tests": rsa.primes_up_to(rsa.isqrt(c))}


def a_s1_check(d):
    c = G["cand"]
    is_p, why = rsa.prime_check_steps(c)
    ok = (d["ans"] == "Y") == is_p
    if not ok:
        wrong()
    elif is_p:
        add(10)
    if is_p:
        G["picked"][G["slot"]] = c
    return {"correct": ok, "is_prime": is_p, "why": why, "accepted": is_p, "slot": G["slot"], "score": G["score"]}


def a_s1_nphi(d):
    p, q = G["picked"]["p"], G["picked"]["q"]
    n, phi = p * q, (p - 1) * (q - 1)
    n_ok, phi_ok = str(d.get("n")).strip() == str(n), str(d.get("phi")).strip() == str(phi)
    for good in (n_ok, phi_ok):
        add(10) if good else wrong()
    G["ok"] = n_ok and phi_ok
    G["elist"] = rsa.valid_e_list(phi)
    return {"p": p, "q": q, "n": n, "phi": phi, "n_ok": n_ok, "phi_ok": phi_ok, "score": G["score"],
            "elist": [{"e": e, "gcd": rsa.gcd(e, phi)} for e in G["elist"]]}


def a_s1_e(d):
    e = int(d["e"])
    if e not in G["elist"]:
        return {"error": "Choose one of the e values in the list."}
    k = rsa.make_keys(G["picked"]["p"], G["picked"]["q"], e)
    G["rsa"] = k
    add(10)
    return {"keys": k, "end": end(1)}


# ----- Stage 2
def a_s2_start(d):
    G["des_key"] = des_algo.generate_des_key()
    G["mode"] = "CBC" if G["level"] == "Hard" else "ECB"
    G["iv"] = os.urandom(8) if G["mode"] == "CBC" else None

    G["quiz"], G["right"], G["qhint"] = set(), 0, set()
    G.pop("ciphertext", None)  # retry must encrypt again

    rule = {
        "Easy": "Easy: one block only (maximum 7 characters).",
        "Medium": "Medium: multi-block (at least 8 characters).",
        "Hard": "Hard: any length, CBC mode with a random IV."
    }[G["level"]]

    sub = [
        format(int(s, 2), "012X")
        for s in des_algo.generate_subkeys(G["des_key"])
    ]

    return {
        **begin(2),
        "key": hexs(G["des_key"]),
        "subkeys": sub,
        "mode": G["mode"],
        "rule": rule
    }

def a_s2_enc(d):
    m, lv = d.get("msg", ""), G["level"]
    n = len(m.encode("utf-8"))
    if not m.strip():
        return {"error": "Message cannot be empty."}
    if lv == "Easy" and n > 7:
        return {"error": "Easy allows one block only: maximum 7 bytes."}
    if lv == "Medium" and n < 8:
        return {"error": "Medium needs a multi-block message: at least 8 bytes."}
    ct = des_algo.des_encrypt(m, G["des_key"], G["mode"], G["iv"], False)
    G.update(plaintext=m, ciphertext=ct)
    # ronde-ronde blok pertama untuk Step View
    pad = 8 - n % 8
    blk = (m.encode("utf-8") + bytes([pad]) * pad)[:8]
    if G["mode"] == "CBC":
        blk = des_algo.xor_bytes(blk, G["iv"])
    sk = des_algo.generate_subkeys(G["des_key"])
    bits = des_algo.initial_permutation(des_algo.bytes_to_bits(blk))
    L, R, rounds = bits[:32], bits[32:], []
    for i in range(16):
        L, R = des_algo.des_round(L, R, sk[i])
        rounds.append({"r": i + 1, "L": L, "R": R})
    return {"cipher": hexs(ct), "mode": G["mode"], "iv": hexs(G["iv"]) if G["iv"] else None, "rounds": rounds}


QUIZ = {1: ("A", "1010 XOR 1100 = 0110"), 2: ("B", "An S-Box turns 6 bits into 4 bits")}



def a_s2_quiz(d):
    q = int(d.get("q", 0))
    answer = str(d.get("ans", "")).strip().upper()

    correct_answers = {
        1: "A",
        2: "B"
    }

    explanations = {
        1: "1010 XOR 1100 = 0110",
        2: "An S-Box takes 6 input bits and produces 4 output bits."
    }

    if q not in correct_answers:
        return {"error": "Invalid question."}

    if answer not in ["A", "B", "C", "D"]:
        return {"error": "Invalid answer."}

    if q in G["quiz"]:
        return {"error": "You have already answered this question."}

    G["quiz"].add(q)

    correct = answer == correct_answers[q]

    if correct:
        G["right"] += 1
        add(10)
    else:
        wrong()

    return {
        "correct": correct,
        "right": correct_answers[q],
        "why": explanations[q],
        "score": G["score"]
    }

def a_s2_hint(d):
    q = int(d["q"])

    if q not in [1, 2]:
        return {"error": "Invalid question."}

    if q in G["qhint"]:
        return {"error": "You have already used this hint."}

    hints = {
        1: "Compare each pair of bits. Same bits produce 0, while different bits produce 1.",
        2: "An S-Box takes 6 input bits and produces 4 output bits."
    }

    G["qhint"].add(q)
    wrong()

    return {
        "hint": hints[q],
        "score": G["score"]
    }

def a_s2_end(d):
    if "ciphertext" not in G or len(G["quiz"]) < 2:
        return {"error": "Encrypt a message and answer both mini-challenges first."}
    G["ok"] = G["right"] > 0
    return {"end": end(2)}


# ----- Stage 3
def a_s3_start(d):
    k = G["rsa"]
    G["enc"] = rsa.encrypt_bytes(G["des_key"], k["e"], k["n"])
    rows = rsa.mod_exp_steps(G["des_key"][0], k["e"], k["n"])
    return {**begin(3), "key": hexs(G["des_key"]), "dec": list(G["des_key"]), "enc": G["enc"], "n": k["n"], "e": k["e"],
            "first": G["des_key"][0], "rows": rows}


def a_s3_unlock(d):
    k = G["rsa"]
    ok = str(d.get("d")).strip() == str(k["d"])
    G["tries"] += 1
    if ok:
        add(30)
    else:
        wrong()
    G["ok"] = ok
    if not ok and G["tries"] < 3:
        return {"ok": False, "left": 3 - G["tries"], "score": G["score"]}
    rec = rsa.decrypt_bytes(G["enc"], k["d"], k["n"])
    return {"ok": ok, "d": k["d"], "recovered": hexs(rec), "original": hexs(G["des_key"]), "match": rec == G["des_key"],
            "dec": list(rec), "summary": {"p": k["p"], "q": k["q"], "n": k["n"], "phi": k["phi"], "e": k["e"]}, "end": end(3)}


# ----- Stage 4
def a_s4_start(d):
    dig, pad, rounds = md5._md5_details(G["plaintext"])
    G["digest"] = dig
    pad = {k: (hexs(v) if isinstance(v, bytes) else v) for k, v in pad.items()}
    rr = [[["%08X" % x for x in r] for r in blk] for blk in rounds]
    return {**begin(4), "msg": G["plaintext"], "pad": pad, "rounds": rr, "digest": dig}


def a_s4_hint(d):
    add(-5)
    return {"example": md5._change_one_character(G["plaintext"], 1), "score": G["score"]}


def a_s4_aval(d):
    a, b = G["plaintext"], d.get("mod", "")
    if len(a) != len(b) or sum(x != y for x, y in zip(a, b)) != 1:
        return {"error": "Change exactly ONE character. Keep the same length."}
    new = md5.md5_hex(b)
    add(S4PTS[G["level"]])
    G["enc_key"] = G["enc"]
    return {"mod": b, "new": new, "bits": md5._count_changed_bits(G["digest"], new), "end": end(4),
            "packet": {"cipher": hexs(G["ciphertext"]), "key": G["enc"], "digest": G["digest"]}}


# ----- Stage 5
def a_s5_start(d):
    G["s5_tries"] = 0
    G["s5_ready_des"] = False
    G["s5_ready_decision"] = False
    G["tampered"] = random.choice([True, False])
    return {**begin(5), "cipher": hexs(G["ciphertext"]), "key": G["enc"], "digest": G["digest"],
            "n": G["rsa"]["n"], "mode": G["mode"]}


def a_s5_rsa(d):
    k = G["rsa"]
    try:
        private_d = int(str(d.get("d", "")).strip())
        recovered = rsa.decrypt_bytes(G["enc"], private_d, k["n"])
    except (TypeError, ValueError, ZeroDivisionError):
        recovered = b""

    G["s5_tries"] += 1
    if recovered != G["des_key"]:
        if G["s5_tries"] >= 3:
            G["ok"] = False
            return {"correct": False, "locked": True, "message": "Incorrect private exponent. No attempts left.", "end": end(5)}
        return {"correct": False, "locked": False, "left": 3 - G["s5_tries"],
                "message": "Incorrect private exponent. Try again."}

    G["s5_recovered_key"] = recovered
    G["s5_ready_des"] = True
    return {"correct": True, "recovered": hexs(recovered), "message": "RSA decryption successful."}


def a_s5_des(d):
    if not G.get("s5_ready_des"):
        return {"error": "Complete RSA decryption first."}

    try:
        supplied_key = bytes.fromhex(str(d.get("key", "")).strip())
    except ValueError:
        return {"error": "Enter the DES key in hexadecimal format."}

    if supplied_key != G["s5_recovered_key"]:
        return {"error": "Incorrect DES key. Enter the recovered 16-character hexadecimal key."}

    msg = des_algo.des_decrypt(G["ciphertext"], supplied_key, G["mode"], G["iv"])
    if G["tampered"]:
        msg = md5._tamper_message(msg)

    G["s5_message"] = msg
    G["s5_computed"] = md5.md5_hex(msg)
    G["s5_ready_decision"] = True
    return {"correct": True, "msg": msg, "mode": G["mode"], "computed": G["s5_computed"],
            "digest": G["digest"]}


def a_s5_decide(d):
    if not G.get("s5_ready_decision"):
        return {"error": "Complete RSA and DES decryption before making your decision."}
    truth = "TAMPERED" if G["tampered"] else "AUTHENTIC"
    ok = d.get("ans") == truth
    win, lose = S5PTS[G["level"]]
    add(win) if ok else wrong(lose)
    G["ok"] = ok
    e = end(5)
    total = round(sum(G["time"].values()), 1)
    pct = G["score"] / MAXPTS[G["level"]]
    rank = "MASTER SPY" if pct >= .9 else "SENIOR AGENT" if pct >= .7 else "FIELD AGENT" if pct >= .5 else "ROOKIE"
    con = sqlite3.connect(DB)
    con.execute("CREATE TABLE IF NOT EXISTS leaderboard (id INTEGER PRIMARY KEY AUTOINCREMENT, agent TEXT NOT NULL, "
                "level TEXT NOT NULL, score INTEGER NOT NULL, time_seconds REAL NOT NULL, played_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
    if e["pass"] and not G.get("saved"):
        G["saved"] = True
        con.execute("INSERT INTO leaderboard (agent, level, score, time_seconds) VALUES (?,?,?,?)", (G["agent"], G["level"], G["score"], total))
    con.commit()
    con.close()
    return {"correct": ok, "truth": truth, "end": e, "final": {"score": G["score"], "max": MAXPTS[G["level"]], "rank": rank, "time": total,
            "level": G["level"], "agent": G["agent"], "pts": G["pts"], "times": G["time"], "names": NAMES}}


def a_board(d):
    order = "time_seconds ASC, score DESC" if d.get("by") == "time" else "score DESC, time_seconds ASC"
    if not os.path.exists(DB):
        return {"rows": []}
    con = sqlite3.connect(DB)
    rows = con.execute("SELECT agent, level, score, time_seconds FROM leaderboard ORDER BY " + order + " LIMIT 10").fetchall()
    con.close()
    return {"rows": [list(r) for r in rows]}


ACTIONS = {k[2:]: v for k, v in globals().items() if k.startswith("a_")}
TYPES = {".html": "text/html", ".jpg": "image/jpeg", ".css": "text/css", ".js": "text/javascript"}


SCORING = {"s1_check", "s1_nphi", "s1_e", "s2_quiz", "s2_end", "s2_hint", "s3_unlock", "s4_aval", "s5_rsa", "s5_des", "s5_decide", "hint", "timeup"}


def run(name, data):
    """Jalankan action; pulangkan beza markah untuk dipaparkan."""
    if name in SCORING and not G.get("open"):
        return {"error": "This stage is already closed."}
    before = G.get("score", 0)
    out = ACTIONS[name](data)
    if name in SCORING:
        out["delta"], out["total"] = G["score"] - before, G["score"]
    return out


class Handler(BaseHTTPRequestHandler):
    def send(self, body, ctype):
        self.send_response(200)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "text" in ctype or "json" in ctype else ""))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        name = "index.html" if self.path == "/" else os.path.basename(self.path.split("?")[0])
        f = os.path.join(HERE, "static", name)
        if os.path.exists(f):
            self.send(open(f, "rb").read(), TYPES.get(os.path.splitext(name)[1], "application/octet-stream"))
        else:
            self.send_error(404)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        try:
            out = run(self.path.replace("/api/", "", 1), data)
        except Exception as ex:                      # jangan crash server
            out = {"error": f"{type(ex).__name__}: {ex}"}
        self.send(json.dumps(out).encode("utf-8"), "application/json")

    def log_message(self, *a):
        pass


def open_game():
    """Buka game terus full screen (Edge/Chrome app mode); kalau tiada, browser biasa."""
    url = "http://localhost:8000"
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        for exe in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            path = os.path.join(os.environ.get(env, ""), exe)
            if os.environ.get(env) and os.path.exists(path):
                subprocess.Popen([path, "--app=" + url, "--start-fullscreen"])
                return
    webbrowser.open(url)


if __name__ == "__main__":
    a_new({})
    print("MISSION: CIPHER IMPOSSIBLE is running at http://localhost:8000  (press Ctrl+C to stop)")
    threading.Timer(1, open_game).start()
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
