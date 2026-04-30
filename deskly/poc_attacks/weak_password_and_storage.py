import requests
import sqlite3
import os
import argparse


WEAK_PASSWORDS = ["1", "a", "ab", "pw", "123", "pass", "qwerty"]


def test_weak_passwords(target: str):
    register_url = f"{target}/register"
    print(f"\n{'='*60}")
    print(f"[PoC] Test parole slabe – Deskly v1")
    print(f"{'='*60}\n")

    session = requests.Session()
    accepted = []
    rejected = []

    for i, pwd in enumerate(WEAK_PASSWORDS):
        email = f"poc_weak_{i}@test.com"
        resp = session.post(
            register_url,
            data={"email": email, "password": pwd},
            allow_redirects=True,
            timeout=5
        )
        body = resp.text
        if "Cont creat cu succes" in body or "Autentifică-te" in body:
            print(f"  [✓ ACCEPTAT]  Parolă: '{pwd}' (lungime: {len(pwd)})")
            accepted.append(pwd)
        else:
            print(f"  [✗ RESPINS]   Parolă: '{pwd}' → {body[:80]}")
            rejected.append(pwd)

    print(f"\n  Parole ACCEPTATE: {accepted}")
    print(f"  Parole RESPINSE:  {rejected}")
    print(f"\n  Vulnerabilitate 4.1 confirmată: {len(accepted)}/{len(WEAK_PASSWORDS)} parole slabe acceptate.")


def dump_plaintext_passwords(db_path: str):
    print(f"\n{'='*60}")
    print(f"[PoC] Dump parole din DB (acces simulat) – {db_path}")
    print(f"{'='*60}\n")

    if not os.path.exists(db_path):
        print(f"[!] DB nu există la {db_path}. Porniți v1 și creați câteva conturi.")
        return

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    users = conn.execute("SELECT id, email, password FROM users").fetchall()
    conn.close()

    if not users:
        print("[!] Nu există utilizatori în DB.")
        return

    print(f"{'ID':<5} {'Email':<35} {'Parolă (PLAINTEXT!)'}")
    print("-" * 70)
    for u in users:
        print(f"{u['id']:<5} {u['email']:<35} {u['password']}")

    print(f"\n[✗] Vulnerabilitate 4.2 confirmată: {len(users)} parole expuse instant!")
    print(f"[→] Fix în v2: bcrypt.hashpw(password.encode(), bcrypt.gensalt())")
    print(f"[→] Cu bcrypt, hash-urile din DB arată astfel: $2b$12$...")


def show_bcrypt_comparison():
    try:
        import bcrypt
        password = "Parola_test123!"
        hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        print(f"\n{'='*60}")
        print(f"[Demo] Comparație stocare parole:")
        print(f"  Parolă originală: {password}")
        print(f"  v1 (plaintext):   {password}  ← VIZIBIL în DB!")
        print(f"  v2 (bcrypt):      {hashed}")
        print(f"  {'='*56}")
        print(f"  Cu bcrypt: chiar dacă DB este compromisă, parola nu se poate")
        print(f"  recupera fără a testa fiecare variantă (computațional costisitor).")
    except ImportError:
        print("[!] Instalați bcrypt: pip install bcrypt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PoC Weak Password + Storage – Deskly")
    parser.add_argument("--target", default="http://127.0.0.1:5000", help="URL v1")
    parser.add_argument(
        "--db",
        default=os.path.join(os.path.dirname(__file__), "..", "v1_vulnerable", "deskly_v1.db"),
        help="Calea către DB v1"
    )
    args = parser.parse_args()

    print("\n[!] ATENȚIE: Script creat exclusiv pentru scopuri educaționale.")

    test_weak_passwords(args.target)
    dump_plaintext_passwords(os.path.abspath(args.db))
    show_bcrypt_comparison()
