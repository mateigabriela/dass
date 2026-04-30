DESKLY – Break the Login
========================
Proiect #2 – DASS 2025-2026 | Matei Gabriela

INSTALARE
---------
pip install -r requirements.txt

PORNIRE v1 (VULNERABIL) – port 5000
-------------------------------------
cd v1_vulnerable
python app.py
→ http://127.0.0.1:5000

PORNIRE v2 (SECURIZAT) – port 5001
-------------------------------------
cd v2_secure
python app.py
→ http://127.0.0.1:5001

ATACURI PoC
-----------
cd poc_attacks
python brute_force.py --target http://127.0.0.1:5000
python user_enumeration.py --target http://127.0.0.1:5000
python weak_password_and_storage.py --target http://127.0.0.1:5000
python token_reset_attack.py --target http://127.0.0.1:5000
python session_hijack_demo.py --target http://127.0.0.1:5000

RAPORT
------
raport/Raport_Securitate_Deskly.docx
