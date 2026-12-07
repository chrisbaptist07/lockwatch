"""
Tiny local Flask app that mimics a lab login form with a basic lockout
policy, used ONLY to smoke-test lockwatch end-to-end against something
real on 127.0.0.1. Not part of the installed package.

Policy: after 3 failed attempts for the same username, the account is
locked for the rest of the process lifetime and returns a 403 with an
"Account locked" message.
"""

from flask import Flask, request

app = Flask(__name__)
FAILS = {}
REAL_PASSWORD = "S3cur3P@ss!"
LOCK_THRESHOLD = 3


@app.route("/login.php", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if FAILS.get(username, 0) >= LOCK_THRESHOLD:
        return "Account locked due to too many failed attempts.", 403

    if password == REAL_PASSWORD:
        FAILS[username] = 0
        return "Welcome, login successful!", 200

    FAILS[username] = FAILS.get(username, 0) + 1
    return "Login failed: incorrect password.", 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
