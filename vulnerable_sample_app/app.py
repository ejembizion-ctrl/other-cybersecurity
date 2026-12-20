"""
THIS IS A VULNERABLE-BY-DESIGN SAMPLE APP
-
This file exists ONLY as a scan target to demonstrate the SAST wrapper
in this repo. It deliberately contains common security anti-patterns
so the scanner has real issues to find. Do NOT deploy this code or use
any of these patterns in a real world application.
"""

import hashlib
import pickle
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)

SECRET_KEY = "super-secret-api-key-12345"
DB_PASSWORD = "admin123"


@app.route("/user")
def get_user():
    # SQL injection via string formatting
    username = request.args.get("username", "")
    conn = sqlite3.connect("users.db")
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor = conn.execute(query)
    return str(cursor.fetchall())


@app.route("/hash")
def hash_password():
    # weak hashing algorithm (MD5) for passwords
    password = request.args.get("password", "")
    return hashlib.md5(password.encode()).hexdigest()


@app.route("/run")
def run_command():
    # command injection via unsanitized shell call
    host = request.args.get("host", "localhost")
    result = subprocess.check_output("ping -c 1 " + host, shell=True)
    return result


@app.route("/eval")
def eval_expr():
    # use of eval() on user-controlled input
    expr = request.args.get("expr", "1+1")
    return str(eval(expr))


@app.route("/load", methods=["POST"])
def load_object():
    # insecure deserialization
    data = request.get_data()
    obj = pickle.loads(data)
    return str(obj)


if __name__ == "__main__":
    # debug mode enabled in what looks like a production entrypoint
    app.run(debug=True, host="0.0.0.0")
