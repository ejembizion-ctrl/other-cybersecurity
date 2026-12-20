# The SAST Scan Report

**Target:** `vulnerable_sample_app`  
**Scanner:** Bandit (Python static analysis)  
**Time of Report Generation:** 2026-12-20 18:56 UTC

## Summary of Report

- **Total findings:** 11
- **Lines of code scanned:** 43
- **By severity:** HIGH: 3, MEDIUM: 4, LOW: 4
- **By confidence:** HIGH: 6, MEDIUM: 4, LOW: 1

## The Findings

### 1. [HIGH] hashlib (B324)

- **File:** `vulnerable_sample_app/app.py:38`
- **Confidence:** HIGH
- **Issue:** Use of weak MD5 hash for security. Consider usedforsecurity=False
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b324_hashlib.html

```python
37     password = request.args.get("password", "")
38     return hashlib.md5(password.encode()).hexdigest()
39
```

### 2. [HIGH] subprocess_popen_with_shell_equals_true (B602)

- **File:** `vulnerable_sample_app/app.py:45`
- **Confidence:** HIGH
- **Issue:** subprocess call with shell=True identified, security issue.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b602_subprocess_popen_with_shell_equals_true.html

```python
44     host = request.args.get("host", "localhost")
45     result = subprocess.check_output("ping -c 1 " + host, shell=True)
46     return result
```

### 3. [HIGH] flask_debug_true (B201)

- **File:** `vulnerable_sample_app/app.py:66`
- **Confidence:** MEDIUM
- **Issue:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b201_flask_debug_true.html

```python
65     # --- Issue: debug mode enabled in what looks like a production entrypoint ---
66     app.run(debug=True, host="0.0.0.0")
```

### 4. [MEDIUM] hardcoded_sql_expressions (B608)

- **File:** `vulnerable_sample_app/app.py:29`
- **Confidence:** LOW
- **Issue:** Possible SQL injection vector through string-based query construction.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html

```python
28     conn = sqlite3.connect("users.db")
29     query = "SELECT * FROM users WHERE username = '%s'" % username
30     cursor = conn.execute(query)
```

### 5. [MEDIUM] blacklist (B307)

- **File:** `vulnerable_sample_app/app.py:53`
- **Confidence:** HIGH
- **Issue:** Use of possibly insecure function - consider using safer ast.literal_eval.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_calls.html#b307-eval

```python
52     expr = request.args.get("expr", "1+1")
53     return str(eval(expr))
54
```

### 6. [MEDIUM] blacklist (B301)

- **File:** `vulnerable_sample_app/app.py:60`
- **Confidence:** HIGH
- **Issue:** Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_calls.html#b301-pickle

```python
59     data = request.get_data()
60     obj = pickle.loads(data)
61     return str(obj)
```

### 7. [MEDIUM] hardcoded_bind_all_interfaces (B104)

- **File:** `vulnerable_sample_app/app.py:66`
- **Confidence:** MEDIUM
- **Issue:** Possible binding to all interfaces.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b104_hardcoded_bind_all_interfaces.html

```python
65     # --- Issue: debug mode enabled in what looks like a production entrypoint ---
66     app.run(debug=True, host="0.0.0.0")
```

### 8. [LOW] blacklist (B403)

- **File:** `vulnerable_sample_app/app.py:11`
- **Confidence:** HIGH
- **Issue:** Consider possible security implications associated with pickle module.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_imports.html#b403-import-pickle

```python
10 import hashlib
11 import pickle
12 import sqlite3
```

### 9. [LOW] blacklist (B404)

- **File:** `vulnerable_sample_app/app.py:13`
- **Confidence:** HIGH
- **Issue:** Consider possible security implications associated with the subprocess module.
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_imports.html#b404-import-subprocess

```python
12 import sqlite3
13 import subprocess
14
```

### 10. [LOW] hardcoded_password_string (B105)

- **File:** `vulnerable_sample_app/app.py:20`
- **Confidence:** MEDIUM
- **Issue:** Possible hardcoded password: 'super-secret-api-key-12345'
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b105_hardcoded_password_string.html

```python
19 # --- Issue: hardcoded secret ---
20 SECRET_KEY = "super-secret-api-key-12345"
21 DB_PASSWORD = "admin123"
```

### 11. [LOW] hardcoded_password_string (B105)

- **File:** `vulnerable_sample_app/app.py:21`
- **Confidence:** MEDIUM
- **Issue:** Possible hardcoded password: 'admin123'
- **Reference:** https://bandit.readthedocs.io/en/1.9.4/plugins/b105_hardcoded_password_string.html

```python
20 SECRET_KEY = "super-secret-api-key-12345"
21 DB_PASSWORD = "admin123"
22
```
