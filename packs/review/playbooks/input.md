title: outside input in dangerous places
classes: B1 B2 B3 B4 B5 B6 B7 B8 B9 B10 B11 B12 D2 D3
mode: both
---
Find places where text from outside reaches something powerful.

Outside input means requests, uploaded files, message queues, webhooks, database text that users wrote, and command arguments of a service.

Search for the dangerous end first, then follow the value back:
- queries built from strings (B1), system commands (B2), evaluated code and templates (B3)
- HTML written without escaping (B4), objects rebuilt from bytes (B5), file paths (B6)
- addresses the server fetches (B7), uploads that are stored and served (B8), XML parsers that load outside entities (B9)
- LDAP queries, headers and logs (B10), keys merged into objects in JavaScript (B11), redirects (B12)
- certificate or signature checks that are switched off (D3), and weak hashing for passwords or predictable tokens (D2)

Report only when you have seen where the value comes from and that nothing makes it safe on the way: parameters, allow lists, escaping, a fixed base folder. Input that only the operator controls, such as a config file, is not a finding. Fixed rules already cover simple cases in JavaScript and Python, so give more time to other languages and to values that pass through several files.
