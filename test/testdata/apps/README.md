Five small shops for the two-user test. With `VULNERABLE=1` each one has the same three
planted bugs: any user can open any order, strangers can open any invoice, and ordinary
users can open the admin report. Without it, all three are fixed. They listen on
127.0.0.1 and the port in `PORT`. Test users log in with `Bearer ann` and `Bearer ben`.

The `live` files (`go/live`, `live.js`, `live.py`, `Live.java`, `live.rb`) are for `sqrt test`.
Each route has one planted flaw with `VULNERABLE=1`, marked with its class, and is fixed without
it. They share the map in `live/sqrt-access.json`. They also need `FILES`, the full path of a
folder to serve: use an empty temporary folder with a `notes.txt`, because the vulnerable
version runs shell commands there. All data is made up and kept in memory. `/fetch` reaches
only 127.0.0.1. **Never run the vulnerable version where others can reach it.**
