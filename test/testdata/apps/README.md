Five small shops for the two-user test. With `VULNERABLE=1` each one has the same three
planted bugs: any user can open any order, strangers can open any invoice, and ordinary
users can open the admin report. Without it, all three are fixed. They listen on
127.0.0.1 and the port in `PORT`. Test users log in with `Bearer ann` and `Bearer ben`.
