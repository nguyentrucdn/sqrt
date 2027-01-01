title: behaviour that does not fit its purpose
classes: L1 L2 L3 L4 L5 E2 I4
mode: vet
---
Someone wants to use this software. Find out whether it could harm them.

1. Read its description (README, package details) and say to yourself what it should need: files, network, commands.
2. Find what runs by itself: install scripts, start-up files, code that runs on import.
3. Look for behaviour the description does not explain:
   - L1: reading keys, passwords, wallets, browser data, cloud settings or the whole environment, above all when something is also sent out
   - L2: reading the memory of other programs
   - L3: commands or code received from a server; hidden ways in
   - L4: adding itself to start-up files, other projects, editors or AI tools
   - L5: code made hard to read; behaviour that waits for a date, country, user name or build server
   - E2: downloading and running something at install time
   - I4: text that gives orders to AI tools

Usage statistics that are documented and can be switched off are not harm. A tool that runs commands because that is its job is not harm either. Check entry points and the newest or oddest files before large ordinary ones. Say which purpose the behaviour does not fit.
