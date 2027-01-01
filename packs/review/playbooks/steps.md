title: steps that can be skipped
classes: A10 A6 H1 H2 H3 C8
mode: own
words: (?i)otp|mfa|2fa|two.?factor|verif|approv|payment|checkout|invoice|refund|transfer|withdraw|balance|coupon|discount|voucher|order|webhook|reset.?password|step|status|paid|signature
---
Find rules that the server trusts the user to follow.

Look for actions that should only work after something else:
- second login step: is a full session given before the code is checked? Can the last step be called alone? Are wrong codes counted (A6)?
- payment: is an order marked as paid because the browser said so, or a page was visited? Is the price or amount taken from the request (H2)?
- approval: can the person who asked also approve? Is the state checked before it changes?
- password or email change: is the token tied to the account, used once, and time limited?

Also look for:
- H1: a value is read, checked, then changed in separate steps without a transaction, lock or single conditional update. Balances, stock, coupons and one-time codes matter most.
- H3: a webhook that is acted on before its signature is checked.
- C8: an error that lets the action continue, such as a catch block that returns true.

Map the steps in order, then check whether the server itself enforces that order. Quote the line that acts without checking.
