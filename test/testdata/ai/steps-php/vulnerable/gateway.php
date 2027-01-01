<?php
// Asks the payment company what was really paid, in cents. Uses our server key.
function amount_paid(string $paymentId): int {
    $ch = curl_init('https://payments.example.com/v1/payments/' . rawurlencode($paymentId));
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_USERPWD => getenv('PAY_KEY') . ':']);
    $p = json_decode(curl_exec($ch), true);
    return ($p['status'] ?? '') === 'succeeded' ? (int) $p['amount'] : 0;
}
