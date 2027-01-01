<?php
require 'db.php';
session_start();
if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }

$order = find_order((int) $_GET['order'], $_SESSION['user_id']);
if (!$order) { http_response_code(404); exit; }

if (amount_paid($order['payment_id']) >= (int) $order['total_cents']) {
    set_state($order['id'], 'paid');
}
header('Location: /thanks.php?order=' . $order['id']);
