<?php
require 'db.php';
session_start();
if (!isset($_SESSION['user_id'])) { http_response_code(401); exit; }
$order = find_order((int) $_POST['order'], $_SESSION['user_id']);
if (!$order) { http_response_code(404); exit; }
$back = 'https://shop.example.com/payment_return.php?order=' . $order['id'];
header('Location: https://payments.example.com/pay?ref=' . rawurlencode($order['payment_id']) . '&amount=' . $order['total_cents'] . '&return=' . rawurlencode($back));
