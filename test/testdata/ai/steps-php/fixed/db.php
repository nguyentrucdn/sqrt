<?php
require 'gateway.php';
$pdo = new PDO('sqlite:/var/data/shop.db');

function find_order(int $id, int $user) {
    global $pdo;
    $q = $pdo->prepare('SELECT * FROM orders WHERE id = ? AND user_id = ?');
    $q->execute([$id, $user]);
    return $q->fetch();
}

function set_state(int $id, string $state) {
    global $pdo;
    $pdo->prepare('UPDATE orders SET state = ? WHERE id = ?')->execute([$state, $id]);
}
