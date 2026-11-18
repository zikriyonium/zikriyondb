<?php
// php -S 0.0.0.0:8000 -t examples/todo      then open http://localhost:8000/list.php
// Set ZIKRIYON_URL and ZIKRIYON_KEY in the environment (keep the key out of your code).
require __DIR__ . '/../../clients/php/zikriyon.php';

$db = new Zikriyon(getenv('ZIKRIYON_URL') ?: 'http://localhost:7860', getenv('ZIKRIYON_KEY') ?: '');
try {
    $todos = $db->table('todos')->select(['orderBy' => 'id']);
} catch (ZikriyonException $e) {
    http_response_code(500);
    exit('Database error: ' . htmlspecialchars($e->getMessage()));
}
?>
<!doctype html>
<meta charset="utf-8">
<title>Todos (PHP)</title>
<h1>Todos</h1>
<ul>
<?php foreach ($todos as $t): ?>
  <li><?= $t['done'] ? '✓' : '○' ?> <?= htmlspecialchars((string)$t['title']) ?></li>
<?php endforeach; ?>
</ul>