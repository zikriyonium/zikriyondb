<?php
// Run:  php clients/php/test.php     (no server needed: uses a fake transport)
declare(strict_types=1);
require __DIR__ . '/zikriyon.php';

$passed = 0;
$failed = 0;
function check($cond, string $name): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "ok  - $name\n";
    } else {
        $failed++;
        echo "FAIL - $name\n";
    }
}
function throwsCode(callable $f, string $code): bool
{
    try {
        $f();
    } catch (ZikriyonException $e) {
        return $e->getErrorCode() === $code;
    }
    return false;
}

$calls = [];
$queue = [];
$transport = function (string $method, string $url, array $headers, ?string $body, int $timeout) use (&$calls, &$queue): array {
    $calls[] = ['method' => $method, 'url' => $url, 'headers' => $headers, 'body' => $body === null ? null : json_decode($body, true)];
    if ($queue) {
        return array_shift($queue);
    }
    return [200, json_encode(['columns' => [], 'rows' => [], 'rows_affected' => 0, 'last_insert_id' => null])];
};
function ok(array $data): array
{
    return [200, json_encode($data)];
}
$db = new Zikriyon('http://h:7860/', 'KEY', ['transport' => $transport]);

// insert
$queue = [ok(['columns' => [], 'rows' => [], 'rows_affected' => 1, 'last_insert_id' => 7])];
$r = $db->table('users')->insert(['name' => 'A', 'age' => 3]);
check($calls[0]['url'] === 'http://h:7860/v1/query', 'url is joined without a double slash');
check(in_array('Authorization: Bearer KEY', $calls[0]['headers'], true), 'sends the bearer key');
check($calls[0]['body']['sql'] === 'INSERT INTO users (name, age) VALUES (?, ?)', 'insert SQL');
check($calls[0]['body']['params'] === ['A', 3], 'insert params');
check($r['last_insert_id'] === 7 && $r['rows_affected'] === 1, 'insert result');

// select
$calls = [];
$queue = [ok(['columns' => ['id', 'name'], 'rows' => [[1, 'A']], 'rows_affected' => 0, 'last_insert_id' => null])];
$rows = $db->table('users')->select([
    'columns' => ['id', 'name'],
    'where' => ['age' => ['>=' => 18], 'city' => 'X', 'deleted' => null, 'id' => [1, 2]],
    'orderBy' => ['-age', 'name'], 'limit' => 10, 'offset' => 5,
]);
check($calls[0]['body']['sql'] === 'SELECT id, name FROM users WHERE (age >= ?) AND city = ? AND deleted IS NULL AND id IN (?, ?) ORDER BY age DESC, name ASC LIMIT 10 OFFSET 5', 'select SQL');
check($calls[0]['body']['params'] === [18, 'X', 1, 2], 'select params');
check($rows === [['id' => 1, 'name' => 'A']], 'rows become associative arrays');

// empty IN, orderBy map
$calls = [];
$db->table('t')->select(['where' => ['id' => []], 'orderBy' => ['name' => 'desc']]);
check($calls[0]['body']['sql'] === 'SELECT * FROM t WHERE 1 = 0 ORDER BY name DESC', 'empty IN matches nothing');

// update / delete
$calls = [];
$db->table('users')->update(['id' => 1], ['name' => 'B', 'age' => 4]);
check($calls[0]['body']['sql'] === 'UPDATE users SET name = ?, age = ? WHERE id = ?', 'update SQL');
check($calls[0]['body']['params'] === ['B', 4, 1], 'SET params come before WHERE params');
check(throwsCode(function () use ($db) { $db->table('t')->update([], ['a' => 1]); }, 'unsafe_operation'), 'update without condition refused');
check(throwsCode(function () use ($db) { $db->table('t')->delete([]); }, 'unsafe_operation'), 'delete without condition refused');
$calls = [];
$db->table('t')->delete([], true);
check($calls[0]['body']['sql'] === 'DELETE FROM t', 'delete all when asked explicitly');

// count
$calls = [];
$queue = [ok(['columns' => ['c'], 'rows' => [[5]], 'rows_affected' => 0, 'last_insert_id' => null])];
check($db->table('t')->count(['a' => 1]) === 5, 'count returns an int');

// injection attempts never reach the server
$calls = [];
check(throwsCode(function () use ($db) { $db->table('users; DROP TABLE users'); }, 'invalid_name'), 'bad table name');
check(throwsCode(function () use ($db) { $db->table('t')->select(['where' => ['a = 1 OR x' => 1]]); }, 'invalid_name'), 'bad column name');
check(throwsCode(function () use ($db) { $db->table('t')->select(['orderBy' => 'name; --']); }, 'invalid_name'), 'bad orderBy');
check(throwsCode(function () use ($db) { $db->table('t')->select(['where' => ['a' => ['bogus' => 1]]]); }, 'invalid_where'), 'bad operator');
check(throwsCode(function () use ($db) { $db->table('t')->select(['limit' => -1]); }, 'invalid_argument'), 'negative limit');
check(count($calls) === 0, 'nothing was sent');

// parameter encoding
$calls = [];
$db->sql('SELECT ?, ?, ?, ?, ?', [new DateTimeImmutable('@1'), Zikriyon::blob("\x01\x02\x03"), 1.5, null, ['a' => [1]]]);
check($calls[0]['body']['params'] === [1000000, ['$blob' => 'AQID'], 1.5, null, ['a' => [1]]], 'DateTime, blob, float, null, JSON');
check(throwsCode(function () use ($db) { $db->sql('SELECT ?', [NAN]); }, 'invalid_params'), 'NaN rejected');
check(throwsCode(function () use ($db) { $db->sql('SELECT ?', [new stdClass()]); }, 'invalid_params'), 'objects rejected');

// blob decoding
$queue = [ok(['columns' => ['b'], 'rows' => [[['$blob' => 'AQID']]], 'rows_affected' => 0, 'last_insert_id' => null])];
$r = $db->sql('SELECT b FROM t');
check($r['rows'][0][0] === "\x01\x02\x03", 'blob results become raw strings');

// errors
$queue = [[403, json_encode(['error' => ['code' => 'forbidden', 'message' => "this key may not read table 'x'"]])]];
try {
    $db->sql('SELECT * FROM x');
    check(false, 'server errors throw');
} catch (ZikriyonException $e) {
    check($e->getErrorCode() === 'forbidden' && $e->getHttpStatus() === 403 && strpos($e->getMessage(), 'may not read') !== false, 'server errors become ZikriyonException');
}

// batch
$calls = [];
$queue = [
    ok(['results' => [
        ['columns' => [], 'rows' => [], 'rows_affected' => 1, 'last_insert_id' => null],
        ['columns' => [], 'rows' => [], 'rows_affected' => 2, 'last_insert_id' => null],
    ]]),
    [409, json_encode(['error' => ['code' => 'duplicate_key', 'message' => 'dup', 'statement_index' => 1]])],
];
$res = $db->batch(['DELETE FROM a', ['INSERT INTO a VALUES (?)', [1]]]);
check($calls[0]['url'] === 'http://h:7860/v1/batch', 'batch url');
check($calls[0]['body']['statements'] === [['sql' => 'DELETE FROM a', 'params' => []], ['sql' => 'INSERT INTO a VALUES (?)', 'params' => [1]]], 'batch items are normalized');
check(count($res) === 2 && $res[1]['rows_affected'] === 2, 'batch results');
try {
    $db->batch([['sql' => 'X']]);
    check(false, 'batch error throws');
} catch (ZikriyonException $e) {
    check($e->getErrorCode() === 'duplicate_key' && $e->getStatementIndex() === 1, 'batch errors carry the statement index');
}

// insertMany
$calls = [];
$queue = [ok(['columns' => [], 'rows' => [], 'rows_affected' => 2, 'last_insert_id' => null])];
$r = $db->table('t')->insertMany([['a' => 1, 'b' => 'x'], ['a' => 2, 'b' => 'y']]);
check($calls[0]['body']['sql'] === 'INSERT INTO t (a, b) VALUES (?, ?), (?, ?)', 'insertMany makes one statement');
check($calls[0]['body']['params'] === [1, 'x', 2, 'y'] && $r['rows_affected'] === 2, 'insertMany params');
check(throwsCode(function () use ($db) { $db->table('t')->insertMany([['a' => 1], ['b' => 2]]); }, 'invalid_argument'), 'rows must match');

// config
check(throwsCode(function () { new Zikriyon('', 'K'); }, 'invalid_config'), 'URL required');
check(throwsCode(function () { new Zikriyon('http://h', ''); }, 'invalid_config'), 'key required');

// auth helpers
$calls = [];
$queue = [ok(['token' => 'zk_ses_abc', 'user' => ['id' => 1, 'email' => 'a@b.co'], 'expires' => 1])];
$s = $db->signup('a@b.co', 'pw-123456');
check($calls[0]['url'] === 'http://h:7860/v1/auth/signup', 'signup url');
check($calls[0]['body'] === ['email' => 'a@b.co', 'password' => 'pw-123456'], 'signup body');
$user = $db->withSession($s['token']);
$calls = [];
$user->query('SELECT 1');
check(in_array('Authorization: Bearer zk_ses_abc', $calls[0]['headers'], true), 'withSession switches the token');

echo "\n$passed passed, $failed failed\n";
exit($failed ? 1 : 0);