<?php
// SPDX-License-Identifier: Apache-2.0
/**
 * zikriyon.php 0.1.0 - ZikriyonDB client. One file, no dependencies, PHP 7.4+.
 * https://zeaipc.info
 *
 *   require 'zikriyon.php';
 *   $db = new Zikriyon('http://localhost:7860', 'zk_sec_...');
 *   $db->table('users')->insert(['id' => 1, 'name' => 'Arman']);
 *   $rows = $db->query('SELECT * FROM users WHERE id = ?', [1]);
 *
 * Keep admin ("zk_sec_") keys on the server side only. Never print them in a page.
 */
declare(strict_types=1);

class ZikriyonException extends Exception
{
    private $errorCode;
    private $httpStatus;
    private $statementIndex;

    public function __construct(string $message, string $errorCode = 'error', int $httpStatus = 0, ?int $statementIndex = null)
    {
        parent::__construct($message);
        $this->errorCode = $errorCode;
        $this->httpStatus = $httpStatus;
        $this->statementIndex = $statementIndex;
    }

    /** Machine-readable code such as "forbidden", "duplicate_key", "syntax_error". */
    public function getErrorCode(): string
    {
        return $this->errorCode;
    }

    /** HTTP status (0 if the server could not be reached). */
    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }

    /** For batches: which statement failed. */
    public function getStatementIndex(): ?int
    {
        return $this->statementIndex;
    }
}

class Zikriyon
{
    const VERSION = '0.1.0';
    const OPS = [
        '=' => '=', 'eq' => '=',
        '!=' => '!=', '<>' => '!=', 'ne' => '!=',
        '<' => '<', 'lt' => '<',
        '<=' => '<=', 'lte' => '<=',
        '>' => '>', 'gt' => '>',
        '>=' => '>=', 'gte' => '>=',
        'like' => 'LIKE',
    ];
    const MAX_PARAMS_PER_STATEMENT = 900;

    private $url;
    private $key;
    private $timeout;
    private $transport;

    /**
     * @param array $options 'timeout' (seconds, default 15), 'transport' (callable, mainly for tests)
     */
    public function __construct(string $url, string $key, array $options = [])
    {
        if ($url === '') {
            throw new ZikriyonException('a server URL is required', 'invalid_config');
        }
        if ($key === '') {
            throw new ZikriyonException('an API key is required', 'invalid_config');
        }
        $this->url = rtrim($url, '/');
        $this->key = $key;
        $this->timeout = isset($options['timeout']) ? (int)$options['timeout'] : 15;
        $this->transport = $options['transport'] ?? [self::class, 'defaultTransport'];
    }

    // ---- public API ---------------------------------------------------------

    /**
     * Run one SQL statement.
     * @return array ['columns' => [...], 'rows' => [[...]], 'rows_affected' => int, 'last_insert_id' => ?int]
     */
    public function sql(string $sql, array $params = []): array
    {
        $data = $this->request('POST', '/v1/query', ['sql' => $sql, 'params' => $this->encodeParams($params)]);
        return self::decodeResult($data);
    }

    /** Run a SELECT and return the rows as associative arrays. */
    public function query(string $sql, array $params = []): array
    {
        return self::rowsToAssoc($this->sql($sql, $params));
    }

    /** The first row of a SELECT as an associative array, or null. */
    public function queryOne(string $sql, array $params = []): ?array
    {
        $rows = $this->query($sql, $params);
        return $rows ? $rows[0] : null;
    }

    /**
     * Run several statements as ONE atomic transaction.
     * Each item: "SQL" | ["SQL", [params]] | ['sql' => "SQL", 'params' => [...]]
     * @return array list of results (same shape as sql())
     */
    public function batch(array $statements): array
    {
        if (!$statements) {
            throw new ZikriyonException('batch needs at least one statement', 'invalid_argument');
        }
        $list = [];
        foreach ($statements as $s) {
            if (is_string($s)) {
                $sql = $s;
                $params = [];
            } elseif (is_array($s) && isset($s['sql'])) {
                $sql = (string)$s['sql'];
                $params = isset($s['params']) ? $s['params'] : [];
            } elseif (is_array($s) && isset($s[0])) {
                $sql = (string)$s[0];
                $params = isset($s[1]) ? $s[1] : [];
            } else {
                throw new ZikriyonException('invalid batch item', 'invalid_argument');
            }
            $list[] = ['sql' => $sql, 'params' => $this->encodeParams($params)];
        }
        $data = $this->request('POST', '/v1/batch', ['statements' => $list]);
        return array_map([self::class, 'decodeResult'], $data['results']);
    }

    /** Names of the tables this key can see. */
    public function tables(): array
    {
        $data = $this->request('GET', '/v1/tables', null);
        return $data['tables'];
    }

    /** Schema of one table. */
    public function schema(string $name): array
    {
        return $this->request('GET', '/v1/tables/' . self::ident($name), null);
    }

    /** Server health. */
    public function health(): array
    {
        return $this->request('GET', '/v1/health', null);
    }

    /** Create an end-user account (needs an app/API key). Returns ['token', 'user', 'expires']. */
    public function signup(string $email, string $password): array
    {
        return $this->request('POST', '/v1/auth/signup', ['email' => $email, 'password' => $password]);
    }

    /** Log an end user in. Returns ['token', 'user', 'expires']. */
    public function login(string $email, string $password): array
    {
        return $this->request('POST', '/v1/auth/login', ['email' => $email, 'password' => $password]);
    }

    /** End the current session (call it on a client made with withSession). */
    public function logout(): array
    {
        return $this->request('POST', '/v1/auth/logout', []);
    }

    /** The signed-in user: ['user' => ['id' => .., 'email' => ..]]. */
    public function me(): array
    {
        return $this->request('GET', '/v1/auth/me', null);
    }

    /** A client that acts as a signed-in user (row-level policies apply). */
    public function withSession(string $token): Zikriyon
    {
        return new Zikriyon($this->url, $token, ['timeout' => $this->timeout, 'transport' => $this->transport]);
    }

    /** Helper for simple operations on one table. */
    public function table(string $name): ZikriyonTable
    {
        return new ZikriyonTable($this, $name);
    }

    /** Mark a PHP string as raw bytes (BLOB). */
    public static function blob(string $bytes): array
    {
        return ['$blob' => base64_encode($bytes)];
    }

    // ---- helpers shared with ZikriyonTable -------------------------------------

    public static function ident(string $name): string
    {
        if (!preg_match('/^[A-Za-z_][A-Za-z0-9_]{0,63}$/', $name)) {
            throw new ZikriyonException(
                'invalid table or column name: ' . json_encode($name) . ' (use letters, digits and _ only)',
                'invalid_name'
            );
        }
        return $name;
    }

    public static function nonNegInt($n, string $what): int
    {
        if (!is_int($n) || $n < 0) {
            throw new ZikriyonException($what . ' must be a non-negative whole number', 'invalid_argument');
        }
        return $n;
    }

    private static function isList(array $a): bool
    {
        $i = 0;
        foreach ($a as $k => $_) {
            if ($k !== $i++) {
                return false;
            }
        }
        return true;
    }

    /** Build " WHERE ..." and append the parameters. */
    public static function buildWhere(array $where, array &$params): string
    {
        $parts = [];
        foreach ($where as $col => $v) {
            $col = self::ident((string)$col);
            if ($v === null) {
                $parts[] = "$col IS NULL";
                continue;
            }
            if (is_array($v)) {
                if (self::isList($v)) {
                    if (!$v) {
                        $parts[] = '1 = 0';
                        continue;
                    }
                    foreach ($v as $x) {
                        $params[] = $x;
                    }
                    $parts[] = "$col IN (" . implode(', ', array_fill(0, count($v), '?')) . ')';
                    continue;
                }
                $sub = [];
                foreach ($v as $op => $x) {
                    $sqlOp = self::OPS[strtolower((string)$op)] ?? null;
                    if ($sqlOp === null) {
                        throw new ZikriyonException('unknown operator: ' . $op, 'invalid_where');
                    }
                    if ($x === null) {
                        if ($sqlOp === '=') {
                            $sub[] = "$col IS NULL";
                            continue;
                        }
                        if ($sqlOp === '!=') {
                            $sub[] = "$col IS NOT NULL";
                            continue;
                        }
                        throw new ZikriyonException("cannot compare $col with null using $op", 'invalid_where');
                    }
                    $params[] = $x;
                    $sub[] = "$col $sqlOp ?";
                }
                if (!$sub) {
                    throw new ZikriyonException("empty condition for $col", 'invalid_where');
                }
                $parts[] = '(' . implode(' AND ', $sub) . ')';
                continue;
            }
            $params[] = $v;
            $parts[] = "$col = ?";
        }
        return $parts ? ' WHERE ' . implode(' AND ', $parts) : '';
    }

    /** Build " ORDER BY ..." from "name" | "-age" | ["-age","name"] | ['age' => 'desc']. */
    public static function buildOrderBy($orderBy): string
    {
        if ($orderBy === null) {
            return '';
        }
        $items = [];
        if (is_string($orderBy)) {
            $items = [$orderBy];
        } elseif (is_array($orderBy)) {
            foreach ($orderBy as $k => $v) {
                if (is_int($k)) {
                    $items[] = (string)$v;
                } else {
                    $items[] = (strtolower((string)$v) === 'desc' ? '-' : '') . $k;
                }
            }
        } else {
            throw new ZikriyonException('orderBy must be a string or an array', 'invalid_argument');
        }
        if (!$items) {
            return '';
        }
        $out = [];
        foreach ($items as $item) {
            $desc = false;
            if ($item !== '' && $item[0] === '-') {
                $desc = true;
                $item = substr($item, 1);
            }
            $out[] = self::ident($item) . ($desc ? ' DESC' : ' ASC');
        }
        return ' ORDER BY ' . implode(', ', $out);
    }

    // ---- internals ------------------------------------------------------------------

    private function encodeParams(array $params): array
    {
        $out = [];
        foreach ($params as $v) {
            $out[] = self::encodeParam($v);
        }
        return $out;
    }

    private static function encodeParam($v)
    {
        if ($v === null || is_bool($v) || is_int($v) || is_string($v)) {
            return $v;
        }
        if (is_float($v)) {
            if (!is_finite($v)) {
                throw new ZikriyonException('NaN and Infinity cannot be stored', 'invalid_params');
            }
            return $v;
        }
        if ($v instanceof DateTimeInterface) {
            // DATETIME is microseconds since 1970 (UTC)
            return ((int)$v->format('U')) * 1000000 + (int)$v->format('u');
        }
        if (is_array($v)) {
            return $v; // list/object => JSON value, or ['$blob' => base64]
        }
        throw new ZikriyonException('unsupported parameter type: ' . gettype($v), 'invalid_params');
    }

    private static function decodeValue($v)
    {
        if (is_array($v) && count($v) === 1 && isset($v['$blob']) && is_string($v['$blob'])) {
            $bytes = base64_decode($v['$blob'], true);
            return $bytes === false ? '' : $bytes;
        }
        return $v;
    }

    private static function decodeResult(array $data): array
    {
        $rows = [];
        foreach (($data['rows'] ?? []) as $row) {
            $r = [];
            foreach ($row as $v) {
                $r[] = self::decodeValue($v);
            }
            $rows[] = $r;
        }
        return [
            'columns' => $data['columns'] ?? [],
            'rows' => $rows,
            'rows_affected' => (int)($data['rows_affected'] ?? 0),
            'last_insert_id' => isset($data['last_insert_id']) ? (int)$data['last_insert_id'] : null,
        ];
    }

    private static function rowsToAssoc(array $result): array
    {
        $out = [];
        foreach ($result['rows'] as $row) {
            $out[] = array_combine($result['columns'], $row);
        }
        return $out;
    }

    private function request(string $method, string $path, ?array $body): array
    {
        $json = null;
        if ($body !== null) {
            $json = json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if ($json === false) {
                throw new ZikriyonException('cannot encode the request as JSON: ' . json_last_error_msg(), 'invalid_params');
            }
        }
        $headers = [
            'Authorization: Bearer ' . $this->key,
            'Content-Type: application/json',
            'Accept: application/json',
        ];
        [$status, $raw] = ($this->transport)($method, $this->url . $path, $headers, $json, $this->timeout);

        $data = null;
        if ($raw !== '') {
            $data = json_decode($raw, true, 512, JSON_BIGINT_AS_STRING);
        }
        if ($status < 200 || $status >= 300) {
            $err = is_array($data) && isset($data['error']) && is_array($data['error']) ? $data['error'] : null;
            throw new ZikriyonException(
                $err ? (string)($err['message'] ?? 'request failed') : "HTTP $status",
                $err ? (string)($err['code'] ?? 'error') : 'http_error',
                (int)$status,
                isset($err['statement_index']) ? (int)$err['statement_index'] : null
            );
        }
        if (!is_array($data)) {
            throw new ZikriyonException('the server sent an invalid response', 'invalid_response', (int)$status);
        }
        return $data;
    }

    /** HTTP transport: cURL if available, otherwise PHP streams. Returns [status, body]. */
    public static function defaultTransport(string $method, string $url, array $headers, ?string $body, int $timeout): array
    {
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_HTTPHEADER => $headers,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            ]);
            if ($body !== null) {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            }
            $raw = curl_exec($ch);
            if ($raw === false) {
                $err = curl_error($ch);
                curl_close($ch);
                throw new ZikriyonException('cannot reach the database server: ' . $err, 'network_error');
            }
            $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            curl_close($ch);
            return [$status, (string)$raw];
        }

        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $headers),
            'content' => $body ?? '',
            'timeout' => $timeout,
            'ignore_errors' => true,
        ]]);
        $raw = @file_get_contents($url, false, $ctx);
        if ($raw === false) {
            throw new ZikriyonException('cannot reach the database server (enable the curl extension or allow_url_fopen)', 'network_error');
        }
        $status = 0;
        $respHeaders = function_exists('http_get_last_response_headers')
            ? (http_get_last_response_headers() ?? [])
            : (get_defined_vars()['http_response_header'] ?? []);
        if (isset($respHeaders[0]) && preg_match('#HTTP/\S+\s+(\d{3})#', $respHeaders[0], $m)) {
            $status = (int)$m[1];
        }
        return [$status, (string)$raw];
    }
}

class ZikriyonTable
{
    private $db;
    private $name;

    public function __construct(Zikriyon $db, string $name)
    {
        $this->db = $db;
        $this->name = Zikriyon::ident($name);
    }

    /** insert(['id' => 1, 'name' => 'A']) => result array (see ['last_insert_id']) */
    public function insert(array $row): array
    {
        if (!$row) {
            throw new ZikriyonException('insert needs at least one column', 'invalid_argument');
        }
        $cols = array_map([Zikriyon::class, 'ident'], array_map('strval', array_keys($row)));
        $sql = 'INSERT INTO ' . $this->name . ' (' . implode(', ', $cols) . ') VALUES (' .
            implode(', ', array_fill(0, count($cols), '?')) . ')';
        return $this->db->sql($sql, array_values($row));
    }

    /** insertMany([[...], [...]]) => ['rows_affected' => n]. All rows are inserted atomically. */
    public function insertMany(array $rows): array
    {
        if (!$rows) {
            throw new ZikriyonException('insertMany needs at least one row', 'invalid_argument');
        }
        $first = reset($rows);
        $cols = array_map('strval', array_keys($first));
        foreach ($cols as $c) {
            Zikriyon::ident($c);
        }
        if (!$cols) {
            throw new ZikriyonException('rows need at least one column', 'invalid_argument');
        }
        foreach ($rows as $r) {
            if (!is_array($r) || count($r) !== count($cols) || array_diff($cols, array_map('strval', array_keys($r)))) {
                throw new ZikriyonException('every row must have the same columns', 'invalid_argument');
            }
        }
        $perStatement = max(1, intdiv(Zikriyon::MAX_PARAMS_PER_STATEMENT, count($cols)));
        $tuple = '(' . implode(', ', array_fill(0, count($cols), '?')) . ')';
        $head = 'INSERT INTO ' . $this->name . ' (' . implode(', ', $cols) . ') VALUES ';
        $statements = [];
        foreach (array_chunk(array_values($rows), $perStatement) as $chunk) {
            $params = [];
            foreach ($chunk as $r) {
                foreach ($cols as $c) {
                    $params[] = $r[$c];
                }
            }
            $statements[] = ['sql' => $head . implode(', ', array_fill(0, count($chunk), $tuple)), 'params' => $params];
        }
        if (count($statements) > 100) {
            throw new ZikriyonException('too many rows for one call; insert them in several calls', 'invalid_argument');
        }
        if (count($statements) === 1) {
            $r = $this->db->sql($statements[0]['sql'], $statements[0]['params']);
            return ['rows_affected' => $r['rows_affected']];
        }
        $total = 0;
        foreach ($this->db->batch($statements) as $r) {
            $total += $r['rows_affected'];
        }
        return ['rows_affected' => $total];
    }

    /**
     * select(['columns' => [...], 'where' => [...], 'orderBy' => ..., 'limit' => n, 'offset' => n])
     * where: ['id' => 1] | ['age' => ['>=' => 18]] | ['id' => [1, 2, 3]] | ['deleted' => null]
     * @return array list of associative rows
     */
    public function select(array $options = []): array
    {
        $cols = '*';
        if (isset($options['columns'])) {
            if (!is_array($options['columns']) || !$options['columns']) {
                throw new ZikriyonException('columns must be a non-empty array', 'invalid_argument');
            }
            $cols = implode(', ', array_map([Zikriyon::class, 'ident'], array_map('strval', $options['columns'])));
        }
        $params = [];
        $sql = "SELECT $cols FROM {$this->name}"
            . Zikriyon::buildWhere($options['where'] ?? [], $params)
            . Zikriyon::buildOrderBy($options['orderBy'] ?? null);
        if (isset($options['limit'])) {
            $sql .= ' LIMIT ' . Zikriyon::nonNegInt($options['limit'], 'limit');
        }
        if (isset($options['offset'])) {
            $sql .= ' OFFSET ' . Zikriyon::nonNegInt($options['offset'], 'offset');
        }
        return $this->db->query($sql, $params);
    }

    /** The first matching row, or null. */
    public function first(array $where = [], array $options = []): ?array
    {
        $rows = $this->select(['where' => $where, 'limit' => 1] + $options);
        return $rows ? $rows[0] : null;
    }

    /** Number of matching rows. */
    public function count(array $where = []): int
    {
        $params = [];
        $r = $this->db->sql('SELECT COUNT(*) FROM ' . $this->name . Zikriyon::buildWhere($where, $params), $params);
        return (int)$r['rows'][0][0];
    }

    /** update(['id' => 1], ['name' => 'B']). An empty $where is refused unless $all is true. */
    public function update(array $where, array $set, bool $all = false): array
    {
        if (!$set) {
            throw new ZikriyonException('update needs the values to set', 'invalid_argument');
        }
        $this->requireWhere($where, $all, 'update');
        $cols = array_map([Zikriyon::class, 'ident'], array_map('strval', array_keys($set)));
        $params = array_values($set);
        $sql = 'UPDATE ' . $this->name . ' SET ' . implode(', ', array_map(function ($c) {
            return "$c = ?";
        }, $cols)) . Zikriyon::buildWhere($where, $params);
        return $this->db->sql($sql, $params);
    }

    /** delete(['id' => 1]). An empty $where is refused unless $all is true. */
    public function delete(array $where, bool $all = false): array
    {
        $this->requireWhere($where, $all, 'delete');
        $params = [];
        return $this->db->sql('DELETE FROM ' . $this->name . Zikriyon::buildWhere($where, $params), $params);
    }

    private function requireWhere(array $where, bool $all, string $what): void
    {
        if (!$where && !$all) {
            throw new ZikriyonException(
                "$what without a condition would change every row; pass true as the last argument if that is what you want",
                'unsafe_operation'
            );
        }
    }
}