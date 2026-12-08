<?php
declare(strict_types=1);

/** Append-only record of every change, one JSON object per line. */
final class ChangeLog
{
    private static function path(): string
    {
        return App::config()['data_dir'] . '/changes.jsonl';
    }

    public static function write(array $entry): void
    {
        $entry = ['time' => gmdate('Y-m-d\TH:i:s\Z')] + $entry;
        $line = json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        if (file_put_contents(self::path(), $line, FILE_APPEND | LOCK_EX) === false) {
            error_log('sg-admin: could not write change log: ' . $line);
        }
    }

    /** Newest first. */
    public static function recent(int $limit = 300): array
    {
        $path = self::path();
        if (!is_file($path)) {
            return [];
        }
        $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $out = [];
        foreach (array_reverse(array_slice($lines, -$limit)) as $l) {
            $e = json_decode($l, true);
            if (is_array($e)) {
                $out[] = $e;
            }
        }
        return $out;
    }
}
