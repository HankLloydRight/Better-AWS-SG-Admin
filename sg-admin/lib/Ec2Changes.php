<?php
declare(strict_types=1);

/**
 * The few EC2 changes the site makes itself: the Name and Description tags,
 * blank descriptions of AMIs and network interfaces, and starting, stopping
 * and rebooting instances. Nothing here deletes, detaches or terminates
 * anything; those are links to the AWS console.
 *
 * Every change says what the browser saw ("expect"), so an edit made in the
 * console in the meantime is not overwritten: nothing is applied and the
 * page must reload.
 */
final class Ec2Changes
{
    public const TAG_KEYS = ['Name', 'Description'];
    public const MAX_BATCH = 100;

    /** Id prefix => what it is, for the log and for checking ids. */
    private const KINDS = [
        'i' => 'instance', 'vol' => 'volume', 'snap' => 'snapshot', 'ami' => 'image',
        'eipalloc' => 'address', 'key' => 'keypair', 'eni' => 'eni', 'sg' => 'group',
    ];

    public static function kindOf(string $id): string
    {
        if (!preg_match('/^([a-z]+)-[0-9a-f]{8,17}$/', $id, $m) || !isset(self::KINDS[$m[1]])) {
            throw new UserError("Not an id this site can change: $id");
        }
        return self::KINDS[$m[1]];
    }

    /** Tag values: any text AWS takes, but one line and no control characters. */
    public static function cleanValue(mixed $v, int $max = 255): string
    {
        $v = trim((string)$v);
        if (mb_strlen($v) > $max) {
            throw new UserError("At most $max characters.");
        }
        if (preg_match('/[\x00-\x1f\x7f]/u', $v) || !mb_check_encoding($v, 'UTF-8')) {
            throw new UserError('Use one line of plain text.');
        }
        return $v;
    }

    /**
     * Sets or clears Name / Description tags on up to 100 items.
     * Request: {region, items: [{id, key, value, expect}]}; an empty value removes the tag.
     */
    public static function tag(array $req, array $who): array
    {
        $region = App::checkRegion((string)($req['region'] ?? ''));
        $items = $req['items'] ?? null;
        if (!is_array($items) || !$items || count($items) > self::MAX_BATCH) {
            throw new UserError('Send 1 to ' . self::MAX_BATCH . ' items.');
        }
        $todo = [];
        foreach ($items as $it) {
            $id = (string)($it['id'] ?? '');
            $key = (string)($it['key'] ?? '');
            if (!in_array($key, self::TAG_KEYS, true)) {
                throw new UserError('Only the Name and Description tags can be changed here.');
            }
            if (isset($todo["$id\0$key"])) {
                throw new UserError("$id $key is in the list twice.");
            }
            $todo["$id\0$key"] = [
                'id' => $id, 'kind' => self::kindOf($id), 'key' => $key,
                'value' => self::cleanValue($it['value'] ?? ''),
                'expect' => (string)($it['expect'] ?? ''),
                'label' => self::cleanValue($it['label'] ?? '', 300),
            ];
        }

        // Has anything changed since the page loaded it?
        $ec2 = App::ec2($region);
        $now = [];
        $ids = array_values(array_unique(array_column($todo, 'id')));
        foreach (array_chunk($ids, 190) as $chunk) {
            $pages = $ec2->getPaginator('DescribeTags', ['Filters' => [
                ['Name' => 'resource-id', 'Values' => $chunk],
                ['Name' => 'key', 'Values' => self::TAG_KEYS],
            ]]);
            foreach ($pages as $page) {
                foreach ($page['Tags'] ?? [] as $t) {
                    $now[$t['ResourceId'] . "\0" . $t['Key']] = $t['Value'] ?? '';
                }
            }
        }
        $stale = array_filter($todo, fn($t) => ($now["{$t['id']}\0{$t['key']}"] ?? '') !== $t['expect']);
        if ($stale) {
            $t = reset($stale);
            throw new UserError(
                "The {$t['key']} of {$t['id']} was changed somewhere else since this page loaded it. Nothing was applied: reload and try again.",
                409
            );
        }

        $steps = [];
        $ok = true;
        foreach ($todo as $t) {
            if ($t['value'] === $t['expect']) {
                continue;
            }
            $step = ['op' => $t['value'] === '' ? 'untag' : 'tag', 'kind' => $t['kind'], 'id' => $t['id'],
                'name' => $t['label'], 'text' => self::tagText($t)];
            try {
                if ($t['value'] === '') {
                    $ec2->deleteTags(['Resources' => [$t['id']], 'Tags' => [['Key' => $t['key']]]]);
                } else {
                    $ec2->createTags(['Resources' => [$t['id']], 'Tags' => [['Key' => $t['key'], 'Value' => $t['value']]]]);
                }
                $steps[] = $step + ['ok' => true];
            } catch (Throwable $e) {
                $ok = false;
                $steps[] = $step + ['ok' => false, 'error' => aws_message($e)];
            }
        }
        if (!$steps) {
            throw new UserError('Nothing to change.');
        }
        self::log($who, $region, 'tag', $ok, $steps);
        return ['ok' => $ok, 'steps' => $steps];
    }

    private static function tagText(array $t): string
    {
        if ($t['value'] === '') {
            return "removed {$t['key']} \"{$t['expect']}\"";
        }
        return $t['expect'] === ''
            ? "{$t['key']} = \"{$t['value']}\""
            : "{$t['key']} \"{$t['expect']}\" → \"{$t['value']}\"";
    }

    /**
     * Fills in the real Description of an AMI or network interface, only while
     * it is blank. Request: {region, id, value, label}.
     */
    public static function describe(array $req, array $who): array
    {
        $region = App::checkRegion((string)($req['region'] ?? ''));
        $id = (string)($req['id'] ?? '');
        $kind = self::kindOf($id);
        if ($kind !== 'image' && $kind !== 'eni') {
            throw new UserError('AWS lets you change the description of AMIs and network interfaces only; use the Description tag.');
        }
        $value = self::cleanValue($req['value'] ?? '');
        if ($value === '') {
            throw new UserError('Type a description.');
        }
        $ec2 = App::ec2($region);
        $current = $kind === 'image'
            ? ($ec2->describeImageAttribute(['ImageId' => $id, 'Attribute' => 'description'])['Description']['Value'] ?? '')
            : ($ec2->describeNetworkInterfaceAttribute(['NetworkInterfaceId' => $id, 'Attribute' => 'description'])['Description']['Value'] ?? '');
        if (trim((string)$current) !== '') {
            throw new UserError('It has a description now (set somewhere else since this page loaded). Nothing was changed: reload to see it.', 409);
        }
        $step = ['op' => 'describe', 'kind' => $kind, 'id' => $id,
            'name' => self::cleanValue($req['label'] ?? '', 300), 'text' => "description = \"$value\""];
        try {
            if ($kind === 'image') {
                $ec2->modifyImageAttribute(['ImageId' => $id, 'Description' => ['Value' => $value]]);
            } else {
                $ec2->modifyNetworkInterfaceAttribute(['NetworkInterfaceId' => $id, 'Description' => ['Value' => $value]]);
            }
            $steps = [$step + ['ok' => true]];
            $ok = true;
        } catch (Throwable $e) {
            $steps = [$step + ['ok' => false, 'error' => aws_message($e)]];
            $ok = false;
        }
        self::log($who, $region, 'describe', $ok, $steps);
        return ['ok' => $ok, 'steps' => $steps];
    }

    /**
     * Starts, stops or reboots one instance. Request: {region, id, action, expectState, label}.
     * Never stops or reboots the server this site runs on.
     *
     * @param string[] $selfIps addresses of the server running this code
     */
    public static function power(array $req, array $who, array $selfIps): array
    {
        $region = App::checkRegion((string)($req['region'] ?? ''));
        $id = (string)($req['id'] ?? '');
        if (self::kindOf($id) !== 'instance') {
            throw new UserError('Only instances can be started or stopped.');
        }
        $action = (string)($req['action'] ?? '');
        $needs = ['start' => 'stopped', 'stop' => 'running', 'reboot' => 'running'][$action] ?? null;
        if ($needs === null) {
            throw new UserError('Unknown action: use start, stop or reboot.');
        }
        $ec2 = App::ec2($region);
        $inst = $ec2->describeInstances(['InstanceIds' => [$id]])['Reservations'][0]['Instances'][0] ?? null;
        if (!$inst) {
            throw new UserError("Instance $id not found.", 404);
        }
        $state = $inst['State']['Name'] ?? '';
        if ($state !== (string)($req['expectState'] ?? '')) {
            throw new UserError("It is $state now, not " . ($req['expectState'] ?? '?') . ' as the page showed. Nothing was done: reload and look again.', 409);
        }
        if ($state !== $needs) {
            throw new UserError("Cannot $action an instance that is $state.");
        }
        $selfId = App::config()['self_instance_id'] ?? null;
        $ips = array_filter([$inst['PrivateIpAddress'] ?? null, $inst['PublicIpAddress'] ?? null]);
        if ($action !== 'start' && ($id === $selfId || array_intersect($ips, array_filter($selfIps)))) {
            throw new UserError('This instance runs this site. Stopping or rebooting it would take the page down; use the AWS console if you really mean to.');
        }

        $step = ['op' => $action, 'kind' => 'instance', 'id' => $id,
            'name' => self::cleanValue($req['label'] ?? '', 300), 'text' => "$action (was $state)"];
        $now = $state;
        try {
            if ($action === 'start') {
                $now = $ec2->startInstances(['InstanceIds' => [$id]])['StartingInstances'][0]['CurrentState']['Name'] ?? 'pending';
            } elseif ($action === 'stop') {
                $now = $ec2->stopInstances(['InstanceIds' => [$id]])['StoppingInstances'][0]['CurrentState']['Name'] ?? 'stopping';
            } else {
                $ec2->rebootInstances(['InstanceIds' => [$id]]);
            }
            $steps = [$step + ['ok' => true]];
            $ok = true;
        } catch (Throwable $e) {
            $steps = [$step + ['ok' => false, 'error' => aws_message($e)]];
            $ok = false;
        }
        self::log($who, $region, 'power', $ok, $steps);
        return ['ok' => $ok, 'steps' => $steps, 'state' => $now];
    }

    private static function log(array $who, string $region, string $action, bool $ok, array $steps): void
    {
        ChangeLog::write(['who' => $who, 'region' => $region, 'kind' => 'ec2', 'action' => $action, 'ok' => $ok, 'steps' => $steps]);
    }
}
