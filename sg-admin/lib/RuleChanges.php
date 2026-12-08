<?php
declare(strict_types=1);

/**
 * Validates and applies one batch of edits to one security group.
 *
 * The browser sends the fingerprints of the rules it was showing ("base").
 * If the group's rules on AWS no longer match, nothing is applied: someone
 * (or the console) changed the group in the meantime and the user must look
 * again. New rules are added first and old ones removed last, so swapping a
 * rule never leaves a gap in access.
 */
final class RuleChanges
{
    public const EXPIRY_HOURS = [1, 2, 4, 8, 24, 72, 168];
    private const DESC_RE = '/^[a-zA-Z0-9. _\-:\/()#,@\[\]+=&;{}!$*]*$/';

    public static function fingerprint(array $rule): string
    {
        return substr(sha1(json_encode([
            $rule['egress'], $rule['proto'], $rule['from'], $rule['to'],
            $rule['cidr4'], $rule['cidr6'], $rule['prefixList'], $rule['refGroup'],
            $rule['description'],
        ])), 0, 16);
    }

    /** @return array{steps: array, ok: bool} */
    public static function apply(array $req, array $who): array
    {
        $region = App::checkRegion((string)($req['region'] ?? ''));
        $groupId = (string)($req['groupId'] ?? '');
        if (!preg_match('/^sg-[0-9a-f]{8,17}$/', $groupId)) {
            throw new UserError('Bad group id.');
        }
        $add = array_map([self::class, 'parseRule'], self::list($req, 'add'));
        $modify = self::list($req, 'modify');
        $remove = array_values(array_unique(array_map('strval', self::list($req, 'remove'))));
        if (!$add && !$modify && !$remove) {
            throw new UserError('Nothing to change.');
        }

        // 1. Has the group changed since the browser loaded it?
        $current = [];
        foreach (Inventory::groupRules($region, $groupId) as $r) {
            $current[$r['id']] = $r;
        }
        $base = [];
        foreach (self::list($req, 'base') as $b) {
            $base[(string)($b['id'] ?? '')] = (string)($b['fp'] ?? '');
        }
        $now = array_map([self::class, 'fingerprint'], $current);
        ksort($base);
        ksort($now);
        if ($base !== $now) {
            throw new UserError(
                'This group was changed somewhere else since you opened it. Nothing was applied: reload and make your edits again.',
                409
            );
        }

        // 2. Validate edits of existing rules against what is there now.
        $mods = [];
        foreach ($modify as $m) {
            $id = (string)($m['id'] ?? '');
            if (!isset($current[$id])) {
                throw new UserError("Rule $id is not in this group.");
            }
            $rule = self::parseRule($m);
            if ($rule['egress'] !== $current[$id]['egress']) {
                throw new UserError('A rule cannot switch between inbound and outbound; delete it and add a new one.');
            }
            $mods[$id] = $rule;
        }
        foreach ($remove as $id) {
            if (!isset($current[$id])) {
                throw new UserError("Rule $id is not in this group.");
            }
            if (isset($mods[$id])) {
                throw new UserError("Rule $id is both edited and deleted.");
            }
        }

        // 3. Apply: add, then modify, then remove. Stop at the first failure.
        $ec2 = App::ec2($region);
        $tag = App::config()['expiry_tag'];
        $steps = [];
        $ok = true;
        try {
            foreach ($add as $r) {
                $args = ['GroupId' => $groupId, 'IpPermissions' => [self::permission($r)]];
                if ($r['expiresHours']) {
                    $args['TagSpecifications'] = [[
                        'ResourceType' => 'security-group-rule',
                        'Tags' => [['Key' => $tag, 'Value' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600 * $r['expiresHours'])]],
                    ]];
                }
                $step = ['op' => 'add', 'rule' => self::describe($r)];
                $res = $r['egress']
                    ? $ec2->authorizeSecurityGroupEgress($args)
                    : $ec2->authorizeSecurityGroupIngress($args);
                $step['ruleId'] = $res['SecurityGroupRules'][0]['SecurityGroupRuleId'] ?? null;
                $steps[] = $step + ['ok' => true];
            }
            if ($mods) {
                $list = [];
                foreach ($mods as $id => $r) {
                    $list[] = ['SecurityGroupRuleId' => $id, 'SecurityGroupRule' => self::modifySpec($r)];
                }
                $ec2->modifySecurityGroupRules(['GroupId' => $groupId, 'SecurityGroupRules' => $list]);
                foreach ($mods as $id => $r) {
                    $steps[] = ['op' => 'modify', 'ruleId' => $id, 'from' => self::describe($current[$id]), 'rule' => self::describe($r), 'ok' => true];
                }
            }
            foreach ([false, true] as $egress) {
                $ids = array_values(array_filter($remove, fn($id) => $current[$id]['egress'] === $egress));
                if (!$ids) {
                    continue;
                }
                $args = ['GroupId' => $groupId, 'SecurityGroupRuleIds' => $ids];
                $egress ? $ec2->revokeSecurityGroupEgress($args) : $ec2->revokeSecurityGroupIngress($args);
                foreach ($ids as $id) {
                    $steps[] = ['op' => 'remove', 'ruleId' => $id, 'rule' => self::describe($current[$id]), 'ok' => true];
                }
            }
        } catch (Throwable $e) {
            $ok = false;
            $steps[] = ['op' => 'error', 'ok' => false, 'error' => aws_message($e)];
        }

        ChangeLog::write([
            'who' => $who, 'region' => $region, 'groupId' => $groupId,
            'ok' => $ok, 'steps' => $steps,
        ]);
        return ['ok' => $ok, 'steps' => $steps];
    }

    private static function list(array $req, string $key): array
    {
        $v = $req[$key] ?? [];
        if (!is_array($v) || !array_is_list($v) || count($v) > 200) {
            throw new UserError("Bad '$key' list.");
        }
        return $v;
    }

    /** Checks one rule from the browser and returns it in our flat shape. */
    public static function parseRule(mixed $in): array
    {
        if (!is_array($in)) {
            throw new UserError('Bad rule.');
        }
        $proto = strtolower(trim((string)($in['proto'] ?? '')));
        $proto = match ($proto) {
            'all', '-1' => '-1',
            'tcp', '6' => 'tcp',
            'udp', '17' => 'udp',
            'icmp', '1' => 'icmp',
            'icmpv6', '58' => 'icmpv6',
            default => ctype_digit($proto) && (int)$proto <= 255 ? $proto : throw new UserError("Unknown protocol: $proto"),
        };
        $from = self::int($in['from'] ?? -1);
        $to = self::int($in['to'] ?? -1);
        if ($proto === 'tcp' || $proto === 'udp') {
            if ($from < 0 || $to > 65535 || $from > $to) {
                throw new UserError("Bad port range: $from-$to");
            }
        } elseif ($proto === 'icmp' || $proto === 'icmpv6') {
            if ($from < -1 || $from > 255 || $to < -1 || $to > 255) {
                throw new UserError('Bad ICMP type or code.');
            }
        } else {
            $from = $to = -1;
        }

        $rule = [
            'egress' => (bool)($in['egress'] ?? false),
            'proto' => $proto, 'from' => $from, 'to' => $to,
            'cidr4' => null, 'cidr6' => null, 'prefixList' => null, 'refGroup' => null,
            'description' => trim((string)($in['description'] ?? '')),
            'expiresHours' => self::int($in['expiresHours'] ?? 0),
        ];
        if ($rule['expiresHours'] && !in_array($rule['expiresHours'], self::EXPIRY_HOURS, true)) {
            throw new UserError('Bad expiry.');
        }
        if (strlen($rule['description']) > 255 || !preg_match(self::DESC_RE, $rule['description'])) {
            throw new UserError('Descriptions may use letters, digits, spaces and . _ - : / ( ) # , @ [ ] + = & ; { } ! $ * only (max 255).');
        }

        $target = trim((string)($in['target'] ?? ''));
        if (preg_match('/^sg-[0-9a-f]{8,17}$/', $target)) {
            $rule['refGroup'] = $target;
        } elseif (preg_match('/^pl-[0-9a-f]{8,17}$/', $target)) {
            $rule['prefixList'] = $target;
        } else {
            [$cidr, $v6] = self::cidr($target);
            $rule[$v6 ? 'cidr6' : 'cidr4'] = $cidr;
        }
        return $rule;
    }

    private static function int(mixed $v): int
    {
        if (is_int($v)) {
            return $v;
        }
        if (is_string($v) && preg_match('/^-?\d{1,6}$/', $v)) {
            return (int)$v;
        }
        throw new UserError('Expected a number.');
    }

    /** "10.1.2.3/16" -> ["10.1.0.0/16", false]; a bare address gets /32 or /128. */
    public static function cidr(string $s): array
    {
        if ($s === '') {
            throw new UserError('Every rule needs a source or destination.');
        }
        [$ip, $len] = array_pad(explode('/', $s, 2), 2, null);
        $bin = @inet_pton($ip);
        if ($bin === false) {
            throw new UserError("Not an address, group (sg-…) or prefix list (pl-…): $s");
        }
        $bits = strlen($bin) * 8;
        if ($len === null || $len === '') {
            $len = $bits;
        } elseif (!ctype_digit($len) || (int)$len > $bits) {
            throw new UserError("Bad prefix length: $s");
        }
        $len = (int)$len;
        $mask = '';
        for ($i = 0; $i < strlen($bin); $i++) {
            $n = max(0, min(8, $len - 8 * $i));
            $mask .= chr((0xff << (8 - $n)) & 0xff);
        }
        return [inet_ntop($bin & $mask) . "/$len", $bits === 128];
    }

    private static function permission(array $r): array
    {
        $p = ['IpProtocol' => $r['proto']];
        if ($r['proto'] !== '-1' && in_array($r['proto'], ['tcp', 'udp', 'icmp', 'icmpv6'], true)) {
            $p['FromPort'] = $r['from'];
            $p['ToPort'] = $r['to'];
        }
        $d = $r['description'] !== '' ? ['Description' => $r['description']] : [];
        if ($r['cidr4']) {
            $p['IpRanges'] = [['CidrIp' => $r['cidr4']] + $d];
        } elseif ($r['cidr6']) {
            $p['Ipv6Ranges'] = [['CidrIpv6' => $r['cidr6']] + $d];
        } elseif ($r['prefixList']) {
            $p['PrefixListIds'] = [['PrefixListId' => $r['prefixList']] + $d];
        } else {
            $p['UserIdGroupPairs'] = [['GroupId' => $r['refGroup']] + $d];
        }
        return $p;
    }

    private static function modifySpec(array $r): array
    {
        $s = ['IpProtocol' => $r['proto'], 'Description' => $r['description']];
        if (in_array($r['proto'], ['tcp', 'udp', 'icmp', 'icmpv6'], true)) {
            $s['FromPort'] = $r['from'];
            $s['ToPort'] = $r['to'];
        }
        foreach (['cidr4' => 'CidrIpv4', 'cidr6' => 'CidrIpv6', 'prefixList' => 'PrefixListId', 'refGroup' => 'ReferencedGroupId'] as $k => $aws) {
            if ($r[$k]) {
                $s[$aws] = $r[$k];
            }
        }
        return $s;
    }

    /** One-line text for the change log, e.g. "in tcp 443 from 1.2.3.4/32 (web)". */
    public static function describe(array $r): string
    {
        $ports = match (true) {
            $r['proto'] === '-1' => 'all traffic',
            $r['from'] === -1 => $r['proto'],
            $r['from'] === $r['to'] => "{$r['proto']} {$r['from']}",
            default => "{$r['proto']} {$r['from']}-{$r['to']}",
        };
        $target = $r['cidr4'] ?? $r['cidr6'] ?? $r['prefixList'] ?? $r['refGroup'] ?? '?';
        $s = ($r['egress'] ? 'out ' : 'in ') . "$ports " . ($r['egress'] ? 'to' : 'from') . " $target";
        if (($r['description'] ?? '') !== '') {
            $s .= " ({$r['description']})";
        }
        if (!empty($r['expiresHours'])) {
            $s .= " [expires in {$r['expiresHours']}h]";
        }
        return $s;
    }
}
