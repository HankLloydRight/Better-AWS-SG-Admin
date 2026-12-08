<?php
// Removes rules whose expiry tag (see config.php) is in the past.
// Run by sg-admin-expire.timer every 5 minutes as user sgadmin.
declare(strict_types=1);

require __DIR__ . '/../lib/bootstrap.php';

$tag = App::config()['expiry_tag'];
$now = time();
$failed = false;

foreach (array_keys(App::config()['regions']) as $region) {
    try {
        $ec2 = App::ec2($region);
        $due = [];
        $pages = $ec2->getPaginator('DescribeSecurityGroupRules', [
            'Filters' => [['Name' => 'tag-key', 'Values' => [$tag]]],
            'MaxResults' => 1000,
        ]);
        foreach ($pages as $page) {
            foreach ($page['SecurityGroupRules'] ?? [] as $raw) {
                $r = Inventory::rule($raw);
                $when = strtotime((string)$r['expires']);
                if ($when !== false && $when <= $now) {
                    $due[$r['groupId']][$r['egress'] ? 'egress' : 'ingress'][] = $r;
                }
            }
        }
        foreach ($due as $groupId => $byDir) {
            foreach ($byDir as $dir => $rules) {
                $ids = array_column($rules, 'id');
                $steps = [];
                $ok = true;
                try {
                    $args = ['GroupId' => $groupId, 'SecurityGroupRuleIds' => $ids];
                    $dir === 'egress' ? $ec2->revokeSecurityGroupEgress($args) : $ec2->revokeSecurityGroupIngress($args);
                    foreach ($rules as $r) {
                        $steps[] = ['op' => 'remove', 'ruleId' => $r['id'], 'rule' => RuleChanges::describe($r), 'ok' => true];
                    }
                } catch (Throwable $e) {
                    $ok = false;
                    $failed = true;
                    $steps[] = ['op' => 'error', 'ok' => false, 'error' => aws_message($e)];
                }
                ChangeLog::write([
                    'who' => ['ip' => null, 'email' => 'expiry job'],
                    'region' => $region, 'groupId' => $groupId, 'ok' => $ok, 'steps' => $steps,
                ]);
                echo ($ok ? 'removed' : 'FAILED') . " $region $groupId " . implode(',', $ids) . "\n";
            }
        }
    } catch (Throwable $e) {
        $failed = true;
        fwrite(STDERR, "$region: " . aws_message($e) . "\n");
    }
}
exit($failed ? 1 : 0);
