<?php
// Backend tests with a fake AWS: php backend_test.php <sg-admin dir>
declare(strict_types=1);
putenv('SG_ADMIN_DATA=' . sys_get_temp_dir());
@unlink(sys_get_temp_dir() . '/changes.jsonl');
require $argv[1] . '/lib/bootstrap.php';

use Aws\Result;
use Aws\CommandInterface;
use GuzzleHttp\Promise\Create;

$calls = [];
$rules = [
    ['SecurityGroupRuleId' => 'sgr-aaa', 'GroupId' => 'sg-0123456789', 'IsEgress' => false, 'IpProtocol' => 'tcp', 'FromPort' => 22, 'ToPort' => 22, 'CidrIpv4' => '0.0.0.0/0'],
    ['SecurityGroupRuleId' => 'sgr-bbb', 'GroupId' => 'sg-0123456789', 'IsEgress' => true, 'IpProtocol' => '-1', 'FromPort' => -1, 'ToPort' => -1, 'CidrIpv4' => '0.0.0.0/0'],
    ['SecurityGroupRuleId' => 'sgr-ccc', 'GroupId' => 'sg-0123456789', 'IsEgress' => false, 'IpProtocol' => 'tcp', 'FromPort' => 80, 'ToPort' => 80, 'CidrIpv4' => '0.0.0.0/0', 'Description' => 'web'],
];
$failAuthorize = false;
$handler = function (CommandInterface $cmd) use (&$calls, &$rules, &$failAuthorize) {
    $name = $cmd->getName();
    $calls[] = [$name, $cmd->toArray()];
    if ($name === 'AuthorizeSecurityGroupIngress' && $failAuthorize) {
        return Create::rejectionFor(new Aws\Ec2\Exception\Ec2Exception('dup', $cmd, ['code' => 'InvalidPermission.Duplicate', 'message' => 'the specified rule already exists']));
    }
    $r = match ($name) {
        'DescribeSecurityGroupRules' => ['SecurityGroupRules' => $rules],
        'DescribeSecurityGroups' => ['SecurityGroups' => [['GroupId' => 'sg-0123456789', 'GroupName' => 'web', 'VpcId' => 'vpc-1', 'Tags' => [['Key' => 'Name', 'Value' => 'Web']]]]],
        'DescribeNetworkInterfaces' => ['NetworkInterfaces' => [['NetworkInterfaceId' => 'eni-1', 'Groups' => [['GroupId' => 'sg-0123456789']], 'Attachment' => ['InstanceId' => 'i-1']]]],
        'DescribeInstances' => ['Reservations' => [['Instances' => [['InstanceId' => 'i-1', 'State' => ['Name' => 'running'], 'SecurityGroups' => [['GroupId' => 'sg-0123456789']], 'Tags' => [['Key' => 'Name', 'Value' => 'box']]]]]]],
        'DescribeDBInstances' => null,
        'DescribeVpcs' => ['Vpcs' => [['VpcId' => 'vpc-1', 'CidrBlock' => '10.0.0.0/16']]],
        'DescribeManagedPrefixLists' => ['PrefixLists' => []],
        'AuthorizeSecurityGroupIngress', 'AuthorizeSecurityGroupEgress' => ['SecurityGroupRules' => [['SecurityGroupRuleId' => 'sgr-new']]],
        default => [],
    };
    if ($r === null) {
        return Create::rejectionFor(new Aws\Rds\Exception\RdsException('denied', $cmd, ['code' => 'AccessDenied', 'message' => 'not allowed']));
    }
    return Create::promiseFor(new Result($r));
};
App::setSdk(new Aws\Sdk(['version' => 'latest', 'region' => 'us-west-2', 'credentials' => ['key' => 'k', 'secret' => 's'], 'handler' => $handler]));

$fails = 0;
function check(string $name, bool $ok): void { global $fails; echo ($ok ? 'PASS ' : 'FAIL ') . "$name\n"; $fails += $ok ? 0 : 1; }
function err(callable $f): ?UserError { try { $f(); } catch (UserError $e) { return $e; } return null; }

// Inventory
$inv = Inventory::load('us-west-2');
check('inventory groups', count($inv['groups']) === 1 && $inv['groups'][0]['tagName'] === 'Web');
check('inventory rules + fp', count($inv['rules']) === 3 && strlen($inv['rules'][0]['fp']) === 16);
check('inventory instance', $inv['instances'][0]['name'] === 'box' && $inv['instances'][0]['groups'] === ['sg-0123456789']);
check('rds denied becomes warning', count($inv['warnings']) === 1 && str_contains($inv['warnings'][0], 'AccessDenied'));
check('bad region refused', err(fn() => Inventory::load('eu-west-1'))?->getMessage() === 'Unknown region: eu-west-1');

$base = array_map(fn($r) => ['id' => $r['id'], 'fp' => $r['fp']], $inv['rules']);
$who = ['ip' => '1.2.3.4', 'email' => 't@example.com'];

// Conflict
$stale = $base; $stale[0]['fp'] = 'x';
$e = err(fn() => RuleChanges::apply(['region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => $stale, 'remove' => ['sgr-aaa']], $who));
check('stale base -> 409', $e?->status === 409);
$e = err(fn() => RuleChanges::apply(['region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => array_slice($base, 1), 'remove' => ['sgr-bbb']], $who));
check('missing base rule -> 409', $e?->status === 409);

// Validation
$v = fn($rule) => err(fn() => RuleChanges::parseRule($rule))?->getMessage();
check('bad port', str_contains((string)$v(['proto' => 'tcp', 'from' => 10, 'to' => 5, 'target' => '1.2.3.4']), 'Bad port'));
check('bad target', str_contains((string)$v(['proto' => 'tcp', 'from' => 1, 'to' => 1, 'target' => 'evil; rm']), 'Not an address'));
check('bad desc', str_contains((string)$v(['proto' => 'tcp', 'from' => 1, 'to' => 1, 'target' => '1.2.3.4', 'description' => '<script>']), 'Descriptions'));
check('bad expiry', $v(['proto' => 'tcp', 'from' => 1, 'to' => 1, 'target' => '1.2.3.4', 'expiresHours' => 5]) === 'Bad expiry.');
check('bad proto', str_contains((string)$v(['proto' => 'gre', 'target' => '1.2.3.4']), 'Unknown protocol'));
$r = RuleChanges::parseRule(['proto' => 'tcp', 'from' => '443', 'to' => '443', 'target' => '10.1.2.3/16']);
check('cidr canonical', $r['cidr4'] === '10.1.0.0/16');
$r = RuleChanges::parseRule(['proto' => 'all', 'from' => 5, 'to' => 9, 'target' => '2001:db8::1']);
check('v6 host + all traffic', $r['cidr6'] === '2001:db8::1/128' && $r['proto'] === '-1' && $r['from'] === -1);
check('sg target', RuleChanges::parseRule(['proto' => 'tcp', 'from' => 3306, 'to' => 3306, 'target' => 'sg-0abc12345'])['refGroup'] === 'sg-0abc12345');
$e = err(fn() => RuleChanges::apply(['region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => $base, 'modify' => [['id' => 'sgr-bbb', 'egress' => false, 'proto' => 'tcp', 'from' => 1, 'to' => 1, 'target' => '1.2.3.4']]], $who));
check('direction switch refused', str_contains((string)$e?->getMessage(), 'cannot switch'));
$e = err(fn() => RuleChanges::apply(['region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => $base, 'remove' => ['sgr-zzz']], $who));
check('unknown rule refused', str_contains((string)$e?->getMessage(), 'not in this group'));

// Success: add (with expiry), modify, remove in/out
$calls = [];
$res = RuleChanges::apply([
    'region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => $base,
    'add' => [['egress' => false, 'proto' => 'tcp', 'from' => 22, 'to' => 22, 'target' => '203.0.113.80/32', 'description' => 'SSH', 'expiresHours' => 2]],
    'modify' => [['id' => 'sgr-ccc', 'egress' => false, 'proto' => 'tcp', 'from' => 443, 'to' => 443, 'target' => '0.0.0.0/0', 'description' => 'https']],
    'remove' => ['sgr-aaa', 'sgr-bbb'],
], $who);
$names = array_column($calls, 0);
check('apply ok', $res['ok'] && count($res['steps']) === 4);
check('order add, modify, revoke', $names === ['DescribeSecurityGroupRules', 'AuthorizeSecurityGroupIngress', 'ModifySecurityGroupRules', 'RevokeSecurityGroupIngress', 'RevokeSecurityGroupEgress']);
$auth = $calls[1][1];
check('authorize args', $auth['IpPermissions'][0] === ['IpProtocol' => 'tcp', 'FromPort' => 22, 'ToPort' => 22, 'IpRanges' => [['CidrIp' => '203.0.113.80/32', 'Description' => 'SSH']]]);
$exp = strtotime($auth['TagSpecifications'][0]['Tags'][0]['Value']);
check('expiry tag ~2h', $auth['TagSpecifications'][0]['Tags'][0]['Key'] === 'sg-admin:expires' && abs($exp - time() - 7200) < 5);
check('modify args', $calls[2][1]['SecurityGroupRules'][0] === ['SecurityGroupRuleId' => 'sgr-ccc', 'SecurityGroupRule' => ['IpProtocol' => 'tcp', 'Description' => 'https', 'FromPort' => 443, 'ToPort' => 443, 'CidrIpv4' => '0.0.0.0/0']]);
check('revoke ids', $calls[3][1]['SecurityGroupRuleIds'] === ['sgr-aaa'] && $calls[4][1]['SecurityGroupRuleIds'] === ['sgr-bbb']);
$log = ChangeLog::recent();
check('logged', count($log) === 1 && $log[0]['who']['email'] === 't@example.com' && $log[0]['steps'][0]['rule'] === 'in tcp 22 from 203.0.113.80/32 (SSH) [expires in 2h]');

// Failure stops before removing anything
$calls = []; $failAuthorize = true;
$res = RuleChanges::apply(['region' => 'us-west-2', 'groupId' => 'sg-0123456789', 'base' => $base,
    'add' => [['proto' => 'tcp', 'from' => 22, 'to' => 22, 'target' => '1.1.1.1']], 'remove' => ['sgr-aaa']], $who);
check('failure stops, nothing revoked', !$res['ok'] && !in_array('RevokeSecurityGroupIngress', array_column($calls, 0), true) && str_contains(end($res['steps'])['error'], 'InvalidPermission.Duplicate'));
check('failure logged', ChangeLog::recent()[0]['ok'] === false);

exit($fails ? 1 : 0);
