<?php
declare(strict_types=1);

use GuzzleHttp\Promise\Utils;

/**
 * Everything the UI needs about one region, fetched in parallel and flattened
 * into plain arrays: groups, rules, network interfaces, instances, databases,
 * VPCs and prefix lists. Labels and warnings are worked out in the browser.
 */
final class Inventory
{
    public static function load(string $region): array
    {
        $ec2 = App::ec2($region);
        $rds = App::rds($region);
        $out = [
            'region' => $region,
            'groups' => [], 'rules' => [], 'enis' => [], 'instances' => [],
            'dbs' => [], 'vpcs' => [], 'prefixLists' => [], 'warnings' => [],
        ];

        $jobs = [
            'groups' => [$ec2, 'DescribeSecurityGroups', [], 'SecurityGroups', [self::class, 'group']],
            'rules' => [$ec2, 'DescribeSecurityGroupRules', ['MaxResults' => 1000], 'SecurityGroupRules', [self::class, 'rule']],
            'enis' => [$ec2, 'DescribeNetworkInterfaces', [], 'NetworkInterfaces', [self::class, 'eni']],
            'instances' => [$ec2, 'DescribeInstances', [], 'Reservations', null],
            'dbs' => [$rds, 'DescribeDBInstances', [], 'DBInstances', [self::class, 'db']],
            'vpcs' => [$ec2, 'DescribeVpcs', [], 'Vpcs', [self::class, 'vpc']],
            'prefixLists' => [$ec2, 'DescribeManagedPrefixLists', [], 'PrefixLists', [self::class, 'prefixList']],
        ];

        $promises = [];
        foreach ($jobs as $key => [$client, $op, $args, $listKey, $map]) {
            $promises[] = $client->getPaginator($op, $args)
                ->each(function ($page) use (&$out, $key, $listKey, $map) {
                    foreach ($page[$listKey] ?? [] as $item) {
                        if ($key === 'instances') {
                            foreach ($item['Instances'] ?? [] as $i) {
                                $out['instances'][] = self::instance($i);
                            }
                        } else {
                            $out[$key][] = $map($item);
                        }
                    }
                })
                ->otherwise(function ($e) use (&$out, $op) {
                    $out['warnings'][] = "$op failed: " . aws_message($e);
                });
        }
        Utils::all($promises)->wait();

        if (count($out['warnings']) === count($jobs)) {
            // Nothing worked: most likely no credentials or no permissions at all.
            throw new UserError($out['warnings'][0], 502);
        }
        usort($out['groups'], fn($a, $b) => strcasecmp($a['name'], $b['name']));
        return $out;
    }

    /** Current rules of one group, used to check for changes before applying. */
    public static function groupRules(string $region, string $groupId): array
    {
        $rules = [];
        $pages = App::ec2($region)->getPaginator('DescribeSecurityGroupRules', [
            'Filters' => [['Name' => 'group-id', 'Values' => [$groupId]]],
            'MaxResults' => 1000,
        ]);
        foreach ($pages as $page) {
            foreach ($page['SecurityGroupRules'] ?? [] as $r) {
                $rules[] = self::rule($r);
            }
        }
        return $rules;
    }

    public static function tags(?array $tags): array
    {
        $out = [];
        foreach ($tags ?? [] as $t) {
            $out[$t['Key']] = $t['Value'] ?? '';
        }
        return $out;
    }

    public static function group(array $g): array
    {
        $tags = self::tags($g['Tags'] ?? null);
        return [
            'id' => $g['GroupId'],
            'name' => $g['GroupName'] ?? '',
            'tagName' => $tags['Name'] ?? '',
            'description' => $g['Description'] ?? '',
            'vpcId' => $g['VpcId'] ?? null,
            'ownerId' => $g['OwnerId'] ?? null,
        ];
    }

    public static function rule(array $r): array
    {
        $tags = self::tags($r['Tags'] ?? null);
        $ref = $r['ReferencedGroupInfo'] ?? null;
        $rule = [
            'id' => $r['SecurityGroupRuleId'],
            'groupId' => $r['GroupId'],
            'egress' => (bool)($r['IsEgress'] ?? false),
            'proto' => (string)$r['IpProtocol'],
            'from' => isset($r['FromPort']) ? (int)$r['FromPort'] : -1,
            'to' => isset($r['ToPort']) ? (int)$r['ToPort'] : -1,
            'cidr4' => $r['CidrIpv4'] ?? null,
            'cidr6' => $r['CidrIpv6'] ?? null,
            'prefixList' => $r['PrefixListId'] ?? null,
            'refGroup' => $ref['GroupId'] ?? null,
            'refOwner' => $ref['UserId'] ?? null,
            'refPeering' => $ref['PeeringStatus'] ?? null,
            'description' => $r['Description'] ?? '',
            'expires' => $tags[App::config()['expiry_tag']] ?? null,
        ];
        $rule['fp'] = RuleChanges::fingerprint($rule);
        return $rule;
    }

    public static function eni(array $n): array
    {
        return [
            'id' => $n['NetworkInterfaceId'],
            'groups' => array_map(fn($g) => $g['GroupId'], $n['Groups'] ?? []),
            'type' => $n['InterfaceType'] ?? 'interface',
            'description' => $n['Description'] ?? '',
            'instanceId' => $n['Attachment']['InstanceId'] ?? null,
            'requester' => $n['RequesterId'] ?? null,
            'privateIp' => $n['PrivateIpAddress'] ?? null,
            'publicIp' => $n['Association']['PublicIp'] ?? null,
            'status' => $n['Status'] ?? '',
            'vpcId' => $n['VpcId'] ?? null,
        ];
    }

    public static function instance(array $i): array
    {
        $tags = self::tags($i['Tags'] ?? null);
        $ipv6 = [];
        foreach ($i['NetworkInterfaces'] ?? [] as $n) {
            foreach ($n['Ipv6Addresses'] ?? [] as $a) {
                $ipv6[] = $a['Ipv6Address'];
            }
        }
        return [
            'id' => $i['InstanceId'],
            'name' => $tags['Name'] ?? '',
            'state' => $i['State']['Name'] ?? '',
            'type' => $i['InstanceType'] ?? '',
            'privateIp' => $i['PrivateIpAddress'] ?? null,
            'publicIp' => $i['PublicIpAddress'] ?? null,
            'ipv6' => $ipv6,
            'groups' => array_map(fn($g) => $g['GroupId'], $i['SecurityGroups'] ?? []),
            'vpcId' => $i['VpcId'] ?? null,
        ];
    }

    public static function db(array $d): array
    {
        return [
            'id' => $d['DBInstanceIdentifier'],
            'engine' => $d['Engine'] ?? '',
            'status' => $d['DBInstanceStatus'] ?? '',
            'host' => $d['Endpoint']['Address'] ?? null,
            'port' => $d['Endpoint']['Port'] ?? null,
            'public' => (bool)($d['PubliclyAccessible'] ?? false),
            'groups' => array_map(fn($g) => $g['VpcSecurityGroupId'], $d['VpcSecurityGroups'] ?? []),
        ];
    }

    public static function vpc(array $v): array
    {
        $tags = self::tags($v['Tags'] ?? null);
        $cidrs = [];
        foreach ($v['CidrBlockAssociationSet'] ?? [] as $a) {
            $cidrs[] = $a['CidrBlock'];
        }
        foreach ($v['Ipv6CidrBlockAssociationSet'] ?? [] as $a) {
            $cidrs[] = $a['Ipv6CidrBlock'];
        }
        if (!$cidrs && isset($v['CidrBlock'])) {
            $cidrs[] = $v['CidrBlock'];
        }
        return [
            'id' => $v['VpcId'],
            'name' => $tags['Name'] ?? '',
            'isDefault' => (bool)($v['IsDefault'] ?? false),
            'cidrs' => $cidrs,
        ];
    }

    public static function prefixList(array $p): array
    {
        return [
            'id' => $p['PrefixListId'],
            'name' => $p['PrefixListName'] ?? '',
            'family' => $p['AddressFamily'] ?? '',
        ];
    }
}
