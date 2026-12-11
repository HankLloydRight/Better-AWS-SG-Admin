<?php
declare(strict_types=1);

use GuzzleHttp\Promise\Utils;

/**
 * Everything the UI needs about one region, fetched in parallel and flattened
 * into plain arrays: groups, rules, network interfaces, instances, databases,
 * VPCs, prefix lists, and the EC2 storage and addressing around instances
 * (volumes, snapshots, AMIs, Elastic IPs, key pairs, subnets). Names, links
 * and warnings are worked out in the browser.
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
            'dbs' => [], 'vpcs' => [], 'prefixLists' => [],
            'volumes' => [], 'snapshots' => [], 'images' => [], 'addresses' => [],
            'keyPairs' => [], 'subnets' => [], 'warnings' => [],
        ];

        $jobs = [
            'groups' => [$ec2, 'DescribeSecurityGroups', [], 'SecurityGroups', [self::class, 'group']],
            'rules' => [$ec2, 'DescribeSecurityGroupRules', ['MaxResults' => 1000], 'SecurityGroupRules', [self::class, 'rule']],
            'enis' => [$ec2, 'DescribeNetworkInterfaces', [], 'NetworkInterfaces', [self::class, 'eni']],
            'instances' => [$ec2, 'DescribeInstances', [], 'Reservations', null],
            'dbs' => [$rds, 'DescribeDBInstances', [], 'DBInstances', [self::class, 'db']],
            'vpcs' => [$ec2, 'DescribeVpcs', [], 'Vpcs', [self::class, 'vpc']],
            'prefixLists' => [$ec2, 'DescribeManagedPrefixLists', [], 'PrefixLists', [self::class, 'prefixList']],
            'volumes' => [$ec2, 'DescribeVolumes', [], 'Volumes', [self::class, 'volume']],
            'snapshots' => [$ec2, 'DescribeSnapshots', ['OwnerIds' => ['self']], 'Snapshots', [self::class, 'snapshot']],
            'images' => [$ec2, 'DescribeImages', ['Owners' => ['self'], 'IncludeDeprecated' => true], 'Images', fn($i) => self::image($i, true)],
            'addresses' => [$ec2, 'DescribeAddresses', [], 'Addresses', [self::class, 'address']],
            'keyPairs' => [$ec2, 'DescribeKeyPairs', [], 'KeyPairs', [self::class, 'keyPair']],
            'subnets' => [$ec2, 'DescribeSubnets', [], 'Subnets', [self::class, 'subnet']],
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

        // AMIs that instances were launched from but this account does not own
        // (Amazon's, Marketplace, shared): fetched by id so they show by name.
        // A filter, not ImageIds, so a deregistered AMI is skipped, not an error.
        $have = array_flip(array_column($out['images'], 'id'));
        $missing = array_values(array_unique(array_filter(
            array_column($out['instances'], 'imageId'),
            fn($id) => $id && !isset($have[$id])
        )));
        foreach (array_chunk($missing, 190) as $chunk) {
            try {
                $res = $ec2->describeImages(['Filters' => [['Name' => 'image-id', 'Values' => $chunk]], 'IncludeDeprecated' => true]);
                foreach ($res['Images'] ?? [] as $i) {
                    $out['images'][] = self::image($i, false);
                }
            } catch (Throwable $e) {
                $out['warnings'][] = 'DescribeImages (AMIs of your instances) failed: ' . aws_message($e);
            }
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
            'tags' => $tags,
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
        $tags = self::tags($n['TagSet'] ?? null);
        return [
            'id' => $n['NetworkInterfaceId'],
            'name' => $tags['Name'] ?? '',
            'tags' => $tags,
            'groups' => array_map(fn($g) => $g['GroupId'], $n['Groups'] ?? []),
            'type' => $n['InterfaceType'] ?? 'interface',
            'description' => $n['Description'] ?? '',
            'instanceId' => $n['Attachment']['InstanceId'] ?? null,
            'requester' => $n['RequesterId'] ?? null,
            'privateIp' => $n['PrivateIpAddress'] ?? null,
            'publicIp' => $n['Association']['PublicIp'] ?? null,
            'status' => $n['Status'] ?? '',
            'vpcId' => $n['VpcId'] ?? null,
            'subnetId' => $n['SubnetId'] ?? null,
            'az' => $n['AvailabilityZone'] ?? null,
            'deviceIndex' => isset($n['Attachment']['DeviceIndex']) ? (int)$n['Attachment']['DeviceIndex'] : null,
            'allocationId' => $n['Association']['AllocationId'] ?? null,
            'requesterManaged' => (bool)($n['RequesterManaged'] ?? false),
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
            'tags' => $tags,
            'imageId' => $i['ImageId'] ?? null,
            'keyName' => $i['KeyName'] ?? null,
            'launchTime' => self::time($i['LaunchTime'] ?? null),
            'az' => $i['Placement']['AvailabilityZone'] ?? null,
            'subnetId' => $i['SubnetId'] ?? null,
            'platform' => $i['PlatformDetails'] ?? '',
            'arch' => $i['Architecture'] ?? '',
            'rootDevice' => $i['RootDeviceName'] ?? null,
            'blockDevices' => array_values(array_map(fn($b) => [
                'device' => $b['DeviceName'] ?? '',
                'volumeId' => $b['Ebs']['VolumeId'] ?? null,
                'deleteOnTermination' => (bool)($b['Ebs']['DeleteOnTermination'] ?? false),
            ], $i['BlockDeviceMappings'] ?? [])),
            'iamProfile' => isset($i['IamInstanceProfile']['Arn']) ? preg_replace('~^.*/~', '', $i['IamInstanceProfile']['Arn']) : null,
        ];
    }

    public static function volume(array $v): array
    {
        $tags = self::tags($v['Tags'] ?? null);
        return [
            'id' => $v['VolumeId'],
            'name' => $tags['Name'] ?? '',
            'tags' => $tags,
            'size' => (int)($v['Size'] ?? 0),
            'type' => $v['VolumeType'] ?? '',
            'iops' => isset($v['Iops']) ? (int)$v['Iops'] : null,
            'throughput' => isset($v['Throughput']) ? (int)$v['Throughput'] : null,
            'encrypted' => (bool)($v['Encrypted'] ?? false),
            'state' => $v['State'] ?? '',
            'az' => $v['AvailabilityZone'] ?? null,
            'snapshotId' => ($v['SnapshotId'] ?? '') ?: null,
            'createTime' => self::time($v['CreateTime'] ?? null),
            'attachments' => array_values(array_map(fn($a) => [
                'instanceId' => $a['InstanceId'] ?? null,
                'device' => $a['Device'] ?? '',
                'state' => $a['State'] ?? '',
                'deleteOnTermination' => (bool)($a['DeleteOnTermination'] ?? false),
            ], $v['Attachments'] ?? [])),
        ];
    }

    public static function snapshot(array $s): array
    {
        $tags = self::tags($s['Tags'] ?? null);
        $vol = $s['VolumeId'] ?? '';
        return [
            'id' => $s['SnapshotId'],
            'name' => $tags['Name'] ?? '',
            'tags' => $tags,
            'description' => $s['Description'] ?? '',
            // Copies carry the placeholder vol-ffffffff instead of a real volume.
            'volumeId' => $vol && $vol !== 'vol-ffffffff' ? $vol : null,
            'size' => (int)($s['VolumeSize'] ?? 0),
            'state' => $s['State'] ?? '',
            'progress' => $s['Progress'] ?? '',
            'startTime' => self::time($s['StartTime'] ?? null),
            'encrypted' => (bool)($s['Encrypted'] ?? false),
            'tier' => $s['StorageTier'] ?? 'standard',
        ];
    }

    public static function image(array $i, bool $mine): array
    {
        $tags = self::tags($i['Tags'] ?? null);
        return [
            'id' => $i['ImageId'],
            'name' => $tags['Name'] ?? '',
            'amiName' => $i['Name'] ?? '',
            'tags' => $tags,
            'description' => $i['Description'] ?? '',
            'state' => $i['State'] ?? '',
            'creationDate' => $i['CreationDate'] ?? null,
            'arch' => $i['Architecture'] ?? '',
            'platform' => $i['PlatformDetails'] ?? '',
            'rootDevice' => $i['RootDeviceName'] ?? null,
            'public' => (bool)($i['Public'] ?? false),
            'ownerId' => $i['OwnerId'] ?? null,
            'ownerAlias' => $i['ImageOwnerAlias'] ?? null,
            'mine' => $mine,
            'sourceInstanceId' => $i['SourceInstanceId'] ?? null,
            'deprecationTime' => $i['DeprecationTime'] ?? null,
            'blockDevices' => array_values(array_map(fn($b) => [
                'device' => $b['DeviceName'] ?? '',
                'snapshotId' => $b['Ebs']['SnapshotId'] ?? null,
                'size' => isset($b['Ebs']['VolumeSize']) ? (int)$b['Ebs']['VolumeSize'] : null,
                'type' => $b['Ebs']['VolumeType'] ?? ($b['VirtualName'] ?? ''),
            ], $i['BlockDeviceMappings'] ?? [])),
        ];
    }

    public static function address(array $a): array
    {
        $tags = self::tags($a['Tags'] ?? null);
        return [
            'id' => $a['AllocationId'] ?? $a['PublicIp'],
            'name' => $tags['Name'] ?? '',
            'tags' => $tags,
            'publicIp' => $a['PublicIp'] ?? null,
            'instanceId' => $a['InstanceId'] ?? null,
            'eniId' => $a['NetworkInterfaceId'] ?? null,
            'privateIp' => $a['PrivateIpAddress'] ?? null,
            'associationId' => $a['AssociationId'] ?? null,
        ];
    }

    public static function keyPair(array $k): array
    {
        return [
            'id' => $k['KeyPairId'] ?? $k['KeyName'],
            'name' => $k['KeyName'] ?? '',
            'tags' => self::tags($k['Tags'] ?? null),
            'type' => $k['KeyType'] ?? '',
            'fingerprint' => $k['KeyFingerprint'] ?? '',
            'createTime' => self::time($k['CreateTime'] ?? null),
        ];
    }

    public static function subnet(array $s): array
    {
        $tags = self::tags($s['Tags'] ?? null);
        return [
            'id' => $s['SubnetId'],
            'name' => $tags['Name'] ?? '',
            'cidr' => $s['CidrBlock'] ?? '',
            'az' => $s['AvailabilityZone'] ?? null,
            'vpcId' => $s['VpcId'] ?? null,
        ];
    }

    /** SDK timestamps (DateTimeResult or string) as ISO 8601 UTC. */
    public static function time(mixed $t): ?string
    {
        if ($t instanceof DateTimeInterface) {
            return gmdate('Y-m-d\TH:i:s\Z', $t->getTimestamp());
        }
        return is_string($t) && $t !== '' ? $t : null;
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
