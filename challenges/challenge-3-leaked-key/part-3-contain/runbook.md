# Runbook: leaked access key of ci-deploy

## Detect

- Signal: one access key used from more than one address. The log has 886 events from 12 access keys.
- Key: AKIADAFTARLEAK000001, owner ci-deploy
- Trusted address: 198.51.100.10 (180 normal calls)
- Suspicious address: 192.0.2.77 (156 calls: 140 succeeded, 16 failed)
- First call 2026-10-19T02:14:07.000Z, last call 2026-10-19T05:34:54.000Z (201 minutes)
- Regions called: ap-southeast-1, us-east-1
- Succeeded: 120 notes read from daftar-notes-prod
- Succeeded: 4 servers started (i-0leak000000000001 in ap-southeast-1, i-0leak000000000002 in ap-southeast-1, i-0leak000000000003 in ap-southeast-1, i-0leak000000000004 in ap-southeast-1)
- Succeeded, changed something: RunInstances
- Failed attempt, nothing happened: s3:GetObject us-east-1 AccessDenied (6 times)
- Failed attempt, nothing happened: ec2:RunInstances us-east-1 VcpuLimitExceeded (3 times)
- Failed attempt, nothing happened: iam:CreateUser us-east-1 AccessDenied (2 times)
- Failed attempt, nothing happened: s3:ListObjectsV2 us-east-1 AccessDenied (2 times)
- Failed attempt, nothing happened: iam:CreateAccessKey us-east-1 AccessDenied (1 times)
- Failed attempt, nothing happened: iam:GetAccountSummary us-east-1 AccessDenied (1 times)
- Failed attempt, nothing happened: iam:ListUsers us-east-1 AccessDenied (1 times)

## Contain

1. Switch off the leaked key AKIADAFTARLEAK000001 of ci-deploy (iam:UpdateAccessKey)
2. Attach the deny-everything policy ContainLeakedKey to ci-deploy (iam:PutUserPolicy)

- Do both steps before anything else, signed in as an administrator, not with the leaked key.
- The deny policy also stops the real ci-deploy robot. Tell the team that deploys are paused.

## Eradicate

3. Terminate the 4 servers the stranger started: i-0leak000000000001, i-0leak000000000002, i-0leak000000000003, i-0leak000000000004 in ap-southeast-1. Also check us-east-1 for unknown servers (ec2:TerminateInstances)
4. Find and remove users, keys and roles nobody on the team created since 2026-10-19T02:14:07.000Z (iam:ListUsers, iam:ListAccessKeys, iam:ListRoles)

- This log covers one key only. Look for changes made by any other identity in the same period before calling it clean.

## Recover

5. Give ci-deploy an IAM role with temporary credentials instead of a stored key, then delete the old key (iam:CreateRole, iam:DeleteAccessKey)

- Remove ContainLeakedKey only if ci-deploy is still needed, and only after the leaked key is deleted.
- The 120 notes were copied and cannot be taken back. Decide with the note owners and legal who must be told.

## Learn

6. Raise an alert when ci-deploy is used from any address other than 198.51.100.10 (events:PutRule)

- Find out how the key leaked (repository, chat, build log) and close that path.
- Limit the robot role to the actions and regions it needs. Deploys do not need to read notes or start servers.
