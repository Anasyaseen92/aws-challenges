
import '../../../toolkit/guard.js';
import fs from 'node:fs';

import {
  GetAccessKeyLastUsedCommand,
  GetAccountPasswordPolicyCommand,
  ListAccessKeysCommand,
  ListUsersCommand
} from '@aws-sdk/client-iam';

import {
  GetBucketPolicyStatusCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand
} from '@aws-sdk/client-s3';

import {
  iam as makeIam,
  s3 as makeS3
} from '../../../toolkit/aws.js';

import { main } from '../../../toolkit/part.js';
import {
  ROOT_FILE,
  seedAccount
} from '../part-1-seed/seed-account.mjs';

export const title = 'Challenge 1, part 2: the audit script';

export const finding = (id, name, resource, fix, extra = {}) => ({
  id,
  name,
  resource,
  fix,
  ...extra
});

const missing = (error) =>
  error?.name?.startsWith('NoSuch') === true;

// STEP 2: Check whether the root user has access keys.
export function checkRoot(rootFile = ROOT_FILE) {
  const root = JSON.parse(fs.readFileSync(rootFile, 'utf8'));

  return root.accessKeys > 0
    ? [
        finding(
          'IAM.4',
          'Root user has an access key',
          'root',
          'Delete the root access keys and use roles or IAM users instead'
        )
      ]
    : [];
}

// STEP 3: Check the account password policy.
export async function checkPasswordPolicy(iam) {
  let policy;

  try {
    const result = await iam.send(
      new GetAccountPasswordPolicyCommand({})
    );

    policy = result.PasswordPolicy;
  } catch (error) {
    if (missing(error)) {
      return [
        finding(
          'IAM.7',
          'No account password policy',
          'account',
          'Create a strong password policy with a minimum length of 14 characters'
        )
      ];
    }

    throw error;
  }

  // Collect every reason the policy is weak, so the finding says why.
  const reasons = [];

  if ((policy.MinimumPasswordLength ?? 0) < 14) {
    reasons.push('under 14 characters');
  }
  if (!policy.RequireSymbols) reasons.push('symbols not required');
  if (!policy.RequireNumbers) reasons.push('numbers not required');
  if (!policy.RequireUppercaseCharacters) reasons.push('uppercase not required');
  if (!policy.RequireLowercaseCharacters) reasons.push('lowercase not required');

  return reasons.length > 0
    ? [
        finding(
          'IAM.7',
          `Weak account password policy: ${reasons.join(', ')}`,
          'account',
          'Require at least 14 characters and all four character types'
        )
      ]
    : [];
}

// STEP 4: Find buckets that allow public access.
export async function checkBuckets(s3) {
  const result = await s3.send(
    new ListBucketsCommand({})
  );

  const findings = [];

  for (const bucket of result.Buckets ?? []) {
    const Bucket = bucket.Name;

    let isPublic = false;
    let restrictPublicBuckets = false;

    try {
      const policyResult = await s3.send(
        new GetBucketPolicyStatusCommand({ Bucket })
      );

      isPublic = policyResult.PolicyStatus?.IsPublic === true;
    } catch (error) {
      if (!missing(error)) {
        throw error;
      }
    }

    try {
      const blockResult = await s3.send(
        new GetPublicAccessBlockCommand({ Bucket })
      );

      restrictPublicBuckets =
        blockResult.PublicAccessBlockConfiguration
          ?.RestrictPublicBuckets === true;
    } catch (error) {
      if (!missing(error)) {
        throw error;
      }
    }

    if (isPublic && !restrictPublicBuckets) {
      findings.push(
        finding(
          'S3.2',
          'Publicly accessible S3 bucket',
          Bucket,
          'Remove the public bucket policy and enable all S3 public access block settings'
        )
      );
    }
  }

  return findings;
}

// STEP 5: Find active access keys that nobody uses.
export async function checkKeys(
  iam,
  { now = new Date(), minAgeDays = 0 } = {}
) {
  const usersResult = await iam.send(
    new ListUsersCommand({})
  );

  const findings = [];

  for (const user of usersResult.Users ?? []) {
    const UserName = user.UserName;

    const keysResult = await iam.send(
      new ListAccessKeysCommand({ UserName })
    );

    const keys = keysResult.AccessKeyMetadata ?? [];

    for (const [index, key] of keys.entries()) {
      // Ignore inactive keys.
      if (key.Status !== 'Active') {
        continue;
      }

      const lastUsedResult = await iam.send(
        new GetAccessKeyLastUsedCommand({
          AccessKeyId: key.AccessKeyId
        })
      );

      const lastUsedDate =
        lastUsedResult.AccessKeyLastUsed?.LastUsedDate;

      // If a last-used date exists, the key has been used.
      if (lastUsedDate) {
        continue;
      }

      // Calculate how long the key has existed.
      const ageDays =
        (now.getTime() - new Date(key.CreateDate).getTime()) /
        (1000 * 60 * 60 * 24);

      if (ageDays < minAgeDays) {
        continue;
      }

      findings.push(
        finding(
          'IAM.22',
          'Active access key has never been used',
          `${UserName} (key ${index + 1} of ${keys.length})`,
          'Disable the unused access key and investigate before deleting it',
          { user: UserName, keyId: key.AccessKeyId, ageDays }
        )
      );
    }
  }

  return findings;
}

// STEP 6: Run all checks and sort the findings.
export async function audit({
  iam = makeIam(),
  s3 = makeS3(),
  rootFile = ROOT_FILE,
  now,
  minAgeDays = 0
} = {}) {
  const all = [
    ...checkRoot(rootFile),
    ...(await checkPasswordPolicy(iam)),
    ...(await checkBuckets(s3)),
    ...(await checkKeys(iam, { now, minAgeDays }))
  ];

  return all.sort((a, b) =>
    `${a.id}${a.resource}`.localeCompare(
      `${b.id}${b.resource}`
    )
  );
}

export async function run() {
  await seedAccount();

  const findings = await audit();

  return {
    facts: [['Findings', String(findings.length)]],
    head: ['AWS check', 'Finding', 'Where', 'What to do'],
    rows: findings.map((f) => [
      f.id,
      f.name,
      f.resource,
      f.fix
    ])
  };
}

main(import.meta.url, run);
