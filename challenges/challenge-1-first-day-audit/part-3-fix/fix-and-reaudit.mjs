
import '../../../toolkit/guard.js';
import fs from 'node:fs';

import {
  UpdateAccessKeyCommand,
  UpdateAccountPasswordPolicyCommand
} from '@aws-sdk/client-iam';

import {
  DeleteBucketPolicyCommand,
  PutPublicAccessBlockCommand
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

import { audit } from '../part-2-audit/audit.mjs';

export const title = 'Challenge 1, part 3: fix and audit again';

// STEP 2: Fix the simulated root user's access key.
export function fixRoot(rootFile = ROOT_FILE) {
  fs.writeFileSync(
    rootFile,
    JSON.stringify({ accessKeys: 0 }, null, 2)
  );
}

// STEP 3: Create a strong password policy.
export async function fixPasswordPolicy(iam) {
  await iam.send(
    new UpdateAccountPasswordPolicyCommand({
      MinimumPasswordLength: 14,
      RequireSymbols: true,
      RequireNumbers: true,
      RequireUppercaseCharacters: true,
      RequireLowercaseCharacters: true,
      MaxPasswordAge: 90,
      PasswordReusePrevention: 24
    })
  );
}

// STEP 4: Secure the public bucket.
export async function fixBucket(s3, bucket) {
  await s3.send(
    new PutPublicAccessBlockCommand({
      Bucket: bucket,
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true
      }
    })
  );

  await s3.send(
    new DeleteBucketPolicyCommand({
      Bucket: bucket
    })
  );
}

// STEP 5: Disable an unused access key.
export async function fixKey(iam, finding) {
  // The audit finding carries the user name and the key ID.
  await iam.send(
    new UpdateAccessKeyCommand({
      UserName: finding.user,
      AccessKeyId: finding.keyId,
      Status: 'Inactive'
    })
  );
}

// STEP 6: Apply fixes based on finding IDs.
export async function fixAll(
  findings,
  {
    iam = makeIam(),
    s3 = makeS3(),
    rootFile = ROOT_FILE
  } = {}
) {
  for (const f of findings) {
    if (f.id === 'IAM.4') {
      fixRoot(rootFile);
    } else if (f.id === 'IAM.7') {
      await fixPasswordPolicy(iam);
    } else if (f.id === 'S3.2') {
      await fixBucket(s3, f.resource);
    } else if (f.id === 'IAM.22') {
      await fixKey(iam, f);
    }
  }
}

export async function run() {
  await seedAccount();

  const before = await audit();

  await fixAll(before);

  const after = await audit();

  return {
    facts: [
      ['Findings before', String(before.length)],
      ['Findings after', String(after.length)]
    ],
    head: ['AWS check', 'Where', 'Before', 'After'],
    rows: before.map((f) => [
      f.id,
      f.resource,
      'finding',
      after.some(
        (a) => a.id === f.id && a.resource === f.resource
      )
        ? 'STILL OPEN'
        : 'fixed'
    ]),
    chart: {
      title: 'Findings in the fake account',
      unit: 'findings',
      bars: [
        { label: 'before the fixes', value: before.length },
        { label: 'after the fixes', value: after.length }
      ]
    }
  };
}

main(import.meta.url, run);

