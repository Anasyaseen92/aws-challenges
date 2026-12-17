
  // STEP 1: the guard first, then the clients.
  import '../../../toolkit/guard.js';
  import {
    CreateBucketCommand,
    DeleteBucketCommand,
    ListBucketsCommand
  } from '@aws-sdk/client-s3';
  import { resetEmulator, s3 } from '../../../toolkit/aws.js';
  import { main } from '../../../toolkit/part.js';

  export const title = 'Challenge 0, part 2: moto up, list buckets, down';
  export const BUCKET = 'daftar-setup-check';

  export async function run() {
    const client = s3();
    const names = async () =>
      (await client.send(new ListBucketsCommand({}))).Buckets.map((b) => b.Name);

    // STEP 2: Reset and list buckets
    await resetEmulator();
    const before = await names();

    // STEP 3: Create bucket
    await client.send(new CreateBucketCommand({ Bucket: BUCKET }));
    const during = await names();

    // STEP 4: Delete bucket
    await client.send(new DeleteBucketCommand({ Bucket: BUCKET }));
    const after = await names();

    return {
      facts: [['Bucket name', BUCKET]],
      head: ['Moment', 'Buckets in the account'],
      rows: [
        ['before', before.join(', ') || '(none)'],
        ['after create', during.join(', ') || '(none)'],
        ['after delete', after.join(', ') || '(none)'],
      ],
    };
  }

  main(import.meta.url, run);
