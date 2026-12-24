import { parentPort, workerData } from 'node:worker_threads';

import { deriveKey, KdfParams } from '@decryption/core';

const { passphrase, salt, params } = workerData as {
  passphrase: string;
  salt: Uint8Array;
  params: KdfParams;
};
const key = deriveKey(passphrase, salt, params);
parentPort!.postMessage(key, [key.buffer as ArrayBuffer]);
