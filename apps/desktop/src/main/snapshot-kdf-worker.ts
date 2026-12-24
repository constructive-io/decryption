import { parentPort, workerData } from 'node:worker_threads';

import { deriveKey, KdfParams } from '@decryption/core';

const { passphrase, salt, params } = workerData as {
  passphrase: string;
  salt: Uint8Array;
  params: KdfParams;
};
void deriveKey(passphrase, salt, params).then((key) => {
  parentPort!.postMessage(key, [key.buffer as ArrayBuffer]);
});
