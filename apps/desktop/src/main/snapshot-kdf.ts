/// <reference types="electron-vite/node" />

import type { SnapshotKeyDeriver } from '@decryption/vault';

import KeyWorker from './snapshot-kdf-worker?nodeWorker';

export const deriveSnapshotKey: SnapshotKeyDeriver = (passphrase, salt, params) =>
  new Promise<Uint8Array>((resolve, reject) => {
    const worker = KeyWorker({ workerData: { passphrase, salt, params } });
    worker.once('message', resolve);
    worker.once('messageerror', reject);
    worker.once('error', reject);
    worker.once('exit', (code) => reject(new Error(`Snapshot KDF worker exited (${code})`)));
  });
