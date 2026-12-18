import { execFileSync } from 'node:child_process';
import path from 'node:path';

import { FuseV1Options, FuseVersion } from '@electron/fuses';
import { MakerDMG } from '@electron-forge/maker-dmg';
import { MakerZIP } from '@electron-forge/maker-zip';
import { FusesPlugin } from '@electron-forge/plugin-fuses';
import { PublisherGitHub } from '@electron-forge/publisher-github';
import type { ForgeConfig } from '@electron-forge/shared-types';

import { copyExternals } from './forge.externals';
import { stagePgpmWorkspace } from './forge.pgpm';
import { macReleaseSigning } from './forge.signing';
import { productName, version } from './package.json';

const APP_NAME = productName;
const signing = macReleaseSigning(process.env);
// `electron-vite build` writes the app to out/; that and package.json are all Forge packs.
const PACKED = /^\/(out(\/.*)?|package\.json)$/;

const config: ForgeConfig = {
  // electron-vite owns out/, so Forge's own output goes elsewhere
  outDir: 'release',
  packagerConfig: {
    ...signing,
    name: APP_NAME,
    appBundleId: 'io.constructive.decryption',
    icon: './resources/icon',
    asar: { unpack: '**/*.node' },
    // node_modules is not packed: packageAfterCopy places the runtime dependencies itself
    prune: false,
    ignore: (file) => file !== '' && !PACKED.test(file),
    extraResource: stagePgpmWorkspace(__dirname),
  },
  hooks: {
    packageAfterCopy: async (_config, buildPath) => {
      copyExternals(__dirname, buildPath);
    },
    // The fuses plugin re-signs before the packager rewrites Info.plist, which leaves an invalid
    // ad-hoc seal that Gatekeeper reports as "damaged". Re-sign the finished bundle.
    postPackage: async (_config, { platform, outputPaths }) => {
      if (platform !== 'darwin' || signing) return;
      for (const outputPath of outputPaths) {
        const app = path.join(outputPath, `${APP_NAME}.app`);
        execFileSync('codesign', ['--sign', '-', '--force', '--deep', app]);
      }
    },
  },
  rebuildConfig: {},
  makers: [
    new MakerDMG({ icon: './resources/icon.icns', format: 'ULFO' }),
    new MakerZIP({}, ['darwin']),
  ],
  publishers: [
    new PublisherGitHub({
      repository: { owner: 'constructive-io', name: 'decryption' },
      tagPrefix: 'desktop-v',
      draft: true,
      prerelease: version.includes('-'),
      generateReleaseNotes: true,
    }),
  ],
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: false,
      [FuseV1Options.EnableCookieEncryption]: true,
      [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
      [FuseV1Options.EnableNodeCliInspectArguments]: false,
      [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
      [FuseV1Options.OnlyLoadAppFromAsar]: true,
    }),
  ],
};

export default config;
