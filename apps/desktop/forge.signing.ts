import type { ForgeConfig } from '@electron-forge/shared-types';

type SigningConfig = Required<
  Pick<NonNullable<ForgeConfig['packagerConfig']>, 'osxSign' | 'osxNotarize'>
>;

export function macReleaseSigning(env: NodeJS.ProcessEnv): SigningConfig | null {
  if (env.GITHUB_ACTIONS !== 'true' || env.GITHUB_REF_TYPE !== 'tag') return null;

  const required = (name: string) => {
    const value = env[name];
    if (!value) throw new Error(`Missing ${name} for tagged macOS release signing`);
    return value;
  };

  return {
    osxSign: {
      identity: required('MACOS_SIGNING_IDENTITY'),
      keychain: required('MACOS_SIGNING_KEYCHAIN'),
      continueOnError: false,
      optionsForFile: () => ({ hardenedRuntime: true }),
    },
    osxNotarize: {
      appleApiKey: required('APPLE_API_KEY_PATH'),
      appleApiKeyId: required('APPLE_API_KEY_ID'),
      appleApiIssuer: required('APPLE_API_ISSUER_ID'),
    },
  };
}
