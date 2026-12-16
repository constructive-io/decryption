import type { VaultFieldMeta } from '../../../shared/api';

/** Only non-concealed values may be loaded without an explicit reveal action. */
export const loadVisibleFields = async (
  fields: VaultFieldMeta[],
  reveal: (name: string) => Promise<string>
): Promise<Record<string, string>> =>
  Object.fromEntries(
    await Promise.all(
      fields
        .filter((field) => !field.concealed)
        .map(async (field) => [field.name, await reveal(field.name)])
    )
  );
