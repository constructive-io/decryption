import type { ItemKind } from '../../../shared/api';

const ITEM_LABELS: Record<ItemKind, string> = {
  login: 'Login', note: 'Secure note', card: 'Card', identity: 'Identity',
  wallet: 'Wallet', totp: 'One-time code', ssh_key: 'SSH key',
  account: 'Constructive connection', api_key: 'API key', passkey: 'Passkey'
};

export const ITEM_TYPES = (Object.keys(ITEM_LABELS) as ItemKind[]).map((value) => ({
  value, label: ITEM_LABELS[value]
}));

// Connections and passkeys are provisioned by their own flows, not the item form.
export const ITEM_KINDS = ITEM_TYPES.filter(({ value }) =>
  !['account', 'api_key', 'passkey'].includes(value)
);

export const itemLabel = (kind: ItemKind): string =>
  ITEM_LABELS[kind];

export const fieldLabel = (name: string): string => {
  const label = name === 'seed' ? 'Setup key' : name.replace(/_/g, ' ');
  return label.charAt(0).toUpperCase() + label.slice(1);
};
