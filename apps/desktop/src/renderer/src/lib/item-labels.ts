import type { ItemKind } from '../../../shared/api';

export const ITEM_KINDS: { value: ItemKind; label: string }[] = [
  { value: 'login', label: 'Login' },
  { value: 'note', label: 'Secure note' },
  { value: 'card', label: 'Card' },
  { value: 'identity', label: 'Identity' },
  { value: 'wallet', label: 'Wallet' },
  { value: 'totp', label: 'One-time code' },
  { value: 'ssh_key', label: 'SSH key' },
];

export const itemLabel = (kind: ItemKind): string =>
  ITEM_KINDS.find((entry) => entry.value === kind)?.label ?? kind;

export const fieldLabel = (name: string): string => {
  const label = name === 'seed' ? 'Setup key' : name.replace(/_/g, ' ');
  return label.charAt(0).toUpperCase() + label.slice(1);
};
