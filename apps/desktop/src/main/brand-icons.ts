import { applyMonoColor, getIcon, listIcons, readIconSvg } from '@constructive-io/integration-icons';
import * as simpleIcons from 'simple-icons';

import type { BrandIcon } from '../shared/api';
import svglIcons from './svgl-icons.json';

/**
 * Brand marks for vault items. Lookup runs in the main process so artwork
 * stays offline without adding the catalogs to the renderer bundle.
 */
const normalize = (value: string, keepDomainSuffix = false): string =>
  value
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/(\.(?:com|org|net|io|co|dev|app|xyz)\b).*$/, keepDomainSuffix ? '$1' : '')
    .replace(/[^a-z0-9]/g, '');

const integrationAliases = new Map([
  ['anthropic_black', 'anthropic'],
  ['antigravity', 'google-antigravity'],
  ['apache-kafka', 'kafka'],
  ['apachecassandra', 'cassandra'],
  ['apachecouchdb', 'couchdb'],
  ['apachekafka', 'kafka'],
  ['apachemaven', 'maven'],
  ['argo', 'argocd'],
  ['asana-logo', 'asana'],
  ['bunnydotnet', 'bunny-net'],
  ['cal', 'cal-com'],
  ['caldotcom', 'cal-com'],
  ['claudecode', 'claude-code'],
  ['clerk-icon', 'clerk'],
  ['cloudflareworkers', 'cloudflare-workers'],
  ['cockroachlabs', 'cockroachdb'],
  ['copilot', 'github-copilot'],
  ['drive', 'google-drive'],
  ['envoyproxy', 'envoy'],
  ['facebook-icon', 'facebook'],
  ['fly', 'fly-io'],
  ['flydotio', 'fly-io'],
  ['githubactions', 'github-actions'],
  ['githubcopilot', 'github-copilot'],
  ['golang', 'go'],
  ['googleanalytics', 'google-analytics'],
  ['googlecloud', 'google-cloud'],
  ['googlecloudstorage', 'google-cloud-storage'],
  ['googledrive', 'google-drive'],
  ['googlegemini', 'google-gemini'],
  ['googlemaps', 'google-maps'],
  ['googleMaps', 'google-maps'],
  ['googletranslate', 'google-translate'],
  ['helpscout', 'help-scout'],
  ['hugging_face', 'hugging-face'],
  ['huggingface', 'hugging-face'],
  ['instagram-icon', 'instagram'],
  ['jetbrainsSolid', 'jetbrains'],
  ['jwt', 'cred-jwt'],
  ['kimi-icon', 'kimi'],
  ['langchain-logo', 'langchain'],
  ['lemonsqueezy', 'lemon-squeezy'],
  ['microsoft-onedrive', 'onedrive'],
  ['mistral-ai_logo', 'mistral-ai'],
  ['mistralai', 'mistral-ai'],
  ['mongodb-icon', 'mongodb'],
  ['moonshotai', 'moonshot-ai'],
  ['mysql-icon', 'mysql'],
  ['natsdotio', 'nats'],
  ['nextjs_icon', 'nextdotjs'],
  ['nodejs', 'nodedotjs'],
  ['nvidia-icon', 'nvidia'],
  ['qdrant-icon', 'qdrant'],
  ['render_black', 'render'],
  ['resend-icon-black', 'resend'],
  ['saucelabs', 'sauce-labs'],
  ['sonarqubeserver', 'sonarqube'],
  ['tiktok-icon', 'tiktok'],
  ['togetherai', 'together-ai'],
  ['traefikproxy', 'traefik'],
  ['twitter', 'x'],
  ['vault', 'hashicorp-vault'],
  ['whatsapp-icon', 'whatsapp'],
  ['wireguard', 'cred-wireguard'],
  ['zdotai', 'z-ai'],
]);

const integrationIndex = (() => {
  const icons = listIcons();
  const index = new Map(icons.map(({ slug }) => [normalize(slug, true), slug]));
  for (const { name, slug } of icons) {
    const key = normalize(name, true);
    if (!index.has(key)) index.set(key, slug);
  }
  return index;
})();
const integrationLogos = new Map<string, BrandIcon>();

const integrationLogo = (slug: string): BrandIcon | undefined => {
  const cached = integrationLogos.get(slug);
  if (cached) return cached;
  const icon = getIcon(slug);
  if (!icon) return;
  const light = readIconSvg(slug, 'color');
  const dark = icon.darkMono ? applyMonoColor(readIconSvg(slug, 'mono'), '#ffffff') : light;
  const logo: BrandIcon = { kind: 'logo', title: icon.name, slug, light, dark };
  integrationLogos.set(slug, logo);
  return logo;
};

interface SvglEntry {
  title: string;
  slug: string;
  light: string;
  dark?: string;
}

const legacyIndex = ((): Map<string, BrandIcon> => {
  const map = new Map<string, BrandIcon>();
  const add = (key: string, icon: BrandIcon): void => {
    if (key && !map.has(key)) map.set(key, icon);
  };

  // simple-icons first so svgl's colour art overrides it below
  for (const icon of Object.values(simpleIcons)) {
    if (typeof icon !== 'object' || icon === null || !('slug' in icon)) continue;
    const { title, slug, path, hex } = icon as {
      title: string;
      slug: string;
      path: string;
      hex: string;
    };
    const entry: BrandIcon = { kind: 'glyph', title, slug, path, hex: `#${hex}` };
    add(normalize(slug), entry);
    add(normalize(title), entry);
  }

  for (const entry of Object.values(svglIcons as Record<string, SvglEntry>)) {
    const icon: BrandIcon = {
      kind: 'logo',
      title: entry.title,
      slug: entry.slug,
      light: entry.light,
      dark: entry.dark ?? entry.light,
    };
    map.set(normalize(entry.slug), icon);
    map.set(normalize(entry.title), icon);
  }
  return map;
})();

const lookupName = (name: string): BrandIcon | undefined => {
  const key = normalize(name);
  const legacy = legacyIndex.get(key);
  // Kit.co and ConvertKit (Kit) share a slug but are different services.
  if (legacy?.slug === 'kit') return legacy;
  const slug = legacy
    ? (integrationAliases.get(legacy.slug) ?? legacy.slug)
    : (integrationIndex.get(normalize(name, true)) ?? integrationIndex.get(key));
  return (slug ? integrationLogo(slug) : undefined) ?? legacy;
};

/**
 * Best-effort match for a vault item's title. Tries the whole title first, then
 * its leading words, so "GitHub (alice@example.com)" and "Coinbase Pro" both hit.
 */
export const lookupBrandIcon = (name: string): BrandIcon | null => {
  const direct = lookupName(name);
  if (direct) return direct;
  const words = name.split(/[\s:/(),—-]+/).filter(Boolean);
  for (let count = words.length; count > 0; count--) {
    const candidate = lookupName(words.slice(0, count).join(''));
    if (candidate) return candidate;
  }
  return null;
};

export const lookupBrandIcons = (names: string[]): Record<string, BrandIcon | null> =>
  Object.fromEntries(names.map((name) => [name, lookupBrandIcon(name)]));
