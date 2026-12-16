import fs from 'node:fs';
import path from 'node:path';

import { dependencies } from './package.json';

// electron-vite leaves every `dependencies` entry of package.json as a runtime import of the main
// bundle, so each one ships in the app with its own production dependency tree.
export const MAIN_EXTERNALS = Object.keys(dependencies);

type Manifest = {
  dependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
};

function resolvePackage(name: string, fromDir: string): string | undefined {
  for (let dir = fromDir; ; dir = path.dirname(dir)) {
    if (path.basename(dir) !== 'node_modules') {
      const candidate = path.join(dir, 'node_modules', name);
      if (fs.existsSync(path.join(candidate, 'package.json'))) return fs.realpathSync(candidate);
    }
    if (dir === path.dirname(dir)) return undefined;
  }
}

function lookupChain(outDir: string, rootDir: string): string[] {
  const chain: string[] = [];
  for (let dir = outDir; dir.startsWith(rootDir); dir = path.dirname(dir)) {
    if (path.basename(dir) !== 'node_modules') chain.push(path.join(dir, 'node_modules'));
    if (dir === rootDir) break;
  }
  return chain;
}

function dependencyNames(pkgDir: string): string[] {
  const manifest = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8')) as Manifest;
  const names = new Set([
    ...Object.keys(manifest.dependencies ?? {}),
    ...Object.keys(manifest.optionalDependencies ?? {}),
    ...Object.keys(manifest.peerDependencies ?? {}),
  ]);
  return [...names].filter((name) => !name.startsWith('@types/'));
}

// Copies the external packages and their production dependency tree into buildPath/node_modules.
// A version that conflicts with one already on the lookup path nests under its dependent.
export function copyExternals(projectDir: string, buildPath: string, externals = MAIN_EXTERNALS): void {
  const placed = new Map<string, string>();
  const queue: { srcDir: string; outDir: string }[] = [];

  const place = (name: string, fromSrc: string, fromOut: string) => {
    const srcDir = resolvePackage(name, fromSrc);
    if (!srcDir) return;
    const chain = lookupChain(fromOut, buildPath);
    for (const modulesDir of chain) {
      const existing = placed.get(path.join(modulesDir, name));
      if (existing === srcDir) return;
      if (existing) {
        enqueue(srcDir, path.join(chain[0], name));
        return;
      }
    }
    enqueue(srcDir, path.join(chain[chain.length - 1], name));
  };

  const enqueue = (srcDir: string, outDir: string) => {
    placed.set(outDir, srcDir);
    fs.cpSync(srcDir, outDir, {
      recursive: true,
      dereference: true,
      filter: (src) => !path.relative(srcDir, src).split(path.sep).includes('node_modules'),
    });
    queue.push({ srcDir, outDir });
  };

  for (const name of externals) place(name, projectDir, buildPath);
  for (let item = queue.shift(); item; item = queue.shift()) {
    for (const name of dependencyNames(item.srcDir)) place(name, item.srcDir, item.outDir);
  }
}
