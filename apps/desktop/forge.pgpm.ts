import fs from 'node:fs';
import path from 'node:path';

const MODULE_PARTS = ['pgpm.plan', 'deploy', 'revert', 'verify', 'package.json', 'Makefile'];

/**
 * A new vault is made by deploying the dcrypt-vault pgpm module, which pgpm resolves inside a
 * workspace: `pgpm.json`, the module, and the extensions it requires. This stages that workspace
 * without tests or node_modules; its three entries ship in the app's resources, where
 * `vaultModulePath` (src/main/vault-service.ts) looks for the module.
 */
export function stagePgpmWorkspace(projectDir: string): string[] {
  const repo = path.resolve(projectDir, '../..');
  const stage = path.join(projectDir, 'release', 'pgpm-workspace');
  fs.rmSync(stage, { recursive: true, force: true });

  const copyModule = (from: string, to: string) => {
    const control = fs.readdirSync(from).filter((file) => file.endsWith('.control'));
    for (const part of [...MODULE_PARTS, ...control]) {
      const source = path.join(from, part);
      if (fs.existsSync(source)) fs.cpSync(source, path.join(to, part), { recursive: true });
    }
  };

  fs.mkdirSync(stage, { recursive: true });
  fs.copyFileSync(path.join(repo, 'pgpm.json'), path.join(stage, 'pgpm.json'));
  copyModule(
    path.join(repo, 'pgpm-modules', 'dcrypt-vault'),
    path.join(stage, 'pgpm-modules', 'dcrypt-vault')
  );
  const scope = path.join(repo, 'extensions', '@pgpm');
  for (const name of fs.readdirSync(scope)) {
    copyModule(path.join(scope, name), path.join(stage, 'extensions', '@pgpm', name));
  }
  return ['pgpm.json', 'pgpm-modules', 'extensions'].map((entry) => path.join(stage, entry));
}
