/**
 * Node-only helpers for tests and repository tools: load a vectors directory
 * (manifest + every fixture) and the schema files. Not part of the browser-safe
 * library and not exported from src/index.ts.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { ConformanceManifest, ConformanceVectors } from '../src/index.ts';

function parseJsonFile(path: string, label: string): unknown {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    throw new Error(`cannot read ${label} "${path}": ${error instanceof Error ? error.message : String(error)}`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch (error) {
    throw new Error(`cannot parse ${label} "${path}": ${error instanceof Error ? error.message : String(error)}`);
  }
}

/** Load vectors/receipt-v1 (or any compatible directory): manifest and files keyed by posix relative path. */
export function loadVectorsDir(dir: string, options: { includeManifestInFiles?: boolean } = {}): ConformanceVectors {
  const manifest = parseJsonFile(join(dir, 'manifest.json'), 'vectors manifest') as ConformanceManifest;
  const files: Record<string, unknown> = {};
  if (options.includeManifestInFiles === true) files['manifest.json'] = manifest;
  const walk = (current: string, prefix: string): void => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
      const full = join(current, entry.name);
      const rel = prefix === '' ? entry.name : `${prefix}/${entry.name}`;
      if (entry.isDirectory()) walk(full, rel);
      else if (entry.isFile() && entry.name.endsWith('.json') && rel !== 'manifest.json') {
        files[rel] = parseJsonFile(full, `vector file ${rel}`);
      }
    }
  };
  walk(dir, '');
  return { manifest, files };
}

/** Load every *.schema.json file in `dir` keyed by file name. */
export function loadSchemas(dir: string): Record<string, unknown> {
  const schemas: Record<string, unknown> = {};
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith('.schema.json')) continue;
    const full = join(dir, name);
    if (!statSync(full).isFile()) continue;
    schemas[name] = parseJsonFile(full, `schema ${name}`);
  }
  return schemas;
}
