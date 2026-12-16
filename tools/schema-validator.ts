/**
 * Tiny zero-dependency JSON Schema (draft 2020-12 subset) validator used ONLY by
 * this repository's tests to check that the published schema files and the
 * conformance vector fixtures agree structurally.
 *
 * It is deliberately NOT a complete JSON Schema implementation and is not part
 * of the published library API. Supported keywords: $ref (local JSON pointers
 * and relative file refs with optional fragment), type, const, enum, required,
 * properties, additionalProperties (boolean or schema), pattern, minLength,
 * minimum, items, minItems, allOf, anyOf, oneOf, if/then/else, not. `format` is
 * ignored. Unknown keywords are ignored.
 */

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasOwn = (v: object, key: string): boolean => Object.prototype.hasOwnProperty.call(v, key);

export interface SchemaContext {
  /** Schema files keyed by file name, e.g. "receipt.schema.json". */
  schemas: Record<string, unknown>;
}

interface Resolved {
  schema: unknown;
  file: string;
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, index) => deepEqual(item, b[index]));
  }
  if (typeof a === 'object') {
    const ar = a as Record<string, unknown>;
    const br = b as Record<string, unknown>;
    const ak = Object.keys(ar);
    const bk = Object.keys(br);
    if (ak.length !== bk.length) return false;
    return ak.every((key) => hasOwn(br, key) && deepEqual(ar[key], br[key]));
  }
  return false;
}

function pointer(root: unknown, fragment: string, display: string): unknown {
  if (fragment === '' || fragment === '#') return root;
  const raw = fragment.startsWith('#') ? fragment.slice(1) : fragment;
  if (!raw.startsWith('/')) throw new Error(`unsupported $ref fragment "${fragment}" in ${display}`);
  let current: unknown = root;
  for (const part of raw.slice(1).split('/')) {
    const key = decodeURIComponent(part).replace(/~1/g, '/').replace(/~0/g, '~');
    if (!isRecord(current) && !Array.isArray(current)) throw new Error(`cannot resolve $ref fragment "${fragment}" in ${display}`);
    if (Array.isArray(current)) current = current[Number(key)];
    else current = (current as Record<string, unknown>)[key];
    if (current === undefined) throw new Error(`cannot resolve $ref fragment "${fragment}" in ${display}`);
  }
  return current;
}

function resolveRef(ref: string, baseFile: string, context: SchemaContext): Resolved {
  const hash = ref.indexOf('#');
  const filePart = hash >= 0 ? ref.slice(0, hash) : ref;
  const fragment = hash >= 0 ? ref.slice(hash) : '';
  const file = filePart === '' ? baseFile : filePart.replace(/^\.\//, '');
  const root = context.schemas[file];
  if (root === undefined) throw new Error(`unknown schema file "${file}" referenced from ${baseFile}`);
  return { schema: pointer(root, fragment, baseFile), file };
}

function typeMatches(value: unknown, type: string): boolean {
  switch (type) {
    case 'object':
      return isRecord(value);
    case 'array':
      return Array.isArray(value);
    case 'string':
      return typeof value === 'string';
    case 'number':
      return typeof value === 'number' && Number.isFinite(value);
    case 'integer':
      return typeof value === 'number' && Number.isInteger(value);
    case 'boolean':
      return typeof value === 'boolean';
    case 'null':
      return value === null;
    default:
      throw new Error(`unsupported schema type "${type}"`);
  }
}

function validateNode(
  value: unknown,
  schema: unknown,
  baseFile: string,
  context: SchemaContext,
  path: string,
  errors: string[],
): void {
  if (schema === true || schema === undefined) return;
  if (schema === false) {
    errors.push(`${path}: schema is false`);
    return;
  }
  if (!isRecord(schema)) return;

  if (typeof schema.$ref === 'string') {
    const resolved = resolveRef(schema.$ref, baseFile, context);
    validateNode(value, resolved.schema, resolved.file, context, path, errors);
  }
  if (hasOwn(schema, 'type')) {
    const types = typeof schema.type === 'string' ? [schema.type] : Array.isArray(schema.type) ? schema.type as string[] : [];
    if (types.length > 0 && !types.some((type) => typeMatches(value, type))) {
      errors.push(`${path}: expected type ${types.join('|')}, got ${value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value}`);
      return;
    }
  }
  if (hasOwn(schema, 'const') && !deepEqual(value, schema.const)) {
    errors.push(`${path}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }
  if (Array.isArray(schema.enum) && !schema.enum.some((option) => deepEqual(value, option))) {
    errors.push(`${path}: value ${JSON.stringify(value)} is not one of ${JSON.stringify(schema.enum)}`);
  }
  if (Array.isArray(schema.allOf)) {
    for (const sub of schema.allOf) validateNode(value, sub, baseFile, context, path, errors);
  }
  if (Array.isArray(schema.anyOf)) {
    const branches = schema.anyOf.map((sub) => {
      const subErrors: string[] = [];
      validateNode(value, sub, baseFile, context, path, subErrors);
      return subErrors;
    });
    if (!branches.some((subErrors) => subErrors.length === 0)) errors.push(`${path}: does not match anyOf branch`);
  }
  if (Array.isArray(schema.oneOf)) {
    let matching = 0;
    for (const sub of schema.oneOf) {
      const subErrors: string[] = [];
      validateNode(value, sub, baseFile, context, path, subErrors);
      if (subErrors.length === 0) matching += 1;
    }
    if (matching !== 1) errors.push(`${path}: matches ${matching} oneOf branches (expected exactly 1)`);
  }
  if (hasOwn(schema, 'not')) {
    const subErrors: string[] = [];
    validateNode(value, schema.not, baseFile, context, path, subErrors);
    if (subErrors.length === 0) errors.push(`${path}: must not match the "not" schema`);
  }
  if (hasOwn(schema, 'if')) {
    const conditionErrors: string[] = [];
    validateNode(value, schema.if, baseFile, context, path, conditionErrors);
    const branch = conditionErrors.length === 0 ? schema.then : schema.else;
    if (branch !== undefined) validateNode(value, branch, baseFile, context, path, errors);
  }

  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errors.push(`${path}: shorter than minLength ${schema.minLength}`);
    }
    if (typeof schema.pattern === 'string' && !new RegExp(schema.pattern, 'u').test(value)) {
      errors.push(`${path}: does not match pattern ${schema.pattern}`);
    }
  }
  if (typeof value === 'number' && typeof schema.minimum === 'number' && value < schema.minimum) {
    errors.push(`${path}: below minimum ${schema.minimum}`);
  }
  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push(`${path}: fewer than minItems ${schema.minItems}`);
    }
    if (hasOwn(schema, 'items')) {
      for (let i = 0; i < value.length; i += 1) validateNode(value[i], schema.items, baseFile, context, `${path}[${i}]`, errors);
    }
  }
  if (isRecord(value)) {
    if (Array.isArray(schema.required)) {
      for (const key of schema.required) {
        if (typeof key === 'string' && !hasOwn(value, key)) errors.push(`${path}: missing required property "${key}"`);
      }
    }
    const properties = isRecord(schema.properties) ? schema.properties : {};
    for (const key of Object.keys(value)) {
      if (hasOwn(properties, key)) {
        validateNode(value[key], properties[key], baseFile, context, `${path}.${key}`, errors);
      } else if (schema.additionalProperties === false) {
        errors.push(`${path}: unexpected additional property "${key}"`);
      } else if (isRecord(schema.additionalProperties)) {
        validateNode(value[key], schema.additionalProperties, baseFile, context, `${path}.${key}`, errors);
      }
    }
  }
}

/** Validate `value` against `schemaFile` (a name in context.schemas). Returns error strings. */
export function validateSchema(value: unknown, schemaFile: string, context: SchemaContext): string[] {
  const schema = context.schemas[schemaFile];
  if (schema === undefined) return [`unknown schema file "${schemaFile}"`];
  const errors: string[] = [];
  try {
    validateNode(value, schema, schemaFile, context, '$', errors);
  } catch (error) {
    errors.push(`validator error: ${error instanceof Error ? error.message : String(error)}`);
  }
  return errors;
}
