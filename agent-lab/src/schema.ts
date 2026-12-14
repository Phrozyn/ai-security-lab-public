// Validator for the JSON Schema keyword subset that schema/event.schema.json uses.
// Any keyword outside the subset throws, in every node of the schema, so a schema edit that
// the validator would silently ignore fails instead.

const ANNOTATIONS = ["$schema", "$id", "title", "description"];
const SUPPORTED = new Set([
  ...ANNOTATIONS,
  "$defs",
  "$ref",
  "type",
  "enum",
  "const",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "minLength",
  "minimum",
  "pattern",
  "oneOf",
]);
const TYPES = new Set(["string", "integer", "number", "boolean", "object", "array", "null"]);

type Schema = Record<string, any>;

function isObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Throws on a keyword the validator does not support, anywhere in the schema. */
export function checkKeywords(schema: Schema, path = "#"): void {
  if (!isObject(schema)) throw new Error(`${path}: a schema must be an object`);
  for (const key of Object.keys(schema)) {
    if (!SUPPORTED.has(key)) throw new Error(`${path}: unsupported schema keyword "${key}"`);
  }
  if ("type" in schema) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    for (const t of types) if (!TYPES.has(t)) throw new Error(`${path}: unknown type "${t}"`);
  }
  if ("additionalProperties" in schema && typeof schema.additionalProperties !== "boolean") {
    throw new Error(`${path}: additionalProperties supports only true or false`);
  }
  if ("required" in schema && !(Array.isArray(schema.required) && schema.required.every((r: unknown) => typeof r === "string"))) {
    throw new Error(`${path}: required must be an array of strings`);
  }
  if ("enum" in schema && !Array.isArray(schema.enum)) throw new Error(`${path}: enum must be an array`);
  if ("$ref" in schema && typeof schema.$ref !== "string") throw new Error(`${path}: $ref must be a string`);
  if ("pattern" in schema) new RegExp(schema.pattern);
  if ("properties" in schema) {
    if (!isObject(schema.properties)) throw new Error(`${path}/properties must be an object`);
    for (const [k, v] of Object.entries(schema.properties)) checkKeywords(v, `${path}/properties/${k}`);
  }
  if ("$defs" in schema) {
    if (!isObject(schema.$defs)) throw new Error(`${path}/$defs must be an object`);
    for (const [k, v] of Object.entries(schema.$defs)) checkKeywords(v, `${path}/$defs/${k}`);
  }
  if ("items" in schema) checkKeywords(schema.items, `${path}/items`);
  if ("oneOf" in schema) {
    if (!Array.isArray(schema.oneOf)) throw new Error(`${path}/oneOf must be an array`);
    schema.oneOf.forEach((s: Schema, i: number) => checkKeywords(s, `${path}/oneOf/${i}`));
  }
}

const checked = new WeakSet<object>();

function typeMatches(t: string, v: unknown): boolean {
  switch (t) {
    case "string":
      return typeof v === "string";
    case "integer":
      return typeof v === "number" && Number.isInteger(v);
    case "number":
      return typeof v === "number" && Number.isFinite(v);
    case "boolean":
      return typeof v === "boolean";
    case "object":
      return isObject(v);
    case "array":
      return Array.isArray(v);
    case "null":
      return v === null;
    default:
      throw new Error(`unknown type "${t}"`);
  }
}

function resolveRef(root: Schema, ref: string): Schema {
  const m = /^#\/\$defs\/([A-Za-z0-9_]+)$/.exec(ref);
  if (!m) throw new Error(`unsupported $ref "${ref}": only #/$defs/<name> is supported`);
  const target = root.$defs?.[m[1]];
  if (!target) throw new Error(`unresolvable $ref "${ref}"`);
  return target;
}

function walk(root: Schema, schema: Schema, value: unknown, path: string): string[] {
  if ("$ref" in schema) return walk(root, resolveRef(root, schema.$ref), value, path);
  const errors: string[] = [];
  const at = path === "" ? "/" : path;
  if ("type" in schema) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t: string) => typeMatches(t, value))) {
      errors.push(`${at}: expected ${types.join(" or ")}`);
      return errors;
    }
  }
  if ("const" in schema && JSON.stringify(schema.const) !== JSON.stringify(value)) {
    errors.push(`${at}: must equal ${JSON.stringify(schema.const)}`);
  }
  if ("enum" in schema && !schema.enum.some((e: unknown) => JSON.stringify(e) === JSON.stringify(value))) {
    errors.push(`${at}: must be one of ${JSON.stringify(schema.enum)}`);
  }
  if (typeof value === "string") {
    if ("minLength" in schema && value.length < schema.minLength) errors.push(`${at}: shorter than ${schema.minLength}`);
    if ("pattern" in schema && !new RegExp(schema.pattern).test(value)) errors.push(`${at}: does not match ${schema.pattern}`);
  }
  if (typeof value === "number" && "minimum" in schema && value < schema.minimum) errors.push(`${at}: below ${schema.minimum}`);
  if (isObject(value)) {
    for (const r of schema.required ?? []) if (!(r in value)) errors.push(`${path}/${r}: required property is missing`);
    const props = schema.properties ?? {};
    for (const [k, v] of Object.entries(value)) {
      if (k in props) errors.push(...walk(root, props[k], v, `${path}/${k}`));
      else if (schema.additionalProperties === false) errors.push(`${path}/${k}: property is not allowed`);
    }
  }
  if (Array.isArray(value) && "items" in schema) {
    value.forEach((item, i) => errors.push(...walk(root, schema.items, item, `${path}/${i}`)));
  }
  if ("oneOf" in schema) {
    const results = schema.oneOf.map((s: Schema) => walk(root, s, value, path));
    const matched = results.filter((r: string[]) => r.length === 0).length;
    if (matched === 0) {
      // The branch with the fewest errors is the one the author meant.
      const best = results.reduce((a: string[], b: string[]) => (b.length < a.length ? b : a));
      errors.push(`${at}: matches no oneOf branch; closest branch:`, ...best.map((e: string) => `  ${e}`));
    } else if (matched > 1) {
      errors.push(`${at}: matches more than one oneOf branch`);
    }
  }
  return errors;
}

/** Returns the list of violations; an empty list means the value is valid. Throws on an unsupported schema. */
export function validate(schema: Schema, value: unknown): string[] {
  if (!checked.has(schema)) {
    checkKeywords(schema);
    checked.add(schema);
  }
  return walk(schema, schema, value, "");
}
