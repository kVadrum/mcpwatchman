// A copy loop over a caller's OWN KEYS is the sink; a loop over a list is not.
export function own(src: any, t: any) {
  for (const k in src) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (let k in src) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (var k in src) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Object.keys(src)) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Reflect.ownKeys(src)) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Object.keys(src) as string[]) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Object.keys(src ?? {})) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Object.keys(src.a(src.b(src.c())))) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
  for (const k of Object.keys(src.a(1)) as (keyof T)[]) { t[k] = src[k]; } // FIRE: mcp-js-prototype-pollution-merge-loop
}
const NAMES = ["a", "b"];
export function fixed(caps: any, t: any) {
  for (const k of ["setImage", "restart"] as const) { t[k] = caps[k]; }
  for (const k of Object.keys(caps).map(() => "fixed")) { t[k] = 1; }
  for (const k of Reflect.keys(caps)) { t[k] = 1; }
  for (let k of NAMES) { t[k] = caps[k]; }
  for (var k of NAMES) { t[k] = caps[k]; }
}
