// Rollen en rechten van het AI Office. De server controleert rechten per route; de rol komt uit de database
// (lidmaatschap), nooit uit het verzoek. Een opdracht in een chat of werkopdracht geeft nooit extra rechten.
// Let op: geen enkel recht hier geeft toegang tot externe wijzigingen. Die lopen uitsluitend via de beleidsmotor
// in het Menté Dashboard, met de goedkeuring en tweestapsverificatie daar.
export const ROLES = ['owner', 'viewer'];

const ALL = ['office:read', 'workitems:write', 'audit:read', 'system:read', 'org:manage'];
const PERMISSIONS = {
  owner: ALL,
  viewer: ['office:read'],
};

export const permissionsFor = (role) => PERMISSIONS[role] || [];
export const can = (role, perm) => permissionsFor(role).includes(perm);

/** Kaart van API-routes naar vereiste rechten (methode + patroon). */
export const ROUTE_PERMISSIONS = [
  ['GET', /^\/api\/office\//, 'office:read'],
  ['GET', /^\/api\/work-items$/, 'office:read'],
  ['POST', /^\/api\/work-items$/, 'workitems:write'],
  ['POST', /^\/api\/work-items\/[^/]+\/transition$/, 'workitems:write'],
  ['GET', /^\/api\/audit(\/verify)?$/, 'audit:read'],
  ['GET', /^\/api\/system\/status$/, 'system:read'],
  ['POST', /^\/api\/auth\/logout-all$/, 'office:read'], // eigen sessies beëindigen mag iedere ingelogde gebruiker
];

/** Onbekende routes: lezen vraagt office:read, elke andere methode org:manage (streng). */
export function requiredPermission(method, pathname) {
  for (const [m, re, perm] of ROUTE_PERMISSIONS) if (m === method && re.test(pathname)) return perm;
  return method === 'GET' ? 'office:read' : 'org:manage';
}
