// De tien medewerkers van het AI Office en de ruimtes van het kantoor.
// Rechten (afdeling, toegestane actietypen) komen uitsluitend uit het register van het dashboard (REGISTRY);
// hier staan alleen weergavegegevens. Een test controleert dat beide lijsten exact overeenkomen.
import { REGISTRY } from './contract.js';

export const ROOMS = [
  { id: 'receptie', name: 'Receptie' },
  { id: 'ceo', name: 'CEO-kantoor' },
  { id: 'directie', name: 'Directiekantoor' },
  { id: 'sea', name: 'SEA' },
  { id: 'meta', name: 'Meta Ads' },
  { id: 'seo', name: 'SEO' },
  { id: 'content', name: 'Contentstudio' },
  { id: 'design', name: 'Designstudio' },
  { id: 'web', name: 'Webontwikkeling' },
  { id: 'analytics', name: 'Analytics' },
  { id: 'financien', name: 'Financiën' },
  { id: 'kwaliteit', name: 'Kwaliteit & Risico' },
  { id: 'vergader', name: 'Vergaderruimte' },
];

// Titels en missies zoals in de rolprofielen van fase C (PR #8, class-role-profiles.php).
export const PROFILES = {
  marketing_director: { title: 'Marketing Director', room: 'directie', mission: 'Prioriteert het werk van alle medewerkers, verdeelt taken en stelt dagelijks één samenvatting voor de CEO-inbox samen.' },
  google_ads_specialist: { title: 'Google Ads-specialist', room: 'sea', mission: "Houdt zoektermen, uitsluitingen, eind-URL's en bekende fouten in Google Ads op orde, binnen het bestaande budget." },
  meta_ads_specialist: { title: 'Meta Ads-specialist', room: 'meta', mission: 'Beoordeelt advertenties op de hele trechter, herstelt kapotte links en bereidt varianten voor als concept.' },
  seo_specialist: { title: 'SEO-specialist', room: 'seo', mission: 'Verbetert vindbaarheid met interne links, SEO-titels en -omschrijvingen en alt-teksten, en kiest blogonderwerpen.' },
  content_specialist: { title: 'Contentspecialist', room: 'content', mission: 'Schrijft de wekelijkse blog en verbetert teksten, in de merkstem en met producteigenschappen uit de bedrijfskennis.' },
  creative_designer: { title: 'Creative Designer', room: 'design', mission: 'Maakt beeldconcepten en briefings voor advertenties en blogs.' },
  web_developer: { title: 'Webontwikkelaar', room: 'web', mission: 'Herstelt technische fouten op de website: interne links, alt-teksten en spelfouten.' },
  data_analyst: { title: 'Data-analist', room: 'analytics', mission: 'Maakt de vaste analyses en meet het resultaat van uitgevoerde acties, met aandacht voor conversievertraging en attributie.' },
  financial_controller: { title: 'Financial Controller', room: 'financien', mission: 'Bewaakt kosten, marges, betaalkosten en de kostenlimieten van het AI Office.' },
  quality_risk_manager: { title: 'AI Quality & Risk Manager', room: 'kwaliteit', mission: "Toetst elke actie vóór uitvoering (kwaliteitsoordeel), bewaakt limieten en noodstoppen en meldt risico's." },
};

/** Medewerkers met weergavegegevens en de rechten uit het register. */
export function employees() {
  return REGISTRY.employees.map((e) => ({ id: e.id, department: e.department, actionTypes: [...e.actionTypes], ...(PROFILES[e.id] || { title: e.id, room: 'receptie', mission: '' }) }));
}

export const isEmployee = (id) => REGISTRY.employees.some((e) => e.id === id);
