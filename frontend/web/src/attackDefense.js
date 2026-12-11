import { ATTAQUES } from "./attacks.js";

/**
 * Table type de tuple malveillant -> nom de la défense attendue.
 * Construite à partir de attacks.js pour rester synchro.
 */
export const DEF_LABEL = Object.fromEntries(
    Object.values(ATTAQUES)
        .filter((a) => a.vecteur?.type)
        .map((a) => [a.vecteur.type.replace(/^\^|\$$/g, ""), a.defenseNom])
);

/**
 * Renvoie le nom de la protection qui doit bloquer ce type d'attaque,
 * ou "—" si aucune n'est active.
 */
export function getDefenseFor(type, modes = []) {
    const has = (m) => modes.includes(m);

    // DDoS et variantes
    if (/^FLOOD_\d+$/.test(type)) return has("seuil_agrege") ? "Seuil agrégé" : "—";
    if (type === "FLOOD_LS")      return has("seuil_long") ? "Fenêtre longue" : "—";
    if (type === "FLOODC")        return has("archivage_local") ? "Archivage local" : "—";
    if (type === "FLOODW")        return has("limitation") ? "Limitation" : "—";
    if (type === "FLOOD")         return has("detection") ? "Détection par seuil" : "—";

    // Intégrité / identité
    if (type === "REJEU")    return has("nonce") ? "Nonce / timestamp" : "—";
    if (type === "SYBIL")    return has("identite_unique") ? "Identité unique"
        : has("certificats") ? "Certificats" : "—";
    if (type === "ACCES")    return has("rbac") ? "RBAC" : "—";
    if (type === "ECG_FAUX") return has("auth") ? "Authentification" : "—";

    // Fallback sur la table
    return DEF_LABEL[type] || "—";
}