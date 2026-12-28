export const i18n = {
  en: { drop: "Drop a file here", choose: "Choose file", tools: "Tools", reset: "← New file" },
  es: { drop: "Suelta un archivo aquí", choose: "Elegir archivo", tools: "Herramientas", reset: "← Nuevo archivo" },
  fr: { drop: "Déposez un fichier ici", choose: "Choisir un fichier", tools: "Outils", reset: "← Nouveau fichier" },
};

export function translate(lang, key) {
  return (i18n[lang] || i18n.en)[key] || i18n.en[key] || key;
}
