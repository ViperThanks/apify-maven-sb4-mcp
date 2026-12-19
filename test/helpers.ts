import { readFileSync } from 'node:fs';

export const fixture = (name: string): string => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

export const POM_BOOT34 = fixture('pom-boot34-javax.xml');
export const POM_BOOT35_BOM = fixture('pom-boot35-property-bom.xml');
export const POM_BOOT42_CLEAN = fixture('pom-boot42-clean.xml');
export const POM_MALFORMED = fixture('pom-malformed.xml');
export const VT_EXHAUSTION_YML = fixture('application-vt-exhaustion.yml');
export const VT_TUNED_YML = fixture('application-vt-tuned.yml');
export const VT_PROPERTIES = fixture('application-vt.properties');
export const VT_NOT_ENABLED_YML = fixture('application-vt-not-enabled.yml');
