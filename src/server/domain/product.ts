// Works out which product a vulnerability belongs to, so findings can be
// grouped by the fix that clears them ("Update Mozilla Firefox") instead of
// one item per advisory. Pure functions: no database, no network.

/** Vendors whose operating systems are patched update by update, not by one upgrade. */
const GENERAL_PURPOSE_OS = new Set([
  "microsoft", "canonical", "redhat", "debian", "apple", "linux", "oracle", "suse",
  "centos", "fedoraproject", "almalinux", "rocky", "amazon", "google",
]);

/** Spellings that plain title-casing gets wrong. */
const DISPLAY: Record<string, string> = {
  vmware: "VMware", esxi: "ESXi", fortios: "FortiOS", openssh: "OpenSSH", openssl: "OpenSSL",
  winrar: "WinRAR", rarlab: "RARLAB", log4j: "Log4j", hp: "HP", ibm: "IBM", sql: "SQL",
  ios: "IOS", macos: "macOS", php: "PHP", mysql: "MySQL", postgresql: "PostgreSQL",
  nginx: "nginx", iis: "IIS", jre: "JRE", jdk: "JDK", vpn: "VPN", sap: "SAP", "7-zip": "7-Zip",
};

const pretty = (word: string) => DISPLAY[word] ?? word.charAt(0).toUpperCase() + word.slice(1);

/** "cpe:/a:mozilla:firefox:131.0" or "cpe:2.3:a:mozilla:firefox:…" → "Mozilla Firefox". */
export function productFromCpe(cpe: string): string | null {
  const parts = cpe.trim().toLowerCase().replace(/^cpe:2\.3:/, "cpe:/").replace(/^cpe:\//, "").split(":");
  const [part, vendor, product] = parts;
  if (!part || !vendor || !product || product === "*" || vendor === "*") return null;
  // An application, or the firmware of an appliance: one upgrade clears every finding.
  if (part === "o" && GENERAL_PURPOSE_OS.has(vendor)) return null;
  if (part !== "a" && part !== "o") return null;
  const words = (text: string) => text.split(/[_\s]+/).filter(Boolean).map(pretty);
  const vendorWords = words(vendor);
  const productWords = words(product);
  const repeatsVendor = productWords[0]?.toLowerCase() === vendorWords[0]?.toLowerCase();
  return (repeatsVendor ? productWords : [...vendorWords, ...productWords]).join(" ");
}

const END_OF_LIFE = /\b(SEoL|end[- ]of[- ]life|unsupported (version|operating system)|no longer supported|EOL\b)/i;

/**
 * Product named in a scanner's vulnerability title, or null when the title
 * describes a setting or an end-of-life system rather than a patchable product.
 */
export function productFromTitle(title: string): string | null {
  const t = title.replace(/^KB\d+:\s*/i, "").trim();
  if (END_OF_LIFE.test(t)) return null;
  const versioned = /^(.{2,60}?)\s+(?:<=?|prior to|before)\s+v?\d/i.exec(t);
  if (versioned) return versioned[1].trim();
  return null;
}

/** Looser title patterns, used only when nothing better is known. */
export function productFromTitleLoose(title: string): string | null {
  const t = title.replace(/^KB\d+:\s*/i, "").trim();
  if (END_OF_LIFE.test(t)) return null;
  const updates = /^Security Updates? for (.{2,60}?)(?:\s*\(.*\))?$/i.exec(t);
  if (updates) return updates[1].trim();
  const multiple = /^(.{2,60}?)\s+(?:Multiple Vulnerabilities|Security Update\b)/i.exec(t);
  if (multiple) return multiple[1].trim();
  return null;
}

/**
 * Best available product name for a vulnerability: a versioned title
 * ("Mozilla Firefox < 131.0.2"), then what the scanner says is affected,
 * then looser title patterns. Null means "treat it on its own".
 */
export function resolveProduct(title: string, cpes: string[] = [], vendorProduct?: string | null): string | null {
  if (END_OF_LIFE.test(title)) return null;
  const fromTitle = productFromTitle(title);
  if (fromTitle) return fromTitle;
  if (vendorProduct?.trim()) return vendorProduct.trim();
  for (const cpe of cpes) {
    const product = productFromCpe(cpe);
    if (product) return product;
  }
  return productFromTitleLoose(title);
}

/** Stable key for grouping: lower case, single spaces. */
export function fixKeyOf(product: string): string {
  return product.trim().toLowerCase().replace(/\s+/g, " ");
}

/** Does `value` match `pattern`, where * stands for any run of characters? Case-insensitive. */
export function globMatch(pattern: string, value: string): boolean {
  const escaped = pattern.trim().toLowerCase().replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`).test(value.trim().toLowerCase());
}
