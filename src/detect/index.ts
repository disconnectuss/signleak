import { posix } from 'node:path';
import { EXPIRY_WARNING_DAYS, MAX_TEXT_BYTES } from '../constants.ts';
import { RuleId } from '../rules.ts';
import { Severity, type Detection } from '../types.ts';
import { parseProvisioningProfile, type ProvisioningProfile } from './provisioning-profile.ts';
import { isBinary, isJavaKeystore, isPkcs12 } from './sniff.ts';

// The header must be followed by key material, so "-----BEGIN PRIVATE KEY-----\n..." placeholders in
// docs and .env.example files don't count. Legacy encrypted PEM has "Proc-Type:" lines in between;
// keys inside JSON or .env values use a literal "\n".
const PEM_PRIVATE_KEY =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:\s|\\n|[A-Za-z-]+:[^\n\\]*)*[A-Za-z0-9+/=]{40}/;
// The well-known password of Android's debug keystore, set in every React Native template.
const DEBUG_KEYSTORE_PASSWORD = 'android';
const APPLE_KEY_FILE_NAME = /^AuthKey_([A-Z0-9]{10})\.p8$/;
const KEYSTORE_EXTENSIONS = new Set(['.jks', '.keystore']);
const PROFILE_EXTENSIONS = new Set(['.mobileprovision', '.provisionprofile']);
const FIREBASE_CONFIG_FILE_NAMES = new Set(['google-services.json', 'GoogleService-Info.plist']);
const GRADLE_FILE_NAME = /\.gradle(?:\.kts)?$/;

// storePassword 'x' · storePassword = "x" · storePassword("x"), but not "${...}" or System.getenv(...)
const GRADLE_PASSWORD = /\b(?:storePassword|keyPassword)\b\s*(?:=|\()?\s*(["'])([^"'$]+)\1/;
// MYAPP_UPLOAD_STORE_PASSWORD=x · storePassword=x (Flutter key.properties) · android.injected.signing.key.password=x
const PROPERTIES_PASSWORD = /^\s*[\w.-]*(?:store|key)[._-]?password\s*[=:]\s*(\S.*)$/i;
const EAS_PASSWORD_FIELD = /"(?:keystorePassword|keyPassword|password)"\s*:\s*"[^"]+"/;

const DAY_MS = 24 * 60 * 60 * 1000;

/** File names worth reading when walking git history; detect() makes the actual decision. */
export const HISTORY_CANDIDATE =
  /\.(?:p8|p12|pfx|jks|keystore|pem|key|mobileprovision|provisionprofile|json|gradle|kts|properties)$|(?:^|\/)\.env(?:\.|$)/i;

function lineAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

function formatDate(date: Date): string {
  return date.toISOString().slice(0, 10);
}

export function describeExpiry(expiresAt: Date, now: Date): { text: string; expired: boolean; soon: boolean } {
  const days = Math.floor((expiresAt.getTime() - now.getTime()) / DAY_MS);
  if (days < 0) return { text: `expired ${formatDate(expiresAt)}`, expired: true, soon: false };
  return {
    text: `expires ${formatDate(expiresAt)} (in ${days} day${days === 1 ? '' : 's'})`,
    expired: false,
    soon: days <= EXPIRY_WARNING_DAYS,
  };
}

function profileDetection(profile: ProvisioningProfile, now: Date): Detection {
  const label = [
    `${profile.kind} profile`,
    profile.name && `"${profile.name}"`,
    profile.teamId && `(team ${profile.teamId})`,
  ]
    .filter(Boolean)
    .join(' ');

  // A profile stops working when either it or the certificate inside it expires.
  const firstCertificate = profile.certificates.toSorted((a, b) => a.expiresAt.getTime() - b.expiresAt.getTime())[0];
  const certificateExpiresFirst =
    firstCertificate !== undefined && (!profile.expiresAt || firstCertificate.expiresAt < profile.expiresAt);
  const effectiveExpiry = certificateExpiresFirst ? firstCertificate.expiresAt : profile.expiresAt;
  if (!effectiveExpiry) return { ruleId: RuleId.ProvisioningProfile, detail: label };

  const expiry = describeExpiry(effectiveExpiry, now);
  const cause = certificateExpiresFirst
    ? ` — its certificate "${firstCertificate.subject}" ${expiry.text}`
    : `, ${expiry.text}`;
  return {
    ruleId: RuleId.ProvisioningProfile,
    detail: label + cause,
    ...((expiry.expired || expiry.soon) && { severity: Severity.Medium }),
  };
}

function detectInText(fileName: string, text: string): Detection[] {
  if (FIREBASE_CONFIG_FILE_NAMES.has(fileName)) return [{ ruleId: RuleId.FirebaseConfig }];

  if (fileName.endsWith('.json') && /"type"\s*:\s*"service_account"/.test(text) && PEM_PRIVATE_KEY.test(text)) {
    const clientEmail = /"client_email"\s*:\s*"([^"]+)"/.exec(text)?.[1];
    return [{ ruleId: RuleId.GoogleServiceAccountKey, ...(clientEmail && { detail: clientEmail }) }];
  }

  if (fileName === 'credentials.json' && /"(?:keystore|distributionCertificate)"\s*:/.test(text)) {
    const match = EAS_PASSWORD_FIELD.exec(text);
    if (match) return [{ ruleId: RuleId.EasLocalCredentials, line: lineAt(text, match.index) }];
  }

  const passwordPattern = GRADLE_FILE_NAME.test(fileName)
    ? GRADLE_PASSWORD
    : fileName.endsWith('.properties')
      ? PROPERTIES_PASSWORD
      : undefined;
  if (passwordPattern) {
    const detections: Detection[] = [];
    text.split('\n').forEach((line, index) => {
      const value = passwordPattern.exec(line)?.at(-1)?.trim();
      // Skip "${VAR}" and "<your password>" placeholders; real values never reach the output.
      if (value && value !== DEBUG_KEYSTORE_PASSWORD && !value.startsWith('${') && !value.startsWith('<')) {
        detections.push({ ruleId: RuleId.SigningPassword, line: index + 1 });
      }
    });
    if (detections.length > 0) return detections;
  }

  const pem = PEM_PRIVATE_KEY.exec(text);
  if (pem) {
    const appleKeyId = APPLE_KEY_FILE_NAME.exec(fileName)?.[1];
    return [
      appleKeyId
        ? { ruleId: RuleId.AppleAuthKey, line: lineAt(text, pem.index), detail: `key ID ${appleKeyId}` }
        : { ruleId: RuleId.PrivateKey, line: lineAt(text, pem.index) },
    ];
  }
  return [];
}

/** Everything signwatch knows about one file. `path` is only used for its name. */
export function detect(path: string, content: Buffer, now: Date): Detection[] {
  const fileName = posix.basename(path);
  const extension = posix.extname(fileName).toLowerCase();

  if (fileName === 'debug.keystore') {
    return isJavaKeystore(content) || isPkcs12(content) ? [{ ruleId: RuleId.AndroidDebugKeystore }] : [];
  }
  // Since Java 9, keytool writes PKCS#12 by default, so a .jks/.keystore may be either format.
  if (isJavaKeystore(content) || (KEYSTORE_EXTENSIONS.has(extension) && isPkcs12(content))) {
    return [{ ruleId: RuleId.AndroidKeystore }];
  }
  if (isPkcs12(content)) return [{ ruleId: RuleId.Pkcs12Bundle }];

  if (PROFILE_EXTENSIONS.has(extension)) {
    const profile = parseProvisioningProfile(content);
    return profile ? [profileDetection(profile, now)] : [];
  }

  if (content.length > MAX_TEXT_BYTES || isBinary(content)) return [];
  return detectInText(fileName, content.toString('utf8'));
}
