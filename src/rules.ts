import { FileStatus, Severity, type Finding } from './types.ts';

export const RuleId = {
  AppleAuthKey: 'apple-auth-key',
  PrivateKey: 'private-key',
  Pkcs12Bundle: 'pkcs12-bundle',
  AndroidKeystore: 'android-keystore',
  AndroidDebugKeystore: 'android-debug-keystore',
  GoogleServiceAccountKey: 'google-service-account-key',
  EasLocalCredentials: 'eas-local-credentials',
  SigningPassword: 'signing-password',
  ProvisioningProfile: 'provisioning-profile',
  FirebaseConfig: 'firebase-config',
} as const;
export type RuleId = (typeof RuleId)[keyof typeof RuleId];

export interface Rule {
  id: RuleId;
  title: string;
  severity: Severity;
  /** True when exposure means the credential must be rotated, not just tidied up. */
  isSecret: boolean;
  summary: string;
  fix: string[];
  /** The last step for a committed finding, once the credential is rotated. Defaults to removing the file. */
  cleanup?: string;
  docs: string[];
}

const REMOVE_FILE =
  'Remove the file from the repo with `git rm --cached <file>` (keeps your copy) and add it to .gitignore.';

const DOCS = {
  appleKeys: 'https://developer.apple.com/help/account/keys/revoke-edit-and-download-keys/',
  appStoreConnectApiKeys: 'https://developer.apple.com/documentation/appstoreconnectapi/revoking-api-keys',
  appleCertificates: 'https://developer.apple.com/help/account/certificates/revoke-a-certificate/',
  appleProfiles: 'https://developer.apple.com/help/account/provisioning-profiles/edit-download-or-delete-profiles',
  playAppSigning: 'https://support.google.com/googleplay/android-developer/answer/9842756',
  androidAppSigning: 'https://developer.android.com/studio/publish/app-signing',
  reactNativeSigning: 'https://reactnative.dev/docs/signed-apk-android',
  googleServiceAccountKeys: 'https://cloud.google.com/iam/docs/keys-create-delete',
  expoLocalCredentials: 'https://docs.expo.dev/app-signing/local-credentials/',
  firebaseApiKeys: 'https://firebase.google.com/docs/projects/api-keys',
  removeSensitiveData:
    'https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository',
} as const;

const ruleList: Rule[] = [
  {
    id: RuleId.AppleAuthKey,
    title: 'Apple .p8 private key',
    severity: Severity.Critical,
    isSecret: true,
    summary:
      'An App Store Connect API key or an Apple Developer key (APNs, Sign in with Apple, MapKit, ...). ' +
      'These keys never expire: whoever has the file can use it until you revoke it.',
    fix: [
      'Look up the key ID (in the file name: AuthKey_<KEY ID>.p8) under App Store Connect → Users and Access → Integrations, and under Certificates, Identifiers & Profiles → Keys.',
      'Create a replacement key and switch everything that uses the old one (CI secrets, EAS, your push or auth server).',
      'Revoke the old key.',
    ],
    docs: [DOCS.appStoreConnectApiKeys, DOCS.appleKeys],
  },
  {
    id: RuleId.PrivateKey,
    title: 'PEM private key',
    severity: Severity.Critical,
    isSecret: true,
    summary:
      'A private key in PEM form. Anything it signs or decrypts (TLS, JWTs, code signing, SSH) can be forged by anyone who has read the repo.',
    fix: [
      'Find out what uses this key (a TLS certificate, a JWT issuer, a deploy key, ...).',
      'Generate a new key pair, deploy it, then revoke the old certificate or remove the old public key everywhere it is trusted.',
    ],
    docs: [DOCS.removeSensitiveData],
  },
  {
    id: RuleId.Pkcs12Bundle,
    title: 'PKCS#12 certificate bundle (.p12 / .pfx)',
    severity: Severity.Critical,
    isSecret: true,
    summary:
      'A certificate together with its private key, usually an Apple distribution, development or push certificate. ' +
      'The password that protects it is often short, or stored right next to it.',
    fix: [
      'If it is an Apple certificate: revoke it in Certificates, Identifiers & Profiles → Certificates and create a new one. Apps already on the App Store keep working; in-house (Enterprise) apps signed with it stop launching.',
      'Regenerate the provisioning profiles that used the old certificate (with EAS: `eas credentials`).',
      'For any other certificate, ask its issuer to revoke it and issue a new one.',
    ],
    docs: [DOCS.appleCertificates],
  },
  {
    id: RuleId.AndroidKeystore,
    title: 'Android signing keystore',
    severity: Severity.Critical,
    isSecret: true,
    summary:
      'The key that signs your Android app. With the upload key (plus its password) someone can upload builds as you; ' +
      'with the app signing key itself they can ship updates that install over your app.',
    fix: [
      'If the app uses Play App Signing (required for new apps since August 2021): request an upload key reset in Play Console and sign future uploads with a new keystore.',
      'If this is the app signing key itself, upgrade it through Play App Signing (key rotation).',
      'Keep the new keystore out of the repo: EAS remote credentials, or a base64 CI secret.',
    ],
    docs: [DOCS.playAppSigning, DOCS.androidAppSigning],
  },
  {
    id: RuleId.AndroidDebugKeystore,
    title: 'Android debug keystore',
    severity: Severity.Info,
    isSecret: false,
    summary:
      'The debug keystore that Android and React Native templates ship with (password "android"). It cannot publish to Google Play, so committing it is fine.',
    fix: [
      'Nothing to rotate. Check that release builds do not use it: the React Native template signs `release` with `signingConfigs.debug` until you change it.',
    ],
    docs: [DOCS.reactNativeSigning],
  },
  {
    id: RuleId.GoogleServiceAccountKey,
    title: 'Google service account key (JSON)',
    severity: Severity.Critical,
    isSecret: true,
    summary:
      'A long-lived Google Cloud credential, often the Play Console publishing key used by EAS Submit or fastlane, or a Firebase Admin key. It works until the key is deleted.',
    fix: [
      'In Google Cloud Console → IAM & Admin → Service Accounts, open the account named in `client_email` and create a new key.',
      'Update CI and EAS with the new key, then delete the leaked one (its ID is `private_key_id` in the file).',
      'Where your CI supports it, use Workload Identity Federation instead of JSON keys.',
    ],
    docs: [DOCS.googleServiceAccountKeys],
  },
  {
    id: RuleId.EasLocalCredentials,
    title: 'EAS local credentials with passwords',
    severity: Severity.High,
    isSecret: true,
    summary:
      "Expo's credentials.json stores keystore and certificate passwords in plain text and points to the signing files. Expo says to keep it out of git.",
    fix: [
      'Treat the passwords as known and change them. If the keystore or .p12 files it points to were committed too, rotate them (see android-keystore and pkcs12-bundle).',
      'Or let EAS manage credentials remotely (`credentialsSource: "remote"`).',
    ],
    cleanup:
      'Remove credentials.json and the files it points to from the repo with `git rm --cached` and add them to .gitignore.',
    docs: [DOCS.expoLocalCredentials],
  },
  {
    id: RuleId.SigningPassword,
    title: 'Plain-text signing password',
    severity: Severity.High,
    isSecret: true,
    summary:
      'A keystore or key password written into Gradle config or a properties file. Together with the keystore it is everything needed to sign as you.',
    fix: [
      'Move the password to ~/.gradle/gradle.properties (outside the repo) or read it from an environment variable.',
      'Change the password (`keytool -storepasswd`, `keytool -keypasswd`). If the keystore is exposed as well, rotate the key itself (see android-keystore).',
    ],
    cleanup: 'Delete the password from the committed file.',
    docs: [DOCS.reactNativeSigning, DOCS.androidAppSigning],
  },
  {
    id: RuleId.ProvisioningProfile,
    title: 'Provisioning profile',
    severity: Severity.Low,
    isSecret: false,
    summary:
      'Not a secret (it holds public certificates and device IDs), but a committed profile goes stale: builds fail once it or its certificate expires.',
    fix: [
      'Prefer managed signing (EAS, Xcode automatic signing or fastlane match) over profiles committed to the repo.',
      'If it has expired, regenerate it in Certificates, Identifiers & Profiles → Profiles.',
    ],
    docs: [DOCS.appleProfiles],
  },
  {
    id: RuleId.FirebaseConfig,
    title: 'Firebase client config',
    severity: Severity.Info,
    isSecret: false,
    summary:
      'google-services.json and GoogleService-Info.plist identify your Firebase project. Google documents that these API keys are not secret; protection comes from Security Rules, App Check and API key restrictions.',
    fix: [
      "Restrict the API key to your app's package name and bundle ID in Google Cloud Console → APIs & Services → Credentials.",
      'Make sure your Firestore, Storage and Realtime Database rules do not allow open access.',
    ],
    docs: [DOCS.firebaseApiKeys],
  },
];

export const RULES: Readonly<Record<RuleId, Rule>> = Object.fromEntries(
  ruleList.map((rule) => [rule.id, rule]),
) as Record<RuleId, Rule>;

export interface Remediation {
  /** Context that comes before the steps, e.g. why deleting a file was not enough. */
  note?: string;
  steps: string[];
}

/** The rule's steps, adjusted to where the file is: an untracked key needs hiding, a committed one needs rotating. */
export function remediation(finding: Finding): Remediation {
  const rule = RULES[finding.ruleId];
  if (!rule.isSecret) return { steps: rule.fix };
  switch (finding.status) {
    case FileStatus.Untracked:
      return {
        note: 'Not committed yet, so there is nothing to rotate unless the file was shared some other way.',
        steps: ['Add it to .gitignore, or move it out of the repo.'],
      };
    case FileStatus.Modified:
      return {
        note: 'Added by an edit that is not committed yet, so there is nothing to rotate.',
        steps: ['Take it out of the file before you commit; read it from an environment variable or CI secret.'],
      };
    case FileStatus.History:
      return {
        note: 'No longer in the current files, but still in git history, so in every clone and fork. Rotate first.',
        steps: [...rule.fix, 'Optional once rotated: purge it from history with git filter-repo.'],
      };
    case FileStatus.Tracked:
      return { steps: [...rule.fix, rule.cleanup ?? REMOVE_FILE] };
    case FileStatus.Filesystem:
      return { steps: rule.fix };
  }
}
