# Changelog

## 0.1.0 (unreleased)

First release: `signleak scan`.

- Detects Apple `.p8` keys, PEM private keys, PKCS#12 bundles, Android keystores (JKS, JCEKS, PKCS#12),
  Google service-account keys, Expo `credentials.json` passwords, Gradle and `.properties` signing
  passwords, provisioning profiles (with profile and certificate expiry) and Firebase client config.
- Checks the working tree, untracked-but-not-ignored files and git history. History findings name the
  commit that added them and are grouped across past versions of a file.
- Rotation steps and official doc links for every rule, adjusted to whether a file is committed,
  untracked or only in history.
- Text, JSON and SARIF 2.1.0 output; `--fail-on` threshold; `.signleakignore`.
- Fails loudly instead of skipping history when git errors (e.g. "dubious ownership" in a container),
  and warns about shallow clones.
