# Contributing

Thanks for your interest in unbraid.

unbraid is maintained by one person, and the project doesn't accept pull requests. Reviewing outside code for a
VPN app takes a lot of care. You're still free to fork it under the GPL. Code that other people wrote for unbraid
is credited in the [README](README.md#thanks); third-party software is listed in [THIRD-PARTY.md](THIRD-PARTY.md).

You can help in other ways:

- Report bugs in the [issue tracker](https://github.com/quiet-crafts/unbraid-mac/issues). Say which Mac and macOS
  version you use, which provider and protocol, and what you expected to happen. Leave out credentials and
  account details. In Settings, About, click Copy Diagnostics…, read the report, then click
  Copy. unbraid hides keys, addresses, host names and your setup's own values where it recognises them.
- Tell us when a provider changes something and unbraid stops connecting. These breakages are often the hardest
  to notice.
- Suggest improvements to the guides on [unbraid.app](https://unbraid.app).
- Report security problems privately with GitHub's [Report a vulnerability](https://github.com/quiet-crafts/unbraid-mac/security/advisories/new)
  form, as described in [SECURITY.md](SECURITY.md), never in a public issue.

If you find unbraid useful, a [donation](https://unbraid.app/donate/) helps keep it going.

## How releases are built and how to check one

For releases with an `-unsigned.zip` download, GitHub Actions builds and tests the app from the public commit on
`build/<version>-<build>`. GitHub records a signed attestation for the ZIP, linking it to that commit. The maintainer
uses `tools/release.sh --from-github` to verify the attestation, sign that app on their Mac and send the signed disk
image to Apple for notarization. Signing credentials and provisioning profiles stay off GitHub Actions.

Download the DMG and unsigned ZIP from the same release. In a checkout of the public source, run the commands below.
Replace `VERSION`, `BUILD` and `COMMIT` with the values from the release. The first command needs GitHub CLI. The
second uses macOS and Xcode Command Line Tools.

```sh
gh attestation verify unbraid-VERSION-BUILD-unsigned.zip \
  --repo Quiet-Crafts/unbraid-mac \
  --signer-workflow Quiet-Crafts/unbraid-mac/.github/workflows/build.yml \
  --source-digest COMMIT --signer-digest COMMIT \
  --source-ref refs/heads/build/VERSION-BUILD --deny-self-hosted-runners
tools/verify-release.sh unbraid-VERSION-BUILD.dmg unbraid-VERSION-BUILD-unsigned.zip
```

The first command checks where the ZIP came from. The second checks that the app in the DMG matches the one in the ZIP
apart from signatures and embedded provisioning profiles. It also shows who signed the app and which entitlements
are in the signature, including permissions and identifiers.
