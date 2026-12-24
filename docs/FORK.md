# microdog Sub2API distribution

This is an independent distribution, not an upstream release. It adds the content processing API and [Privacy Mask](../backend/plugins/privacy-mask/README.md). Fork releases are built from `fork` in [microdog/sub2api](https://github.com/microdog/sub2api). Source, changes and corresponding build scripts are available at every release tag under the upstream [LGPL](../LICENSE), with the [GPL](../COPYING), [Magpie attribution](../backend/pkg/masking/LICENSE.magpie) and [English recovery wordlist license](../backend/pkg/masking/LICENSE.bip39).

## Deploy and roll back

Select a release from [GitHub Releases](https://github.com/microdog/sub2api/releases). Use the tag, or the immutable reference in `images.txt`. Do not run the upstream install script or use the unmodified upstream Compose image to deploy this fork. For example, set the `sub2api` service's `image` in your Compose file to:

```yaml
image: ghcr.io/microdog/sub2api:0.2.32-r1
```

Back up the database and persistent volumes first. Run `docker compose pull sub2api` and `docker compose up -d sub2api`. For rollback select the previous image and recreate the container; check migration compatibility before reusing the database. `latest` follows the most recently promoted release, not every push. Fork images report the upstream base version to plugins and show the separate `microdog rN` revision to administrators. They do not check for or install upstream updates or binary rollbacks.

| Image under `ghcr.io/microdog/` | Linux platforms | Use |
| --- | --- | --- |
| `sub2api` | amd64, arm64 | Alpine gateway; install the External plugin for this architecture |
| `sub2api-privacy-inference` | amd64 | CPU worker |
| `sub2api-privacy-inference-nvidia` | amd64 | NVIDIA worker |
| `sub2api-privacy-inference-intel` | amd64 | Intel iGPU worker |

Inference is optional. Workers require separately provisioned weights and a private bearer token. Follow the [worker deployment instructions](../backend/plugins/privacy-mask/README.md) for device, TLS and mount requirements. In External mode, give the gateway the endpoint, matching token and any private CA certificate, not the model directory or the worker's TLS private key. Rules-only deployments need neither weights nor worker credentials. For Privacy Mask 0.4.0, [upgrade inference workers and proxy rules first](../backend/plugins/privacy-mask/README.md#external-mode). Internal mode also needs the matching native Filter runtime if that detector is enabled.

Privacy Mask 0.5.0 keeps existing policies in effect and leaves the new detectors off until selected. Upgrade the gateway and reload the admin page to preview unsaved policies. Older hosts can run the plugin but cannot preview drafts. An external preview sends eligible sample text to your inference service only after you confirm.

### Verify and install the plugin

Download the matching `.s2plugin` and `checksums.txt` from the same release. Check `sha256sum --ignore-missing -c checksums.txt` in the download directory. Pin the signing key from the [trusted fork source](../deploy/privacy-mask-publisher.pub), not an untrusted download mirror. Under the existing `plugins` configuration add:

```yaml
plugins:
  trusted_publishers:
    microdog-privacy-mask: "1OC1K6Ws8vFekeZOfYlJwyHzeh62dKvEThSadX7Dmnk="
```

Keep unsigned packages disabled. Install the External package on the default Alpine gateway. Native is for Linux amd64 gateways with system glibc and local CPU runtimes. The two packages replace one another; save External or Rules only before moving off Native. See the plugin guide for configuration and safe migration.

## Maintain the fork

`main` tracks upstream without fork changes. Integrate features through branches targeting `microdog/sub2api:fork`, never the upstream repository. Keep `fork` history and published tags stable. Here `origin` is `Wei-Shaw/sub2api`, and `fork` is `git@github.com:microdog/sub2api.git`; substitute your remote names as needed.

```sh
git fetch origin --tags
git fetch fork --no-tags
git switch fork
git merge --ff-only fork/fork
# Select a reviewed upstream release, not a moving main branch.
git merge --no-ff v0.2.32
# Resolve any conflicts and review migrations, release tooling and client compatibility.
git push fork HEAD:refs/heads/fork
```

Fast-forward `main` independently using GitHub's sync feature. Do not push upstream tags, use `--mirror` or force-push published commits. Leave CI enabled. Disable the inherited `Release` and `CLA Assistant` workflows in this fork; the fork-only workflow is separate.

## Publish a release

Keep `backend/cmd/server/VERSION` equal to the numeric upstream version. Increase `rN` for each fork release of that base, restarting at `r1` for a new upstream base. The `fork/v` tag prefix avoids the upstream `v*` trigger. The example below is for the first release of `0.2.32`.

1. Push the reviewed commit to `fork` and verify CI. Run the dry run **on that branch**:

   ```sh
   gh workflow run fork-release.yml -R microdog/sub2api --ref fork -f revision=1
   ```

2. Wait for a successful dry run. It tests the real installed plugin variants, exercises signing with a disposable key, builds the gateway and three workers, and checks the OCI platforms and labels. It cannot publish. The resulting OCI artifacts are retained for two days. Run it again if they expire.
3. Tag that exact commit while it is still the tip of `fork`:

   ```sh
   git tag -a fork/v0.2.32-r1 -m 'Sub2API 0.2.32 · microdog r1' fork
   git push fork refs/tags/fork/v0.2.32-r1
   ```

4. The tag workflow promotes the verified OCI artifacts from the matching run, signs and verifies the three plugin packages, publishes checksums and image digests as GitHub Release assets, then updates `latest`. Never move a published tag. All four packages are public. For new packages, check Package settings and enable public access if needed. Verify anonymous pulls before announcing availability.

If publication is interrupted, rerun the failed tag jobs while the verified OCI artifacts are available. The workflow reuses matching versioned images, finishes draft uploads and checks published files before resuming `latest`. Different image bytes under an existing version are rejected: use a new revision instead of moving a tag or replacing an image.

Publication uses the repository's `GITHUB_TOKEN`. Only tag deployment jobs in the `fork-release` GitHub environment may read `PLUGIN_SIGNING_KEY` (Ed25519 PKCS#8 PEM). Restrict that environment to tags matching `fork/v*`, not branches or pull requests. Never put a signing key in a build context, the source tree, a workflow artifact or a log. Losing the signing key requires issuing a new publisher identity and distributing its new public key before switching releases. GPU builds check runtime dependencies, not live hardware; validate with the actual host drivers and weights before routing production traffic.
