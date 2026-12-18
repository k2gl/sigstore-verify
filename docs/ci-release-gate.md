# Verifying release artifacts in CI

Keep the expected repository, release workflow and Git ref in trusted pipeline
configuration. Given an artifact and its bundle, use the CLI to verify the
authenticated identity and artifact digest:

```bash
vendor/bin/sigstore-verify release.tar.gz release.tar.gz.sigstore.json \
  --repository acme/app --workflow attest.yml --ref refs/tags/1.2.3
```

Only pass the artifact to the next pipeline step after this command succeeds.
The public-good trust root is loaded through TUF by default. In an offline
pipeline, supply a trusted root through `--trusted-root` and manage its refresh
according to the organization's trust policy.

For PHP consumers of DSSE bundles, build an `IdentityPolicy` from expected
values and also pass a `SubjectPolicy` with the computed artifact digest to
`SigstoreVerifier::verify()`. Check the authenticated predicate type and any
additional provenance claims required by the deployment policy.

See [binding the artifact](../README.md#binding-the-artifact) for the PHP example.
