# Releasing MSP Sentinel

The maintainers' checklist for publishing a release, from a merged pull request to a verified update on a real server.
The dry run before 2.0.0 and every release after it use these same steps. The maintainer runs the steps marked
**(maintainer)**: they need the GPG key, the release key file or repository admin rights, which never leave the
maintainer's hands.

## Once, before the first release (maintainer)

1. **GPG key for SHA256SUMS.** Create or pick the key that signs releases, and put its fingerprint in `SECURITY.md`
   (line "Release key fingerprint"). The install guide tells customers to check it.
2. **Private vulnerability reporting.** On GitHub: Settings → Code security → Private vulnerability reporting →
   Enable. `SECURITY.md` points reporters there.
3. **Release key for agent updates.** Under Administration → System → Release key on your Sentinel, create it once and
   keep the key file and its password safe (see [agent.md](agent.md)).

## For every release

1. **Pull request green.** The release pull request (`develop` → `main`) shows the **Tests** workflow passed. Merge it
   **(maintainer)**.
2. **Tag (maintainer).** On an up-to-date `main` whose `VERSION` says the version:
   ```sh
   git checkout main && git pull
   V=$(cat VERSION)
   git tag -s "v$V" -m "MSP Sentinel $V"      # signed tag
   git push origin "v$V"
   ```
   Pushing the tag starts the **Agent image** workflow: it builds the agent container for amd64 and arm64 and signs
   it (Sigstore, keyless). The first time, make the package public: the repository's Packages →
   msp-sentinel-agent → Package settings → Change visibility.
3. **Build the archive.** From the tagged commit, with a clean working tree:
   ```sh
   bin/build-release.sh            # dist/msp-sentinel-$V.tar.gz, dist/SHA256SUMS, dist/AGENT-MANIFEST-SHA256
   ```
   The same commit always gives the same bytes, so anyone can rebuild it and compare.
4. **Sign (maintainer).**
   ```sh
   gpg --armor --detach-sign dist/SHA256SUMS      # dist/SHA256SUMS.asc
   gpg --verify dist/SHA256SUMS.asc dist/SHA256SUMS
   ```
5. **Publish the GitHub Release (maintainer).** Releases → Draft a new release → choose the tag. Title
   "MSP Sentinel $V". Body: the version's section from `CHANGELOG.md`, plus the line "Agent manifest SHA-256:" with the
   contents of `dist/AGENT-MANIFEST-SHA256`. Attach the archive, `SHA256SUMS`, `SHA256SUMS.asc` and
   `AGENT-MANIFEST-SHA256`. Publish it (not as a pre-release: Sentinel's update check skips pre-releases).
6. **Sign the version for agents (maintainer).** On your Sentinel: Administration → System → Release key → sign the
   version. Check that the manifest hash it shows matches `AGENT-MANIFEST-SHA256`.

## Check it worked

- [ ] The release page lists the four files; `gpg --verify` and `sha256sum -c SHA256SUMS` pass on a fresh download.
- [ ] `docker pull ghcr.io/msp-align/msp-sentinel-agent:$V` works without signing in, and `cosign verify` passes
  (the command is at the top of `.github/workflows/agent-image.yml`).
- [ ] A Sentinel on the previous release shows the new version as available (Administration → System; the check runs
      once a day), and **Update now** brings it up to date with the health check green.
- [ ] An agent updates to the new version from Sentinel (Administration → System → **Update all agents to $V**).
- [ ] A fresh install from the one-line installer on a clean Debian 13 VM works end to end.

## If something goes wrong

- A bad archive or signature: delete the GitHub Release's files, rebuild, re-sign and upload again. Never move a tag
  that has been published: release a fix (`x.y.Z+1`) instead.
- A broken release that servers already updated to: publish a fix release; see [upgrade.md](upgrade.md) for the manual
  rollback with the previous archive and the pre-update backup.

## Rebuilding the check-template pack

The pen-test check templates (1.76) ship in `src/Checks/pack/`. Rebuild them when you want newer checks, at least
once per feature release, and review the result before committing it. The pack is data, and it goes into the
release archive like everything else.

```sh
git clone https://github.com/projectdiscovery/nuclei-templates /tmp/nt
C=$(git -C /tmp/nt rev-parse HEAD)
python3 -I bin/build-check-pack.py /tmp/nt > /tmp/templates.json      # needs PyYAML (python3-yaml)
php bin/check-pack.php build /tmp/templates.json "$C" /tmp/nt/LICENSE.md
php bin/check-pack.php stats
php tests/run.php checks                                              # the pack test: over 4,000, none skipped
```

`build` keeps only templates that pass every safety rule (see [engagements.md](engagements.md#the-check-template-pack)),
writes them to `pack-*.json` (at most 4 MB each), with `meta.json` and the license, and prints how many were left
out and why. Look over the list of new checks in the diff before committing: the rules make every template
read-only, but a noisy or wrong check is still worth removing from a release.
