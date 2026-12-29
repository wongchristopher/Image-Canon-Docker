# Controlled live test with a Canon account

Run this procedure only with the account owner's approval. Use a dedicated test account or an isolated set of non-sensitive test uploads. Include at least one JPEG, a camera RAW file, and a video if the account supports them. Keep independent copies of the exact uploaded bytes. Set up a fresh Linux checkout and private directories using the [deployment instructions](../README.md) without starting the daemon. Finish image builds and workstation browser installation before collecting network observations.

1. On the trusted desktop, run `./scripts/login-host.sh`. Confirm that the browser starts at `https://ihub.image.canon/`. Verify the Canon ID origin presented on screen and use the account's normal MFA or passkey prompt. Use workstation process-level connection monitoring, such as `sudo ss -tpn` on Linux, during login. Keep destinations local to the test notes and check for unexpected hosts. Transfer the credential using SSH and install it as described in the README. Confirm its numeric owner and mode with `stat -c '%u:%g %a' config/auth.json`.

2. Start a temporary, idle container with the production service restrictions. Stop any sync using these test bind mounts first. In a shell on the Linux Docker host run:

   ```sh
   docker compose build sync
   docker compose run -d --name canon-live --entrypoint sleep sync 1800
   docker inspect --format '{{.State.Pid}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}' canon-live
   pid="$(docker inspect --format '{{.State.Pid}}' canon-live)"
   sudo nsenter --target "$pid" --net tshark -l -i any \
     -Y 'dns.qry.name || tls.handshake.type == 1 || tcp.flags.syn == 1' \
     -T fields -E header=y \
     -e frame.time_relative -e ip.dst -e ipv6.dst -e tcp.dstport \
     -e dns.qry.name -e tls.handshake.extensions_server_name
   ```

   Install `tshark` through the host's package manager if required. The command prints destination metadata and does not write a packet capture. It must run in the actual Linux Docker host namespace. Review Canon API traffic to `prd-fe-api.ihub.image.canon`, STS traffic to `sts.eu-west-1.amazonaws.com` when renewal occurs, and bucket hosts under the supported S3 endpoint families. DNS to the Docker or host resolver is expected. The production sync should open no HTTP connection to loopback, link-local or private application services. Stop the test and investigate unexpected destinations. Keep output private because bucket names and IP addresses can reveal deployment details.

3. While monitoring, run in a separate terminal:

   ```sh
   docker exec canon-live python -m image_canon sync --once --dry-run --max-items 5
   docker exec canon-live python -m image_canon sync --once --max-items 5
   docker exec canon-live python -m image_canon sync --once --max-items 5
   docker exec canon-live python -m image_canon status
   ```

   Confirm the dry run wrote no files under downloads. Compare sample downloads against the known uploaded bytes with `sha256sum`, and confirm the repeated pass skips verified originals. If a known sample is listed before its original is ready, run in a separate isolated test directory with `--previews`, wait for normal Canon processing, and verify a later pass writes the original and preserves the preview. Do not alter or delete remote photos to create this case.

4. On a small test account, run one full uncapped pass and check local health:

   ```sh
   docker exec canon-live python -m image_canon sync --once
   docker exec canon-live python -m image_canon status --healthcheck
   ```

   Repeat a normal sync when the saved session reaches its usual refresh window (five minutes before token or STS expiry). Confirm the pass succeeds after renewal, the auth file mode remains `0600`, and the only additional daemon destination is the regional STS endpoint. Use ordinary service expiry or an account-owner-approved later re-login if Canon prompts for authentication. The helper should surface the failure and succeed with the replacement credential on a later run.

5. Stop `tshark` with Ctrl-C, then remove the temporary container:

   ```sh
   docker rm -f canon-live
   ```

   Keep only sanitized outcomes and aggregate counts. Securely remove the staged credential copies and test data according to the account owner's policy. Keep the production deployment inactive until sampled originals, the intended MFA/passkey flow, network destinations, and real renewal have been verified.
