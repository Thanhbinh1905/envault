# Run an envault server

1. Point a public DNS name at your x86-64 Linux VM and allow inbound TCP ports 80 and 443. Use Docker with Compose 2.23.1 or later.
2. Copy [compose.yaml](../compose.yaml) to the VM. In that directory, run:

   ```sh
   export DOMAIN=vault.example.com
   docker compose up -d
   docker compose logs vault
   ```

3. Copy the `https://vault.example.com/#CODE` link from `Pair the first computer:`. Give the link only to the first computer. Caddy obtains the HTTPS certificate and redirects HTTP to HTTPS.
4. On the first computer, open the app and choose **Connect to my server**, or run `envault sync 'https://vault.example.com/#CODE'` with that link. Choose a name for the server vault when prompted. `envault sync` lists it next to the local vault. See [server vault states](reference.md#server-vaults).

The `vault` volume keeps the computer registry and Git history. Keep that volume when you stop or upgrade the server. To upgrade, run `docker compose pull` and `docker compose up -d` with the same `DOMAIN`.

Keep at least one paired computer so you can make new links, in the app on the server vault's settings page. Removing a computer blocks new requests from its token; it does not erase the vault copy already on that computer.

CI publishes `ghcr.io/thanhbinh1905/envault-server:latest` and a commit SHA tag on `main`. After the first publish, the package owner must set the GHCR package visibility to Public so the VM can pull without signing in.
