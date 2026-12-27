# Media Download Guard

A small gateway between Sonarr/Radarr and qBittorrent. It adds each torrent in a stopped state, checks the file list and only then starts it. A release that contains an `.exe`, an archive or another blocked file type is held as a whole, even alongside a video, and is then blocklisted in Sonarr/Radarr, followed by at most one new search per item per 24 hours.

> **Early version.** It has not been tested against a real qBittorrent yet. Try it with a harmless test torrent first.

## Requirements

- Docker with Docker Compose, on Linux amd64
- qBittorrent 5.3.0 or newer
- The category `tv-sonarr` in Sonarr and `radarr` in Radarr. These names are currently fixed.

## Install

1. Put `compose.yaml` in its own folder.
2. Connect the guard to the Docker network of your media apps. Without this it cannot find them by name. Create `compose.override.yaml` next to `compose.yaml` and replace `your-network` with the name shown by `docker network ls`:

   ```yaml
   services:
     media-download-guard:
       networks:
         - apps

   networks:
     apps:
       external: true
       name: your-network
   ```

   Docker Compose loads this file automatically. The network must already exist, and qBittorrent, Sonarr and Radarr must be on it.
   Do you keep all your media apps in one Compose file? Then add the service and its volume from `compose.yaml` to that file instead, on the same network as the other apps.
3. Start the guard:

   ```bash
   docker compose up -d
   ```

4. Open <http://localhost:6777> on the same machine, or your own domain (see below), and choose a username and password. For safety this is only possible during the first 15 minutes after a start. Too late? Run `docker compose restart media-download-guard` and reload the page.
5. Enter the connection details of qBittorrent, Sonarr and Radarr, for example `http://qbittorrent:8080`.
6. In Sonarr and Radarr, set the qBittorrent download client to host `media-download-guard` and port `6768`, with your usual qBittorrent username and password.

## Dashboard from another device

Point an HTTPS reverse proxy, such as Nginx Proxy Manager, at `http://media-download-guard:6777`. Any domain works without extra settings, as long as the proxy is on the same Docker network and passes on the original host name, which Nginx Proxy Manager does by default. An SSH tunnel works too. Use HTTPS, so your password is not sent in the clear.

Do not publish port 6768. Sonarr and Radarr reach the gateway over the Docker network.

## Choose what is blocked

`.exe` files and archives are always blocked. Under **Blocked file types** in the dashboard you can add or remove other types. The default list contains common script and installer types such as `.msi`, `.bat`, `.scr` and `.lnk`. Disc images (`.iso`, `.img`) are not on it, because some movie releases use them; add them if you never want those.

## Forgot the password

Remove the account and restart. You can then choose a new username and password; your connections are kept.

```bash
docker compose exec media-download-guard rm /data/account.json
```

```bash
docker compose restart media-download-guard
```

## Known limits

- It checks file names, not contents, so a disguised file is not detected.
- Torrents added to qBittorrent directly are only logged, not held.
- Sonarr and Radarr cannot remove torrents or change categories through the gateway.
- If qBittorrent drops out during a rejection, the held torrent may need to be removed by hand.

## Local checks

```bash
python3 -m unittest -v
```
