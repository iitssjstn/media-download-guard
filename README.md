# Media Download Guard

First milestone: a **read-only audit**, not yet a proxy or malware blocker. It checks qBittorrent file-list metadata for new torrents in the configured Sonarr and Radarr categories. One executable-looking name flags the whole torrent, even alongside a video. It never writes to the downloader or the *arr apps, touches payloads, publishes a web port, or runs a scanner. The log does not include credentials or file names.

## Run the audit after an image is published

1. Copy `.env.example` to `.env`. Use your qBittorrent Web UI credentials and the actual Docker network name. Keep the environment file private. Use a trusted internal network or HTTPS.
2. Run `docker compose pull && docker compose up -d`.
3. Inspect `docker compose logs -f` while adding a benign fixture torrent. Use a harmless text file with an `.EXE` name, not a real executable. Only torrents added after the audit starts count.

GitHub Actions tests and builds on PRs. Merges to main publish a prebuilt Linux amd64 image to GHCR; the package owner may need to set the package visibility to public after the first publish.

## Planned enforcement

Place a small service between Sonarr/Radarr and qBittorrent. The guard must arrange a metadata-only stop **before any payload starts**, then allow the clean job or hold and reject the entire contaminated release. Match it to the originating *arr queue by download ID, blocklist it and request at most one replacement search per item within a guarded retry window. Test both a .torrent and a magnet path before deployment, including metadata timeouts, duplicate hashes, and restart recovery. Do not rely on an after-download hook or assume a filename check detects disguised binaries or files inside archives.

## Local checks

`python3 -m unittest -v`
