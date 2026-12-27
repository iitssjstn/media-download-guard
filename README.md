# Media Download Guard

Media Download Guard checks torrents from Sonarr and Radarr before qBittorrent downloads them.

- **Checks first:** every torrent is added without starting. The guard looks at the list of files inside it.
- **Starts what is fine:** if nothing suspicious is found, the download starts by itself.
- **Blocks the rest:** a release with an `.exe`, an archive or another blocked file type is stopped as a whole, even if it also contains a video.
- **Looks for another one:** a blocked release goes on the blocklist in Sonarr or Radarr, and a new search is started.
- **You choose what is blocked:** you can change the list of file types in the dashboard, where you also see every decision.

It looks at file names, not at what is inside the files, so it does not replace a virus scanner. Torrents that you add to qBittorrent yourself are only logged, not blocked.
