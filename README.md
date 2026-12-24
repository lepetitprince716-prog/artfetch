# artfetch

A command-line tool that finds an artist's illustrations on 13 sites, downloads them, removes duplicates and converts them to JPEGs for training datasets.

## Install

You need Git and the current stable Rust toolchain.

```bash
git clone https://github.com/lepetitprince716-prog/artfetch.git
cd artfetch
cargo install --path .
```

## Sites

`--source` takes one site or a comma-separated list. `--target` is the artist's name on that site.

| `--source` | What you need |
| --- | --- |
| `danbooru`, `safebooru_org`, `tbib`, `yandere`, `konachan`, `e621`, `bluesky` | nothing |
| `mastodon` | nothing; looks on `baraag.net` and `pawoo.net` |
| `gelbooru` | works without a key by reading the web pages; with a key it uses the site's API, see below |
| `pixiv` | `gallery-dl`, signed in to Pixiv; the target is the artist's numeric user id |
| `artstation` | `gallery-dl` |
| `ehentai` | `gallery-dl`; needs `--allow-mature` or a `--rating-tier` other than `sfw` |
| `twitter` | a `twitter` command on your `PATH`, signed in (`status` calls it `twitter-cli`); the target is the handle |

`artfetch status` shows which sites work on your computer. With `--source auto`, artfetch looks up the artist on Danbooru first. It then searches `danbooru`, `gelbooru`, `yandere`, `konachan` and `e621` for the artist's tag, and the other accounts it found.

To use a Gelbooru key, set these as environment variables or put them in `~/.config/artfetch/credentials.env` (`ARTFETCH_ENV_FILE` names another file):

```ini
GELBOORU_API_KEY=your_api_key
GELBOORU_USER_ID=your_user_id
```

## Quick start

```bash
# 1. Check which sites work
artfetch status

# 2. Look up the artist's tag and their accounts on other sites
artfetch resolve "example_artist"

# 3. List matching works; nothing is downloaded
artfetch probe \
  --source danbooru,gelbooru,yandere \
  --target "example_artist" \
  --training-ready \
  --since 2026-01-01 \
  --limit 40

# 4. Download the images; leave out --run to see the plan only
artfetch fetch \
  --source danbooru,yandere \
  --target "example_artist" \
  --rating-tier ecchi \
  --training-ready \
  --exclude-censored \
  --out ./harvest_raw \
  --concurrency 6 \
  --per-host 2 \
  --run

# 5. Turn the folder into a training set
artfetch stage \
  --in-dir ./harvest_raw \
  --out-dir ./dataset_1536 \
  --allow-mature \
  --prefix exa26 \
  --trigger "@example_artist" \
  --run
```

## Commands

- **`resolve`** finds the artist's Danbooru tag, other names, accounts on other sites and number of works. `--out` also saves the result as a JSON file.
- **`probe`** and **`fetch`** take the same filters:
  - `--rating-tier` is `sfw` (the default), `ecchi`, `mature_only` or `all`. `--allow-mature` alone means `all`.
  - `--training-ready` leaves out AI images, sketches, monochrome pictures, comics, animations and pictures that are small or very long and narrow. Change the size limits with `--min-long-edge` (1024) and `--min-short-edge` (640).
  - `--exclude-censored` leaves out works tagged as censored.
  - The filters run before duplicates are removed, so a good version is not lost because its parent post was filtered out.
- **`fetch --run`** downloads the files, with limits on total (`--concurrency`) and per-site (`--per-host`) downloads. It retries when a site is busy. Files over 256 MiB are refused; `--max-download-mib` changes the limit.
- **`stage`** turns local folders into a training set. It skips small pictures, removes near-duplicates, shrinks large pictures to 1536 px on the long edge, and saves JPEGs with checksums, a list of what was kept and dropped (`staging_manifest.json`) and an empty caption list (`dataset_skeleton.json`). `--trigger` goes into the caption template in `prep_template.json`. The output folder must be empty. It can use scores from your own image tagger (`--tagger-json`). SFW sets need those scores, or `--allow-unverified-sfw`.

Run `artfetch <command> --help` for all options.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)).
