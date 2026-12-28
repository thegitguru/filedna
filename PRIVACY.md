# Privacy Policy

FileDNA is designed for stateless, privacy-respecting digital forensics.

## Server-Side Processing

- **No saved file history**: Uploaded files are inspected in memory and are not retained, archived, or indexed on the server.
- **Deployment limits**: Local mode accepts files up to `64 MiB`; the hosted Vercel deployment accepts files up to `4 MiB`.
- **URL fetching**: When using **Public Image URL**, the browser attempts a direct fetch first (the source site sees your IP). If blocked by CORS or network rules, it falls back to server-side HTTPS fetch via `/api/fetch-url` (the server IP connects to the source site).

## Browser-Side Storage

- **Opt-in case notes**: Case IDs, tags, and analyst notes are stored in browser `localStorage` **only** when **Save case notes locally in browser** is enabled.
- **User preferences**: Language selection (`filedna_lang`) may be stored in `localStorage`.
- **Data removal**: Use **Clear Saved Data** in the dashboard to delete all locally stored case notes at any time.

## External Links

Links to VirusTotal, MalwareBazaar, TinEye, Google Lens, OpenStreetMap, and Google Maps are strictly opt-in. FileDNA does not automatically transmit files, hashes, or coordinates to third-party services.
