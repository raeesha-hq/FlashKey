# FlashKey

A vocab and fluency trainer I built to push my English toward C2. Look up words, save them as flashcards, review them with spaced repetition, and get feedback on writing and speaking.

## Features

- Word lookup with spelling correction, phrase handling, examples, audio and images
- Flashcards with tags, CSV export and bulk import
- Review tab (SM-2 style spaced repetition)
- Quiz, synonyms, collocations, lookup history
- Writing and speaking feedback (needs a Gemini key)
- Activity heatmap, streaks, installable as a PWA

## Running locally

Needs Node 20+.

```bash
npm install
npm start
```

Open http://localhost:8787. With no env vars it uses a local SQLite file in `data/`.

Copy `.env.example` to `.env` to configure:

| Variable | Notes |
|---|---|
| `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` | Hosted Turso DB. Leave blank for local file. |
| `GEMINI_API_KEY` | Optional. Free key from https://aistudio.google.com/apikey. AI features are off without it. |
| `GEMINI_MODEL` | Optional, defaults to `gemini-flash-latest`. |

## Deploying to Vercel

1. Create a Turso database (`turso db create flashkey`) and grab its URL and a token.
2. Import the repo in Vercel. Framework preset: Other, no build command.
3. Add the env vars above in Project Settings.
4. Deploy. Tables are created on first request.

`public/` is served as static files and `api/[[...path]].js` handles `/api/*`.

## Project layout

```
api/_handler.js     all API routes (auth, cards, lookup, AI)
api/[[...path]].js  Vercel entry point
public/             frontend
server.js           local dev server
index.html          standalone offline version (localStorage, no backend)
```

The standalone `index.html` runs from any static server (`python3 -m http.server`) and doesn't need Node. It's not used on Vercel.

## Data sources

Free Dictionary API, Wiktionary, Tatoeba, Datamuse, Openverse, Google Translate TTS.
