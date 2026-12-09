# FlashKey

**Live app: [flash-key.vercel.app](https://flash-key.vercel.app/)**

FlashKey is a vocabulary and fluency trainer for advanced English learners aiming for C1/C2. Look up any word or phrase, save it as a flashcard with definitions, pronunciation, examples and a picture, then lock it in with spaced repetition. Beyond recognition, it trains production: write to exam-style tasks and get marked feedback, or speak for a minute and get a breakdown of your fluency with a score you can track over time.

It works on desktop and phone, and can be installed to your home screen as an app.

## Features

**Vocabulary**
- Dictionary lookup with automatic spelling correction, multi-word phrases and inflected forms (*diluted* finds *dilute*)
- Flashcards with audio, example sentences, images and tags
- Import words in bulk from a list or pull the less common words out of any pasted text
- Export your cards to CSV

**Practice**
- **Review**: spaced repetition (SM-2), so each card comes back just before you'd forget it
- **Quiz**: meaning, word and fill-in-the-blank questions that focus on the words you miss
- **Synonyms and collocations**: see which words naturally go together
- **Nuance**: compare near-synonyms by tone and register

**Writing and speaking** (AI-powered)
- **Write**: C2 tasks with live stats on vocabulary range and sentence length, plus examiner-style feedback and a rewritten version
- **Speak**: speech-to-text in the browser, then grammar, filler words, confidence and a natural rewrite, with a 1-100 fluency score saved to your profile
- **Roleplay** and impromptu speaking prompts

**Progress**
- Activity heatmap and daily streak
- Fluency score trend over time

## Tech

- Plain HTML, CSS and JavaScript frontend, no framework or build step
- Node.js API running as a Vercel serverless function
- [Turso](https://turso.tech) (libSQL/SQLite) database
- Google Gemini for the AI features
- Free dictionary sources: Wiktionary, Free Dictionary API, Datamuse, Tatoeba, Openverse

## Running locally

Requires Node 20+.

```bash
npm install
cp .env.example .env
npm start
```

Open http://localhost:8787. With the database variables left blank it uses a local SQLite file in `data/`.

| Variable | Purpose |
|---|---|
| `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN` | Hosted Turso database (leave blank for a local file) |
| `GEMINI_API_KEY` | Enables the AI features. Free key at [aistudio.google.com/apikey](https://aistudio.google.com/apikey) |
| `GEMINI_MODEL` | Optional, defaults to `gemini-flash-latest` |

## Deploying

The app is deployed on Vercel from this repository. To deploy your own copy, import the repo in Vercel with the **Other** framework preset and no build command, then add the environment variables above in the project settings.

## Project structure

```
public/          frontend (served as static files)
api/index.js     Vercel serverless entry point
api/_handler.js  all API routes: auth, cards, dictionary lookup, AI
server.js        local development server
index.html       standalone offline version (no backend, stores data in the browser)
```
